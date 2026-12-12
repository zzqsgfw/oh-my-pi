/**
 * Per-client request limits for the ingress server.
 *
 * - `TokenBucketLimiter`      requestsPerMinute (burst = capacity)
 * - `ConcurrencyLimiter`      maxConcurrentStreams (one lease per proxied stream)
 * - `readBodyLimited`         maxBodyBytes (hard cap while reading, so oversized
 *                             bodies are never fully buffered)
 *
 * All limiters are keyed by authenticated client id. The clock is injectable
 * so tests can run without real time passing.
 */

/** One body read result; `reason` distinguishes oversized from client abort. */
export type BodyReadResult = { ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" | "client_aborted" };

interface Bucket {
	tokens: number;
	updatedAt: number;
}

/** Classic token bucket: refills continuously at `capacity` tokens per minute. */
export class TokenBucketLimiter {
	private readonly buckets = new Map<string, Bucket>();

	constructor(
		private readonly capacity: number,
		private readonly now: () => number = Date.now,
	) {}

	/** Take one token for `key`; false when the bucket is empty. */
	allow(key: string): boolean {
		const currentTime = this.now();
		let bucket = this.buckets.get(key);
		if (bucket === undefined) {
			bucket = { tokens: this.capacity, updatedAt: currentTime };
			this.buckets.set(key, bucket);
		} else {
			const elapsedMs = Math.max(0, currentTime - bucket.updatedAt);
			bucket.tokens = Math.min(this.capacity, bucket.tokens + (elapsedMs * this.capacity) / 60_000);
			bucket.updatedAt = currentTime;
		}
		if (bucket.tokens < 1) return false;
		bucket.tokens -= 1;
		return true;
	}
}

/** Idempotent lease returned by `ConcurrencyLimiter.tryAcquire`. */
export type Lease = () => void;

/** Caps simultaneous proxied streams per client. */
export class ConcurrencyLimiter {
	private readonly active = new Map<string, number>();

	constructor(private readonly max: number) {}

	/** Acquire a slot for `key`, or null when the client is already at `max`. */
	tryAcquire(key: string): Lease | null {
		const active = this.active.get(key) ?? 0;
		if (active >= this.max) return null;
		this.active.set(key, active + 1);
		let released = false;
		return () => {
			if (released) return;
			released = true;
			const remaining = (this.active.get(key) ?? 1) - 1;
			if (remaining <= 0) this.active.delete(key);
			else this.active.set(key, remaining);
		};
	}

	/** Current in-flight count for `key` (tests / introspection). */
	count(key: string): number {
		return this.active.get(key) ?? 0;
	}
}

/**
 * Read a request body, refusing anything larger than `maxBytes`.
 *
 * Content-Length is checked up front; chunked bodies are counted while
 * reading and cancelled the moment the cap is exceeded. Resolves the raw
 * bytes so callers can parse JSON and hand a re-created request to adapters.
 */
export async function readBodyLimited(req: Request, maxBytes: number): Promise<BodyReadResult> {
	const contentLength = req.headers.get("content-length");
	if (contentLength !== null) {
		const declared = Number(contentLength);
		if (Number.isFinite(declared) && declared > maxBytes) return { ok: false, reason: "too_large" };
	}
	if (req.signal.aborted) return { ok: false, reason: "client_aborted" };
	if (req.body === null) return { ok: true, bytes: new Uint8Array(0) };

	const reader = req.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			if (req.signal.aborted) {
				await reader.cancel().catch(() => undefined);
				return { ok: false, reason: "client_aborted" };
			}
			const { done, value } = await reader.read();
			if (done) break;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel().catch(() => undefined);
				return { ok: false, reason: "too_large" };
			}
			chunks.push(value);
		}
	} catch {
		return { ok: false, reason: "client_aborted" };
	}
	if (req.signal.aborted) return { ok: false, reason: "client_aborted" };
	const bytes = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, bytes };
}
