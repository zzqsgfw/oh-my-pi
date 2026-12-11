/**
 * Gemini native passthrough upstream adapter (`wire: "gemini"`).
 *
 * Unlike the OpenAI-compatible adapters this one performs no protocol
 * translation and no JSON handling of its own:
 *
 *   GET  /v1beta/models
 *   GET  /v1beta/models/{model}
 *   POST /v1beta/models/{model}:generateContent
 *   POST /v1beta/models/{model}:streamGenerateContent
 *
 * Request bodies are streamed upstream byte-for-byte (bounded by
 * `ctx.maxBodyBytes`, which the server fills from `server.limits`), and the
 * upstream response (JSON or SSE) is streamed back unchanged. Thought
 * signatures, function calls, and usage metadata therefore keep their native
 * Gemini semantics. Bodies are never parsed, translated, or persisted.
 *
 * Credentials: the client's `Authorization`, `x-goog-api-key`, and `x-api-key`
 * headers are removed and the configured upstream auth is applied instead
 * (`auth.type: "inject"` with `header: x-goog-api-key` for real Gemini API
 * keys). Query parameters are limited to `alt=sse` by the route layer and the
 * adapter re-validates before joining the upstream URL.
 *
 * Model discovery: `models.source: "static"` entries are metadata and the
 * fallback catalog; `discover` lists `GET /v1beta/models` for health/model
 * counts. None of these models are exposed by the OpenAI `/v1/models` route
 * (the server keeps Gemini upstreams out of that catalog).
 *
 * Egress: `enforce` (the forward default) gates every request and refuses with
 * 503 on drift; `monitor` observes and passes; `off` skips the gate. Under
 * `enforce`, drift also aborts in-flight streams.
 *
 * Logs carry metadata only (upstream/client ids, model, status, durations,
 * error names). Bodies, headers, certificates, and tokens are never logged.
 */

import type { FetchLike } from "@oh-my-pi/omp-gate/shared/interfaces";
import type { Clock, EgressProbe } from "@oh-my-pi/omp-gate/shared/types";
import { createEgressGate, type EgressGateStatus } from "../egress";
import { matchGeminiRoute, staticExposedModels, toExposedModel, validateGeminiQuery } from "../shared/models";
import type {
	ExposedModel,
	RemoteModelSpec,
	RequestContext,
	UpstreamAdapter,
	UpstreamConfig,
	UpstreamState,
	UpstreamStatus,
} from "../shared/types";

export const GEMINI_ROUTE_PREFIX = "/v1beta";
export const GEMINI_DEFAULT_DISCOVERY_PATH = "/v1beta/models";
export const DEFAULT_REFRESH_INTERVAL_MS = 300_000;
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 15_000;

/** Metadata-only logger hook; no bodies, headers, or tokens are passed. */
export interface GeminiLogger {
	debug?(message: string, fields?: Record<string, unknown>): void;
	info?(message: string, fields?: Record<string, unknown>): void;
	warn?(message: string, fields?: Record<string, unknown>): void;
	error?(message: string, fields?: Record<string, unknown>): void;
}

export interface GeminiAdapterOptions {
	fetch?: FetchLike;
	clock?: Clock;
	/** Egress probe injection; defaults to the HTTP probe inside the gate. */
	egressProbe?: EgressProbe;
	/** Catalog refresh period; defaults to 5 minutes. */
	refreshIntervalMs?: number;
	/** Discovery request timeout; defaults to 15 seconds. */
	discoveryTimeoutMs?: number;
	logger?: GeminiLogger;
}

interface ActiveStream {
	controller: AbortController;
	/** Set when the abort came from egress drift rather than the client. */
	drift: boolean;
}

const SYSTEM_CLOCK: Clock = {
	now: () => Date.now(),
	isoNow: () => new Date().toISOString(),
	sleep: (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)),
};

const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

/**
 * Inbound headers never forwarded upstream: framing owned by the runtime,
 * hop-by-hop headers, cookies, and every client credential carrier. The
 * upstream credential is applied afterwards by `applyAuth`.
 */
const NEVER_FORWARDED_HEADERS: ReadonlySet<string> = new Set([
	...HOP_BY_HOP_HEADERS,
	"authorization",
	"x-goog-api-key",
	"x-api-key",
	"api-key",
	"anthropic-api-key",
	"cookie",
	"host",
	"content-length",
	"expect",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function anySignal(signals: readonly AbortSignal[]): AbortSignal {
	if (typeof AbortSignal.any === "function") return AbortSignal.any([...signals]);
	const controller = new AbortController();
	for (const signal of signals) {
		if (signal.aborted) {
			controller.abort(signal.reason);
			break;
		}
		signal.addEventListener("abort", () => controller.abort(signal.reason), { once: true });
	}
	return controller.signal;
}

function jsonResponse(
	status: number,
	code: string,
	message: string,
	extraHeaders?: Record<string, string>,
): Response {
	const headers = new Headers({ "content-type": "application/json" });
	for (const [name, value] of Object.entries(extraHeaders ?? {})) headers.set(name, value);
	return new Response(JSON.stringify({ error: { message, type: "omp_remote_error", code } }), {
		status,
		headers,
	});
}

async function cancelBody(response: Response): Promise<void> {
	if (response.body === null) return;
	try {
		await response.body.cancel();
	} catch {
		// Body already consumed or closed.
	}
}

/** Raised while streaming a request body past the configured size cap. */
class BodyTooLargeError extends Error {
	constructor() {
		super("request body too large");
		this.name = "BodyTooLargeError";
	}
}

/**
 * Wrap a request body so at most `maxBytes` reach the upstream. Exceeding the
 * cap errors the stream; the adapter maps that to 413 when fetch surfaces it.
 */
function capBodyStream(
	source: ReadableStream<Uint8Array>,
	maxBytes: number,
	onExceeded: () => void,
): ReadableStream<Uint8Array> {
	const reader = source.getReader();
	let total = 0;
	return new ReadableStream<Uint8Array>({
		async pull(controller) {
			let chunk: Awaited<ReturnType<typeof reader.read>>;
			try {
				chunk = await reader.read();
			} catch (error) {
				controller.error(error);
				return;
			}
			if (chunk.done) {
				controller.close();
				return;
			}
			total += chunk.value.byteLength;
			if (total > maxBytes) {
				onExceeded();
				await reader.cancel().catch(() => undefined);
				controller.error(new BodyTooLargeError());
				return;
			}
			controller.enqueue(chunk.value);
		},
		cancel(reason) {
			return reader.cancel(reason).catch(() => undefined);
		},
	});
}

/**
 * Join a `/v1beta/...` path onto the upstream base URL. A base that already
 * ends in `/v1beta` (the Generative Language API convention) is not doubled.
 */
export function joinGeminiUrl(baseUrl: string, upstreamPath: string, search: string): string {
	const base = new URL(baseUrl);
	let prefix = base.pathname.replace(/\/+$/, "");
	if (prefix.endsWith("/v1beta")) prefix = prefix.slice(0, -"/v1beta".length);
	return `${base.origin}${prefix}${upstreamPath}${search}`;
}

function upstreamPathFor(route: NonNullable<ReturnType<typeof matchGeminiRoute>>): string {
	switch (route.kind) {
		case "listModels":
			return "/v1beta/models";
		case "getModel":
			return `/v1beta/models/${route.model}`;
		case "generateContent":
			return `/v1beta/models/${route.model}:generateContent`;
		case "streamGenerateContent":
			return `/v1beta/models/${route.model}:streamGenerateContent`;
	}
}

/** Parse a Gemini `ListModels` payload (`{ models: [{ name: "models/..." }] }`). */
function parseGeminiModels(payload: unknown, upstream: UpstreamConfig): ExposedModel[] {
	if (!isRecord(payload)) throw new Error("discovery payload is not an object");
	const list = payload.models;
	if (!Array.isArray(list)) throw new Error("discovery payload has no models array");
	const models: ExposedModel[] = [];
	const seen = new Set<string>();
	for (const item of list) {
		if (!isRecord(item)) continue;
		const name = typeof item.name === "string" ? item.name.trim() : "";
		const id = name.startsWith("models/") ? name.slice("models/".length) : name;
		if (id.length === 0 || seen.has(id)) continue;
		seen.add(id);
		const spec: RemoteModelSpec = { id };
		if (typeof item.displayName === "string" && item.displayName.trim().length > 0) {
			spec.name = item.displayName.trim();
		}
		if (
			typeof item.inputTokenLimit === "number" &&
			Number.isInteger(item.inputTokenLimit) &&
			item.inputTokenLimit > 0
		) {
			spec.contextWindow = item.inputTokenLimit;
		}
		if (
			typeof item.outputTokenLimit === "number" &&
			Number.isInteger(item.outputTokenLimit) &&
			item.outputTokenLimit > 0
		) {
			spec.maxTokens = item.outputTokenLimit;
		}
		models.push(toExposedModel(upstream, spec, upstream.models.prefix));
	}
	return models;
}

class GeminiPassthroughAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type = "forward" as const;

	private readonly config: UpstreamConfig;
	private readonly fetchImpl: FetchLike;
	private readonly clock: Clock;
	private readonly logger: GeminiLogger;
	private readonly refreshIntervalMs: number;
	private readonly discoveryTimeoutMs: number;
	private readonly egress: ReturnType<typeof createEgressGate>;

	private models: ExposedModel[] = [];
	private state: UpstreamState = "stopped";
	private lastError: string | undefined;
	private checkedAt: string | null = null;
	private lastDiscoveryOkAt: number | null = null;
	private lastDiscoveryError: string | null = null;

	private running = false;
	private started = false;
	private refreshLoopPromise: Promise<void> | null = null;
	private stopPromise: Promise<void> = Promise.resolve();
	private resolveStop: (() => void) | null = null;
	private unsubscribeDrift: (() => void) | null = null;
	private readonly active = new Set<ActiveStream>();

	constructor(config: UpstreamConfig, options: GeminiAdapterOptions = {}) {
		if (config.type !== "forward" || config.wire !== "gemini") {
			throw new Error('createGeminiAdapter: expected a forward upstream with wire "gemini"');
		}
		this.config = config;
		this.id = config.id;
		this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.logger = options.logger ?? {};
		this.refreshIntervalMs = options.refreshIntervalMs ?? DEFAULT_REFRESH_INTERVAL_MS;
		this.discoveryTimeoutMs = options.discoveryTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
		this.egress = createEgressGate(config.egress, undefined, {
			probe: options.egressProbe,
			clock: options.clock,
		});
	}

	async start(): Promise<void> {
		if (this.started) return;
		this.state = "starting";
		this.running = true;
		this.stopPromise = new Promise<void>(resolve => {
			this.resolveStop = resolve;
		});
		this.unsubscribeDrift = this.egress.onDrift(verdict => this.handleDrift(verdict));
		try {
			await this.egress.start();
		} catch {
			// Watcher startup must never take the upstream down; status reports it.
		}
		await this.refreshModels();
		this.started = true;
		this.refreshLoopPromise = this.refreshLoop().finally(() => {
			this.refreshLoopPromise = null;
		});
		this.recomputeState();
	}

	async stop(): Promise<void> {
		this.running = false;
		this.resolveStop?.();
		this.resolveStop = null;
		this.unsubscribeDrift?.();
		this.unsubscribeDrift = null;
		this.abortActive(false);
		const loop = this.refreshLoopPromise;
		if (loop) await loop.catch(() => {});
		try {
			await this.egress.stop();
		} catch {
			// Shutdown is best-effort.
		}
		this.started = false;
		this.state = "stopped";
		this.checkedAt = this.clock.isoNow();
	}

	status(): UpstreamStatus {
		this.recomputeState();
		const status: UpstreamStatus = {
			id: this.id,
			type: this.type,
			state: this.state,
			healthy: this.state === "ready",
			modelCount: this.models.length,
			checkedAt: this.checkedAt,
			egress: this.egress.status(),
		};
		if (this.lastError !== undefined) status.lastError = this.lastError;
		return status;
	}

	/**
	 * Static entries are the canonical metadata; discover configs list the
	 * upstream `/v1beta/models` and keep the last good catalog on failure.
	 */
	async refreshModels(): Promise<ExposedModel[]> {
		this.checkedAt = this.clock.isoNow();
		if (this.config.models.source === "static") {
			this.models = staticExposedModels(this.config);
			this.recomputeState();
			return this.models;
		}
		try {
			const discovered = await this.discoverModels();
			if (discovered.length > 0) {
				this.models = discovered;
				this.lastDiscoveryOkAt = this.clock.now();
				this.lastDiscoveryError = null;
				this.log("info", "Gemini model discovery succeeded", {
					upstream: this.id,
					models: discovered.length,
				});
			} else {
				this.lastDiscoveryError = "upstream_unreachable";
				this.log("warn", "Gemini model discovery returned no models", { upstream: this.id });
			}
		} catch (error) {
			this.lastDiscoveryError = "upstream_unreachable";
			this.log("warn", "Gemini model discovery failed; using fallback", {
				upstream: this.id,
				fallbackModels: this.models.length,
				error: error instanceof Error ? error.name : "unknown",
			});
		}
		this.recomputeState();
		return this.models;
	}

	async handle(req: Request, ctx: RequestContext): Promise<Response> {
		const url = new URL(req.url);
		const route = matchGeminiRoute(url.pathname);
		if (route === null) return jsonResponse(404, "unknown_route", "unsupported Gemini route");
		const readRoute = route.kind === "listModels" || route.kind === "getModel";
		if (readRoute ? req.method !== "GET" : req.method !== "POST") {
			return jsonResponse(405, "method_not_allowed", "method not allowed", { allow: readRoute ? "GET" : "POST" });
		}
		const query = validateGeminiQuery(url.search);
		if (!query.ok) return jsonResponse(400, "invalid_query", "only the alt=sse query parameter is allowed");
		if (ctx.signal.aborted) return jsonResponse(499, "client_aborted", "client closed the request");
		if (this.state === "stopped") return jsonResponse(503, "upstream_stopped", "upstream adapter is stopped");

		// Egress: `enforce` gates every request; `monitor` observes only.
		const gateCheck = await this.egress.ensure();
		if (!gateCheck.ok) {
			const reason = gateCheck.reason ?? "egress_probe_failed";
			this.lastError = reason;
			this.checkedAt = this.clock.isoNow();
			this.recomputeState();
			return jsonResponse(503, reason, "request refused by the egress gate", {
				"x-omp-gate-reason": reason,
			});
		}

		let headers: Headers;
		try {
			headers = this.buildUpstreamHeaders(req.headers);
		} catch {
			return jsonResponse(502, "upstream_auth_missing", "upstream credential is not configured");
		}

		const target = joinGeminiUrl(this.config.baseUrl, upstreamPathFor(route), query.search);
		const limit = this.bodyLimit(ctx);

		// Reject a declared oversized body before touching the stream.
		if (!readRoute) {
			const declared = req.headers.get("content-length");
			if (declared !== null) {
				const length = Number(declared);
				if (Number.isFinite(length) && length > limit) {
					return jsonResponse(413, "body_too_large", "request body too large");
				}
			}
		}

		const entry: ActiveStream = { controller: new AbortController(), drift: false };
		this.active.add(entry);
		const release = () => {
			this.active.delete(entry);
		};
		entry.controller.signal.addEventListener("abort", release, { once: true });

		let tooLarge = false;
		let body: ReadableStream<Uint8Array> | undefined;
		if (!readRoute && req.body !== null) {
			body = capBodyStream(req.body, limit, () => {
				tooLarge = true;
			});
		}

		const startedAt = this.clock.now();
		try {
			const upstream = await this.fetchImpl(target, {
				method: readRoute ? "GET" : "POST",
				headers,
				...(body === undefined ? {} : { body }),
				signal: anySignal([ctx.signal, req.signal, entry.controller.signal]),
				// Never replay an injected credential to a redirect target, and
				// never disable TLS verification (Bun validates by default).
				redirect: "manual",
			});
			this.log("info", "forwarded Gemini request", {
				upstream: this.id,
				client: ctx.clientId,
				model: ctx.model.id,
				status: upstream.status,
				durationMs: this.clock.now() - startedAt,
			});
			return this.wrapResponse(upstream, release);
		} catch (error) {
			release();
			if (tooLarge || error instanceof BodyTooLargeError) {
				return jsonResponse(413, "body_too_large", "request body too large");
			}
			if (entry.drift) {
				return jsonResponse(503, "egress_ip_drift", "request aborted by the egress gate", {
					"x-omp-gate-reason": "egress_ip_drift",
				});
			}
			if (ctx.signal.aborted || req.signal.aborted) {
				return jsonResponse(499, "client_aborted", "client closed the request");
			}
			// Catalog reads fall back to static metadata when the upstream is
			// unreachable; generation requests always surface the failure.
			if (readRoute) {
				const fallback = this.staticFallback(route);
				if (fallback !== null) {
					this.log("warn", "Gemini read fell back to static metadata", {
						upstream: this.id,
						route: route.kind,
						error: error instanceof Error ? error.name : "unknown",
					});
					return fallback;
				}
			}
			this.lastError = "upstream_unreachable";
			this.checkedAt = this.clock.isoNow();
			this.log("warn", "Gemini upstream request failed", {
				upstream: this.id,
				model: ctx.model.id,
				error: error instanceof Error ? error.name : "unknown",
				durationMs: this.clock.now() - startedAt,
			});
			return jsonResponse(502, "upstream_unreachable", "upstream request failed");
		}
	}

	/* --------------------------------------------------------------------- */
	/* Internals                                                              */
	/* --------------------------------------------------------------------- */

	private bodyLimit(ctx: RequestContext): number {
		const limit = ctx.maxBodyBytes;
		return limit === undefined || !Number.isFinite(limit) || limit <= 0 ? Number.MAX_SAFE_INTEGER : limit;
	}

	private buildUpstreamHeaders(incoming: Headers): Headers {
		const connectionTokens = new Set(
			(incoming.get("connection") ?? "")
				.split(",")
				.map(token => token.trim().toLowerCase())
				.filter(token => token.length > 0),
		);
		const headers = new Headers();
		for (const [name, value] of incoming) {
			const lower = name.toLowerCase();
			if (NEVER_FORWARDED_HEADERS.has(lower) || connectionTokens.has(lower)) continue;
			headers.set(name, value);
		}
		this.applyAuth(headers);
		return headers;
	}

	/** Replace every client credential carrier with the configured upstream one. */
	private applyAuth(headers: Headers): void {
		headers.delete("authorization");
		headers.delete("x-goog-api-key");
		headers.delete("x-api-key");
		const auth = this.config.auth;
		if (auth.type === "none") return;
		const token = process.env[auth.tokenEnv];
		if (!token) throw new Error("upstream token env is empty");
		if (auth.type === "bearer") {
			headers.set("authorization", /^bearer\s/i.test(token) ? token : `Bearer ${token}`);
			return;
		}
		headers.delete(auth.header);
		headers.set(auth.header, token);
	}

	private staticEntries(): RemoteModelSpec[] {
		return this.config.models.source === "static" ? this.config.models.entries : [];
	}

	private staticModelJson(spec: RemoteModelSpec): Record<string, unknown> {
		const json: Record<string, unknown> = {
			name: `models/${spec.id}`,
			displayName: spec.name ?? spec.id,
			supportedGenerationMethods: ["generateContent", "streamGenerateContent"],
		};
		if (spec.contextWindow !== undefined) json.inputTokenLimit = spec.contextWindow;
		if (spec.maxTokens !== undefined) json.outputTokenLimit = spec.maxTokens;
		return json;
	}

	/** Static metadata fallback for read routes; null when nothing is configured. */
	private staticFallback(route: NonNullable<ReturnType<typeof matchGeminiRoute>>): Response | null {
		const entries = this.staticEntries();
		if (entries.length === 0) return null;
		if (route.kind === "listModels") {
			return Response.json({ models: entries.map(spec => this.staticModelJson(spec)) });
		}
		if (route.kind === "getModel") {
			const spec = entries.find(entry => entry.id === route.model);
			return spec === undefined ? null : Response.json(this.staticModelJson(spec));
		}
		return null;
	}

	private async discoverModels(): Promise<ExposedModel[]> {
		const models = this.config.models;
		if (models.source !== "discover") return staticExposedModels(this.config);
		const discoveryPath = models.discoveryPath || GEMINI_DEFAULT_DISCOVERY_PATH;
		const target = joinGeminiUrl(this.config.baseUrl, discoveryPath, "");
		const headers = new Headers({ accept: "application/json" });
		this.applyAuth(headers);
		const response = await this.fetchImpl(target, {
			method: "GET",
			headers,
			redirect: "manual",
			signal: AbortSignal.timeout(this.discoveryTimeoutMs),
		});
		if (!response.ok) {
			await cancelBody(response);
			throw new Error(`discovery HTTP ${response.status}`);
		}
		const payload: unknown = await response.json();
		return parseGeminiModels(payload, this.config);
	}

	/** Stream an upstream response through unchanged; release on end/error. */
	private wrapResponse(upstream: Response, release: () => void): Response {
		const headers = new Headers(upstream.headers);
		// fetch may already have decoded the body; stale framing headers would lie.
		headers.delete("content-encoding");
		headers.delete("content-length");
		for (const name of HOP_BY_HOP_HEADERS) headers.delete(name);

		if (upstream.body === null) {
			release();
			return new Response(null, { status: upstream.status, statusText: upstream.statusText, headers });
		}
		const reader = upstream.body.getReader();
		const stream = new ReadableStream<Uint8Array>({
			async pull(controller) {
				try {
					const { done, value } = await reader.read();
					if (done) {
						release();
						controller.close();
						return;
					}
					controller.enqueue(value);
				} catch (error) {
					release();
					controller.error(error);
				}
			},
			cancel(reason) {
				release();
				return reader.cancel(reason);
			},
		});
		return new Response(stream, { status: upstream.status, statusText: upstream.statusText, headers });
	}

	private handleDrift(verdict: { ok: boolean; reason?: string }): void {
		this.checkedAt = this.clock.isoNow();
		if (verdict.ok) return;
		this.lastError = verdict.reason ?? "egress_probe_failed";
		// `monitor` only observes; `enforce` tears down live streams on drift.
		if (this.config.egress.policy === "enforce") {
			const aborted = this.active.size;
			this.abortActive(true);
			this.log("warn", "egress drift; aborted active Gemini streams", {
				upstream: this.id,
				reason: this.lastError,
				aborted,
			});
		}
		this.recomputeState();
	}

	private abortActive(drift: boolean): void {
		for (const entry of Array.from(this.active)) {
			entry.drift = drift;
			entry.controller.abort();
		}
		this.active.clear();
	}

	private modelsReady(now: number): boolean {
		if (this.config.models.source === "static") return this.models.length > 0;
		if (this.lastDiscoveryOkAt === null) return false;
		const window = Math.max(this.refreshIntervalMs * 2, 60_000);
		return now - this.lastDiscoveryOkAt <= window;
	}

	private refreshLoop(): Promise<void> {
		const interval = this.refreshIntervalMs;
		if (!(interval > 0)) return Promise.resolve();
		return (async () => {
			while (this.running) {
				const stop = this.stopPromise;
				const woke = await Promise.race([this.clock.sleep(interval).then(() => false), stop.then(() => true)]);
				if (woke || !this.running) return;
				try {
					await this.refreshModels();
				} catch {
					// refreshModels is already defensive; keep the loop alive.
				}
			}
		})();
	}

	private recomputeState(): void {
		if (this.state === "stopped") return;
		const now = this.clock.now();
		const egress = this.egress.status() as EgressGateStatus;
		const enforce = this.config.egress.policy === "enforce";
		const egressOk =
			!enforce || egress.state === "ok" || (egress.state === "probe_failed" && !this.config.egress.failClosed);
		if (enforce && !egressOk) {
			this.state = "degraded";
			this.lastError = egress.state === "drift" ? "egress_ip_drift" : "egress_probe_failed";
			return;
		}
		if (!this.modelsReady(now)) {
			this.state = "degraded";
			this.lastError = this.lastDiscoveryError ?? "upstream_unreachable";
			return;
		}
		this.state = "ready";
		this.lastError = undefined;
	}

	private log(level: "debug" | "info" | "warn" | "error", message: string, fields?: Record<string, unknown>): void {
		this.logger[level]?.(message, fields);
	}
}

/** Build the passthrough adapter for one normalized `wire: "gemini"` config. */
export function createGeminiAdapter(config: UpstreamConfig, options: GeminiAdapterOptions = {}): UpstreamAdapter {
	return new GeminiPassthroughAdapter(config, options);
}
