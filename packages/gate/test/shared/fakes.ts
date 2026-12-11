/**
 * Deterministic fakes for shared gate tests: clock, egress probe, tunnel
 * registry, and fetch. No real network or timers are required.
 */

import type { FetchLike } from "../../src/shared/interfaces";
import type {
	Clock,
	EgressProbe,
	EgressProbeRequest,
	EgressProbeResult,
	TunnelCloseReason,
	TunnelHandle,
	TunnelInfo,
	TunnelRegistry,
} from "../../src/shared/types";

export async function flushMicrotasks(rounds = 8): Promise<void> {
	for (let i = 0; i < rounds; i++) await Promise.resolve();
}

/** Real macrotask hop so fake timers and promise chains settle in tests. */
export function tick(): Promise<void> {
	return new Promise<void>(resolve => setTimeout(resolve, 0));
}

export class FakeClock implements Clock {
	private current: number;
	private sleepers: Array<{ at: number; resolve: () => void }> = [];

	constructor(startIso = "2026-12-10T00:00:00.000Z") {
		this.current = Date.parse(startIso);
	}

	now(): number {
		return this.current;
	}

	isoNow(): string {
		return new Date(this.current).toISOString();
	}

	sleep(ms: number): Promise<void> {
		return new Promise<void>(resolve => {
			this.sleepers.push({ at: this.current + ms, resolve });
		});
	}

	get pendingSleeps(): number {
		return this.sleepers.length;
	}

	/** Advance time and resolve every sleeper that is now due. */
	async advance(ms: number): Promise<void> {
		this.current += ms;
		const due = this.sleepers.filter(sleeper => sleeper.at <= this.current);
		this.sleepers = this.sleepers.filter(sleeper => sleeper.at > this.current);
		for (const sleeper of due) sleeper.resolve();
		await flushMicrotasks();
	}
}

/** Clock whose sleeps resolve immediately; for collectors that poll DNS state. */
export class InstantClock implements Clock {
	private current: number;

	constructor(startIso = "2026-12-10T00:00:00.000Z") {
		this.current = Date.parse(startIso);
	}

	now(): number {
		return this.current;
	}

	isoNow(): string {
		return new Date(this.current).toISOString();
	}

	async sleep(ms: number): Promise<void> {
		this.current += ms;
	}
}

export type ProbeOutcome = EgressProbeResult | Error | (() => Promise<EgressProbeResult>);

export class FakeEgressProbe implements EgressProbe {
	readonly calls: EgressProbeRequest[] = [];
	readonly queue: ProbeOutcome[] = [];
	fallback: ProbeOutcome | null = null;

	enqueue(outcome: ProbeOutcome): this {
		this.queue.push(outcome);
		return this;
	}

	async probe(request: EgressProbeRequest): Promise<EgressProbeResult> {
		this.calls.push(request);
		const outcome = this.queue.shift() ?? this.fallback;
		if (!outcome) throw new Error("FakeEgressProbe has no queued result");
		if (outcome instanceof Error) throw outcome;
		return typeof outcome === "function" ? outcome() : outcome;
	}
}

export function egressOk(
	ip: string,
	options: { url?: string | null; at?: string; asn?: number } = {},
): EgressProbeResult & { asn?: number } {
	return {
		ok: true,
		ip,
		url: options.url === undefined ? "https://trace.example/cdn-cgi/trace" : options.url,
		at: options.at ?? "2026-12-10T00:00:00.000Z",
		error: null,
		...(options.asn === undefined ? {} : { asn: options.asn }),
	};
}

export function egressFailed(error = "probe timeout", url: string | null = null): EgressProbeResult {
	return { ok: false, ip: null, url, at: "2026-12-10T00:00:00.000Z", error };
}

export class FakeTunnelRegistry implements TunnelRegistry {
	readonly closeAllCalls: TunnelCloseReason[] = [];
	private tunnels = new Map<string, TunnelHandle>();

	get size(): number {
		return this.tunnels.size;
	}

	register(tunnel: TunnelHandle): () => void {
		this.tunnels.set(tunnel.info.id, tunnel);
		return () => {
			this.tunnels.delete(tunnel.info.id);
		};
	}

	get(id: string): TunnelHandle | null {
		return this.tunnels.get(id) ?? null;
	}

	list(): TunnelInfo[] {
		return [...this.tunnels.values()].map(tunnel => tunnel.info);
	}

	closeAll(reason: TunnelCloseReason): number {
		this.closeAllCalls.push(reason);
		const count = this.tunnels.size;
		this.tunnels.clear();
		return count;
	}
}

export function makeTunnel(id: string, host = "api.example.com", port = 443): TunnelHandle {
	const info: TunnelInfo = {
		id,
		target: { host, port },
		provider: "test",
		openedAt: "2026-12-10T00:00:00.000Z",
		bytesUp: 0,
		bytesDown: 0,
	};
	return { info, close: () => {} };
}

export interface FetchCall {
	url: string;
	init: RequestInit | undefined;
}

export type FakeFetchHandler = (url: string, init: RequestInit | undefined) => Response | Promise<Response>;

function requestUrl(input: unknown): string {
	if (typeof input === "string") return input;
	if (input instanceof URL) return input.href;
	const candidate = input as { url?: unknown };
	return typeof candidate?.url === "string" ? candidate.url : String(input);
}

export function createFakeFetch(handler: FakeFetchHandler): { fetch: FetchLike; calls: FetchCall[] } {
	const calls: FetchCall[] = [];
	const fetchImpl = (async (input: unknown, init?: RequestInit) => {
		const url = requestUrl(input);
		calls.push({ url, init });
		return handler(url, init);
	}) as FetchLike;
	return { fetch: fetchImpl, calls };
}

export function jsonResponse(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: { "content-type": "application/json" },
	});
}

export function textResponse(text: string, status = 200): Response {
	return new Response(text, { status, headers: { "content-type": "text/plain" } });
}

export function emptyResponse(status = 404): Response {
	return new Response(null, { status });
}
