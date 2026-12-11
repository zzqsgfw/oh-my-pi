/**
 * HTTP egress probe: asks the configured trace/ip-echo endpoints which IP the
 * internet sees. The gate only needs the IP string; endpoints are tried in
 * order and the first well-formed answer wins.
 */

import * as net from "node:net";
import type { FetchLike } from "../shared/interfaces";
import {
	type Clock,
	type EgressProbe,
	type EgressProbeRequest,
	type EgressProbeResult,
	SYSTEM_CLOCK,
} from "../shared/types";

export interface HttpEgressProbeOptions {
	fetch?: FetchLike;
	clock?: Clock;
	/** Per-request timeout when the caller does not pass one. */
	timeoutMs?: number;
}

function extractIp(body: string): string | null {
	const trimmed = body.trim();
	if (net.isIP(trimmed)) return trimmed;
	try {
		const data = JSON.parse(trimmed) as Record<string, unknown>;
		for (const key of ["ip", "origin", "query", "address", "YourFacingIP", "yourFacingIp"]) {
			const value = data[key];
			if (typeof value === "string" && net.isIP(value.trim())) return value.trim();
		}
	} catch {
		// not JSON; fall through to trace parsing
	}
	for (const line of trimmed.split(/\r?\n/)) {
		const match = /^\s*ip\s*=\s*(\S+)\s*$/.exec(line);
		if (match && net.isIP(match[1])) return match[1];
	}
	return null;
}

function combineSignals(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
	const timeout = AbortSignal.timeout(timeoutMs);
	if (!signal) return timeout;
	if (typeof AbortSignal.any === "function") return AbortSignal.any([signal, timeout]);
	const controller = new AbortController();
	const abort = () => controller.abort();
	if (signal.aborted || timeout.aborted) abort();
	else {
		signal.addEventListener("abort", abort, { once: true });
		timeout.addEventListener("abort", abort, { once: true });
	}
	return controller.signal;
}

export class HttpEgressProbe implements EgressProbe {
	private readonly fetchImpl: FetchLike;
	private readonly clock: Clock;
	private readonly timeoutMs: number;

	constructor(options: HttpEgressProbeOptions = {}) {
		this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.timeoutMs = options.timeoutMs ?? 8000;
	}

	async probe(request: EgressProbeRequest): Promise<EgressProbeResult> {
		const at = this.clock.isoNow();
		const urls = request.urls.filter(url => url.trim().length > 0);
		if (urls.length === 0) {
			return { ok: false, ip: null, url: null, at, error: "no probe URLs configured" };
		}
		const timeoutMs = request.timeoutMs > 0 ? request.timeoutMs : this.timeoutMs;
		const errors: string[] = [];
		for (const url of urls) {
			try {
				const response = await this.fetchImpl(url, {
					redirect: "follow",
					headers: { "cache-control": "no-store", "user-agent": "omp-gate" },
					signal: combineSignals(request.signal, timeoutMs),
				});
				if (!response.ok) {
					errors.push(`${url}: HTTP ${response.status}`);
					continue;
				}
				const body = await response.text();
				const ip = extractIp(body);
				if (ip) return { ok: true, ip, url, at: this.clock.isoNow(), error: null };
				errors.push(`${url}: no IP in response`);
			} catch (error) {
				errors.push(`${url}: ${error instanceof Error ? error.message : String(error)}`);
			}
		}
		return { ok: false, ip: null, url: null, at: this.clock.isoNow(), error: errors.join("; ") };
	}
}
