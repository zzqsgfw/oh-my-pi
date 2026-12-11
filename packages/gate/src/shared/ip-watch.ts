/**
 * Egress IP watcher shared by the local gate and the host-uk self-check.
 *
 * The watcher is pure orchestration: all network I/O goes through the injected
 * `EgressProbe`, all time through the injected `Clock`. It owns the freshness
 * cache, drift transitions, fail-closed behavior, coalesced probes, and the
 * optional tunnel teardown hook.
 */

import { matchesAllowedEgress } from "./net";
import {
	type Clock,
	type EgressConfig,
	type EgressProbe,
	type EgressProbeResult,
	type EgressStatus,
	type EgressVerdict,
	type IpWatcher,
	type IpWatcherOptions,
	type RefusalReason,
	SYSTEM_CLOCK,
	type TunnelRegistry,
} from "./types";

export const DEFAULT_EGRESS_PROBE_TIMEOUT_MS = 10_000;

export interface CreateIpWatcherOptions extends IpWatcherOptions {
	/** Probe timeout; defaults to `egress.intervalMs` clamped to [1s, 60s]. */
	probeTimeoutMs?: number;
	/**
	 * Active tunnels killed when the watcher transitions from ok to not-ok.
	 * Not part of the foundation `IpWatcherOptions` (reported interface gap).
	 */
	tunnels?: TunnelRegistry;
}

export type DriftListener = (verdict: EgressVerdict) => void | Promise<void>;

interface Deferred {
	promise: Promise<void>;
	resolve: () => void;
}

function deferred(): Deferred {
	let resolve!: () => void;
	const promise = new Promise<void>(res => {
		resolve = res;
	});
	return { promise, resolve };
}

function probeAsn(result: EgressProbeResult): number | null {
	const value = (result as EgressProbeResult & { asn?: unknown }).asn;
	return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

export class EgressIpWatcher implements IpWatcher {
	readonly config: EgressConfig;
	readonly expected: readonly string[];
	readonly probeTimeoutMs: number;
	private readonly probe: EgressProbe;
	private readonly clock: Clock;
	private readonly onVerdict: IpWatcherOptions["onVerdict"];
	private readonly tunnels: TunnelRegistry | undefined;
	private current: EgressStatus;
	private lastVerdict: EgressVerdict | null = null;
	private listeners = new Set<DriftListener>();
	private inFlight: Promise<EgressVerdict> | null = null;
	private running = false;
	private loopPromise: Promise<void> | null = null;
	private stopDeferred: Deferred | null = null;
	private abort = new AbortController();

	constructor(options: CreateIpWatcherOptions) {
		this.config = options.config;
		this.probe = options.probe;
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.onVerdict = options.onVerdict;
		this.tunnels = options.tunnels;
		this.expected = [...(options.expected ?? options.config.allowed)]
			.map(entry => entry.trim())
			.filter(entry => entry.length > 0);
		const interval = this.config.intervalMs > 0 ? this.config.intervalMs : DEFAULT_EGRESS_PROBE_TIMEOUT_MS;
		this.probeTimeoutMs = options.probeTimeoutMs ?? Math.min(Math.max(interval, 1_000), 60_000);
		this.current = {
			state: "unknown",
			ip: null,
			allowed: false,
			url: null,
			checkedAt: null,
			expiresAt: null,
			stale: true,
			problems: ["egress probe pending"],
		};
	}

	async start(): Promise<EgressVerdict> {
		if (this.running) return this.ensure();
		this.running = true;
		this.stopDeferred = deferred();
		const verdict = await this.check();
		if (this.running) {
			this.loopPromise = this.pollLoop().finally(() => {
				this.loopPromise = null;
			});
		}
		return verdict;
	}

	async stop(): Promise<void> {
		this.running = false;
		this.stopDeferred?.resolve();
		this.stopDeferred = null;
		this.abort.abort();
		const inFlight = this.inFlight;
		if (inFlight) await inFlight.catch(() => {});
		const loop = this.loopPromise;
		if (loop) await loop.catch(() => {});
	}

	/** Force one probe; concurrent callers share the in-flight probe. */
	async check(): Promise<EgressVerdict> {
		if (this.inFlight) return this.inFlight;
		const promise = this.probeOnce();
		this.inFlight = promise;
		try {
			return await promise;
		} finally {
			if (this.inFlight === promise) this.inFlight = null;
		}
	}

	/** Fresh cached verdict, otherwise a probe. Fail-closed is applied here. */
	async ensure(): Promise<EgressVerdict> {
		if (this.lastVerdict && this.isFresh()) return this.lastVerdict;
		return this.check();
	}

	status(): EgressStatus {
		return { ...this.current, problems: [...this.current.problems], stale: !this.isFresh() };
	}

	onDrift(listener: DriftListener): () => void {
		this.listeners.add(listener);
		return () => {
			this.listeners.delete(listener);
		};
	}

	private probeSignal(): AbortSignal {
		if (this.abort.signal.aborted) this.abort = new AbortController();
		return this.abort.signal;
	}

	private isFresh(): boolean {
		const checkedAt = this.current.checkedAt;
		if (!checkedAt) return false;
		const parsed = Date.parse(checkedAt);
		return Number.isFinite(parsed) && this.clock.now() - parsed <= this.config.freshnessMs;
	}

	private async pollLoop(): Promise<void> {
		const interval = this.config.intervalMs;
		if (!(interval > 0)) return;
		const stop = this.stopDeferred?.promise ?? Promise.resolve();
		while (this.running) {
			const woke = await Promise.race([this.clock.sleep(interval).then(() => false), stop.then(() => true)]);
			if (woke || !this.running) return;
			try {
				await this.check();
			} catch {
				// check() only throws for listener/probe bugs; the next tick retries.
			}
		}
	}

	private async probeOnce(): Promise<EgressVerdict> {
		const previous = this.current;
		const signal = this.probeSignal();
		let result: EgressProbeResult | null = null;
		let failure: string | null = null;
		try {
			result = await this.probe.probe({
				urls: this.config.probeUrls,
				timeoutMs: this.probeTimeoutMs,
				signal,
			});
		} catch (error) {
			failure = errorMessage(error);
		}
		if (signal.aborted) {
			return this.lastVerdict ?? this.verdictFor(this.current);
		}
		const next = this.statusFromResult(result, failure);
		const verdict = this.verdictFor(next);
		this.current = next;
		this.lastVerdict = verdict;
		if (this.onVerdict) {
			try {
				this.onVerdict(verdict);
			} catch {
				// Observers must not break enforcement.
			}
		}
		// A probe failure is not an observed drift. With `failClosed: false` the
		// verdict is already `ok`, so it must not tear down live tunnels (the
		// caller only promised to refuse when the egress is unknown). An actual
		// wrong IP always tears tunnels down, including after a probe failure.
		if (next.state === "drift") {
			if (previous.state !== "drift") this.notifyDrift(verdict, next);
		} else if (previous.state === "ok" && next.state !== "ok") {
			if (!(next.state === "probe_failed" && !this.config.failClosed)) this.notifyDrift(verdict, next);
		}
		return verdict;
	}

	private statusFromResult(result: EgressProbeResult | null, failure: string | null): EgressStatus {
		const checkedAt = this.clock.isoNow();
		const expiresAt = new Date(this.clock.now() + this.config.freshnessMs).toISOString();
		if (!result || !result.ok || !result.ip) {
			const problem = failure ?? result?.error ?? "probe did not return an egress IP";
			return {
				state: "probe_failed",
				ip: null,
				allowed: false,
				url: result?.url ?? null,
				checkedAt,
				expiresAt,
				stale: false,
				problems: [problem],
			};
		}
		const asn = probeAsn(result);
		const allowed = matchesAllowedEgress(result.ip, this.expected, asn);
		return {
			state: allowed ? "ok" : "drift",
			ip: result.ip,
			allowed,
			url: result.url,
			checkedAt,
			expiresAt,
			stale: false,
			problems: allowed ? [] : [`egress IP ${result.ip} is not in egress.allowed`],
		};
	}

	private verdictFor(status: EgressStatus): EgressVerdict {
		if (status.state === "ok") return { ok: true, status };
		if (status.state === "probe_failed") {
			if (!this.config.failClosed) return { ok: true, status };
			return { ok: false, status, reason: "egress_probe_failed" };
		}
		if (status.state === "unknown") return { ok: false, status, reason: "egress_stale" };
		const reason: RefusalReason = this.expected.length === 0 ? "egress_not_allowed" : "egress_ip_drift";
		return { ok: false, status, reason };
	}

	private notifyDrift(verdict: EgressVerdict, status: EgressStatus): void {
		const reason: RefusalReason =
			verdict.reason ?? (status.state === "drift" ? "egress_ip_drift" : "egress_probe_failed");
		if (this.tunnels) {
			try {
				this.tunnels.closeAll(reason);
			} catch {
				// A broken tunnel hook must not mask the drift.
			}
		}
		for (const listener of Array.from(this.listeners)) {
			try {
				Promise.resolve(listener(verdict)).catch(() => {});
			} catch {
				// Listener failures are isolated.
			}
		}
	}
}

export function createIpWatcher(options: CreateIpWatcherOptions): EgressIpWatcher {
	return new EgressIpWatcher(options);
}
