/**
 * Per-upstream egress gate.
 *
 * Thin policy wrapper around the gate package's `createIpWatcher`: the watcher
 * owns probing, freshness, drift detection, and fail-closed verdicts; this
 * module applies the upstream `policy` (`enforce` / `monitor` / `off`),
 * exposes a sanitized status snapshot (no probe URLs), and forwards drift
 * events so adapters can abort live streams.
 */

import { HttpEgressProbe } from "@oh-my-pi/omp-gate/container/probe";
import { createIpWatcher, type DriftListener } from "@oh-my-pi/omp-gate/shared/ip-watch";
import type {
	Clock,
	EgressConfig,
	EgressProbe,
	EgressProbeState,
	EgressVerdict,
} from "@oh-my-pi/omp-gate/shared/types";
import type { EgressCheck, EgressGate, EgressPolicy, UpstreamEgressConfig } from "./shared/types";

/** Injection points; production defaults probe over HTTP with the system clock. */
export interface EgressGateOptions {
	probe?: EgressProbe;
	clock?: Clock;
	/** Passed through to the watcher; defaults to `intervalMs` clamped to [1s, 60s]. */
	probeTimeoutMs?: number;
}

/** Sanitized egress snapshot safe to embed in `/state` documents. */
export interface EgressGateStatus {
	policy: EgressPolicy;
	state: EgressProbeState | "off";
	allowed: boolean;
	ip: string | null;
	checkedAt: string | null;
	expiresAt: string | null;
	stale: boolean;
	problems: string[];
}

/** Gate contract plus lifecycle and drift hooks used by adapters. */
export interface UpstreamEgressGate extends EgressGate {
	readonly policy: EgressPolicy;
	start(): Promise<void>;
	ensure(): Promise<EgressCheck>;
	status(): EgressGateStatus;
	stop(): Promise<void>;
	onDrift(listener: DriftListener): () => void;
}

const OFF_STATUS: EgressGateStatus = {
	policy: "off",
	state: "off",
	allowed: true,
	ip: null,
	checkedAt: null,
	expiresAt: null,
	stale: false,
	problems: [],
};

class EgressGateImpl implements UpstreamEgressGate {
	readonly policy: EgressPolicy;
	private readonly watcher: ReturnType<typeof createIpWatcher> | null;

	constructor(config: UpstreamEgressConfig, expected: readonly string[] | undefined, options: EgressGateOptions) {
		this.policy = config.policy;
		if (config.policy === "off") {
			this.watcher = null;
			return;
		}
		const watcherConfig: EgressConfig = {
			probeUrls: [...config.probeUrls],
			allowed: [...config.allowed],
			intervalMs: config.intervalMs,
			freshnessMs: config.freshnessMs,
			failClosed: config.failClosed,
		};
		const probe = options.probe ?? new HttpEgressProbe({ clock: options.clock });
		this.watcher = createIpWatcher({
			config: watcherConfig,
			probe,
			clock: options.clock,
			expected,
			probeTimeoutMs: options.probeTimeoutMs,
		});
	}

	async start(): Promise<void> {
		if (!this.watcher) return;
		await this.watcher.start();
	}

	/**
	 * Verdict for one client request. `monitor` refreshes the cache but always
	 * passes (the reason is still reported for logging); `enforce` refuses when
	 * the watcher says the egress is not acceptable.
	 */
	async ensure(): Promise<EgressCheck> {
		if (!this.watcher) return { ok: true };
		const verdict = await this.watcher.ensure();
		if (this.policy === "monitor") {
			return verdict.ok ? { ok: true } : { ok: true, reason: verdict.reason };
		}
		if (verdict.ok) return { ok: true };
		return { ok: false, reason: verdict.reason ?? "egress_probe_failed" };
	}

	status(): EgressGateStatus {
		if (!this.watcher) return { ...OFF_STATUS, problems: [] };
		const current = this.watcher.status();
		return {
			policy: this.policy,
			state: current.state,
			allowed: current.allowed,
			ip: current.ip,
			checkedAt: current.checkedAt,
			expiresAt: current.expiresAt,
			stale: current.stale,
			problems: [...current.problems],
		};
	}

	onDrift(listener: DriftListener): () => void {
		if (!this.watcher) return () => {};
		return this.watcher.onDrift(listener);
	}

	async stop(): Promise<void> {
		if (!this.watcher) return;
		await this.watcher.stop();
	}
}

/**
 * Build the egress gate for one upstream.
 *
 * @param config   Normalized `egress` section (`policy`, probe URLs, allow-list).
 * @param expected Overrides `config.allowed` for allow-list matching.
 * @param options  Probe/clock injection; production uses `HttpEgressProbe`.
 */
export function createEgressGate(
	config: UpstreamEgressConfig,
	expected?: readonly string[],
	options: EgressGateOptions = {},
): UpstreamEgressGate {
	return new EgressGateImpl(config, expected, options);
}

export type { EgressVerdict };
