/**
 * Refusal vocabulary shared by the container proxy and host tooling.
 *
 * The wire contract is a normal HTTP status plus `X-OMP-Gate-Reason`; the host
 * renders the same reason in `/ip-gate status`. Keeping the mapping here stops
 * the container and UI from drifting apart.
 */

import type { EgressStatus, GateMode, GateVerdict } from "./types";
import { type Clock, type RefusalEvent, type RefusalReason, REFUSAL_REASONS, SYSTEM_CLOCK } from "./types";

export function isRefusalReason(value: unknown): value is RefusalReason {
	return typeof value === "string" && (REFUSAL_REASONS as readonly string[]).includes(value);
}

export type RefusalCategory = "egress" | "purity" | "dns" | "trace" | "config" | "target";

export function refusalCategory(reason: RefusalReason): RefusalCategory {
	if (reason.startsWith("egress_")) return "egress";
	if (reason.startsWith("purity_")) return "purity";
	if (reason === "dns_leak") return "dns";
	if (reason.startsWith("trace_") || reason === "api_openai_unreachable") return "trace";
	if (reason === "config_invalid") return "config";
	return "target";
}

/**
 * HTTP status for a refused CONNECT. Drift/allow-list/target failures are
 * client-visible 403s (the design specifies 403 for `egress_ip_drift`);
 * "cannot verify right now" failures are 503s.
 */
export const REFUSAL_HTTP_STATUS: Readonly<Record<RefusalReason, number>> = {
	egress_ip_drift: 403,
	egress_probe_failed: 503,
	egress_not_allowed: 403,
	egress_stale: 503,
	purity_hard_flag: 403,
	purity_suspicious: 403,
	purity_risk: 403,
	purity_trust_score: 403,
	purity_country: 403,
	purity_source_missing: 403,
	dns_leak: 403,
	trace_mismatch: 403,
	trace_unreachable: 403,
	api_openai_unreachable: 403,
	config_invalid: 503,
	forbidden_target: 403,
};

export function refusalStatus(reason: RefusalReason): number {
	return REFUSAL_HTTP_STATUS[reason];
}

const REFUSAL_MESSAGES: Readonly<Record<RefusalReason, string>> = {
	egress_ip_drift: "egress IP is not in the allowed set",
	egress_probe_failed: "egress probe failed and the gate fails closed",
	egress_not_allowed: "egress IP is not allowed",
	egress_stale: "egress status is stale",
	purity_hard_flag: "IP purity hard flag is set",
	purity_suspicious: "IP purity source reports suspicious activity",
	purity_risk: "IP risk score is above the configured maximum",
	purity_trust_score: "IP trust score is below the configured minimum",
	purity_country: "IP country is not allowed",
	purity_source_missing: "a required purity source did not answer",
	dns_leak: "DNS leak check failed",
	trace_mismatch: "edge trace does not match the required location or flags",
	trace_unreachable: "edge trace could not be collected",
	api_openai_unreachable: "api.openai.com is unreachable",
	config_invalid: "gate config is invalid",
	forbidden_target: "CONNECT target is not allowed",
};

export function refusalMessage(reason: RefusalReason): string {
	return REFUSAL_MESSAGES[reason];
}

/** `on` refuses failed verdicts; `dry-run` records only; `off` never refuses. */
export function shouldRefuse(mode: GateMode, verdictOk: boolean): boolean {
	return mode === "on" && !verdictOk;
}

/** Reason implied by a cached egress status (used before the first probe). */
export function refusalReasonFromStatus(status: EgressStatus | null): RefusalReason | null {
	if (!status) return "egress_stale";
	if (status.state === "ok") return status.allowed ? null : "egress_not_allowed";
	if (status.state === "drift") return status.allowed ? null : "egress_ip_drift";
	if (status.state === "probe_failed") return "egress_probe_failed";
	return "egress_stale";
}

export function refusalReasonFromVerdict(verdict: GateVerdict | null): RefusalReason | null {
	if (!verdict || verdict.ok) return null;
	return verdict.reason ?? null;
}

export interface RefusalEventInput {
	reason: RefusalReason;
	target?: string | null;
	provider?: string | null;
	problems?: readonly string[];
	clock?: Clock;
}

export function createRefusalEvent(input: RefusalEventInput): RefusalEvent {
	const clock = input.clock ?? SYSTEM_CLOCK;
	return {
		at: clock.isoNow(),
		reason: input.reason,
		target: input.target ?? null,
		provider: input.provider ?? null,
		problems: [...new Set((input.problems ?? []).filter(problem => problem.length > 0))],
	};
}

/** `host:port` authority for a CONNECT target. */
export function formatTarget(host: string, port: number): string {
	return host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}
