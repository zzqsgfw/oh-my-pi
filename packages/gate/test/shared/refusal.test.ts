import { describe, expect, it } from "bun:test";
import {
	REFUSAL_HTTP_STATUS,
	createRefusalEvent,
	formatTarget,
	isRefusalReason,
	refusalCategory,
	refusalMessage,
	refusalReasonFromStatus,
	refusalReasonFromVerdict,
	refusalStatus,
	shouldRefuse,
} from "@oh-my-pi/omp-gate/shared/refusal";
import { GATE_MODES, REFUSAL_REASONS, type EgressStatus, type GateVerdict } from "@oh-my-pi/omp-gate/shared/types";
import { FakeClock } from "./fakes";

function egressStatus(overrides: Partial<EgressStatus> = {}): EgressStatus {
	return {
		state: "ok",
		ip: "203.0.113.7",
		allowed: true,
		url: "https://trace.example/cdn-cgi/trace",
		checkedAt: "2026-12-10T00:00:00.000Z",
		expiresAt: "2026-12-10T00:00:15.000Z",
		stale: false,
		problems: [],
		...overrides,
	};
}

function verdict(overrides: Partial<GateVerdict> = {}): GateVerdict {
	return {
		ok: true,
		mode: "on",
		checkedAt: "2026-12-10T00:00:00.000Z",
		fromCache: false,
		problems: [],
		warnings: [],
		egress: egressStatus(),
		traces: {},
		purity: null,
		dns: null,
		apiOpenai: true,
		...overrides,
	};
}

describe("refusal vocabulary", () => {
	it("recognizes every declared reason and rejects unknown values", () => {
		for (const reason of REFUSAL_REASONS) expect(isRefusalReason(reason)).toBe(true);
		expect(isRefusalReason("lock")).toBe(false);
		expect(isRefusalReason(42)).toBe(false);
		expect(Object.keys(REFUSAL_HTTP_STATUS).sort()).toEqual([...REFUSAL_REASONS].sort());
	});

	it("maps reasons to categories and HTTP statuses", () => {
		expect(refusalCategory("egress_ip_drift")).toBe("egress");
		expect(refusalCategory("purity_hard_flag")).toBe("purity");
		expect(refusalCategory("dns_leak")).toBe("dns");
		expect(refusalCategory("trace_mismatch")).toBe("trace");
		expect(refusalCategory("api_openai_unreachable")).toBe("trace");
		expect(refusalCategory("config_invalid")).toBe("config");
		expect(refusalCategory("forbidden_target")).toBe("target");

		expect(refusalStatus("egress_ip_drift")).toBe(403);
		expect(refusalStatus("egress_probe_failed")).toBe(503);
		expect(refusalStatus("config_invalid")).toBe(503);
		expect(refusalStatus("forbidden_target")).toBe(403);
		for (const reason of REFUSAL_REASONS) expect(refusalMessage(reason).length).toBeGreaterThan(0);
	});

	it("refuses only in on mode", () => {
		for (const mode of GATE_MODES) {
			expect(shouldRefuse(mode, false)).toBe(mode === "on");
			expect(shouldRefuse(mode, true)).toBe(false);
		}
	});

	it("derives reasons from cached egress status", () => {
		expect(refusalReasonFromStatus(null)).toBe("egress_stale");
		expect(refusalReasonFromStatus(egressStatus())).toBeNull();
		expect(refusalReasonFromStatus(egressStatus({ state: "unknown", allowed: false }))).toBe("egress_stale");
		expect(refusalReasonFromStatus(egressStatus({ state: "ok", allowed: false }))).toBe("egress_not_allowed");
		expect(refusalReasonFromStatus(egressStatus({ state: "drift", allowed: false }))).toBe("egress_ip_drift");
		expect(refusalReasonFromStatus(egressStatus({ state: "probe_failed", allowed: false }))).toBe(
			"egress_probe_failed",
		);
	});

	it("derives reasons from gate verdicts", () => {
		expect(refusalReasonFromVerdict(null)).toBeNull();
		expect(refusalReasonFromVerdict(verdict())).toBeNull();
		expect(refusalReasonFromVerdict(verdict({ ok: false, reason: "egress_ip_drift" }))).toBe("egress_ip_drift");
		expect(refusalReasonFromVerdict(verdict({ ok: false }))).toBeNull();
	});

	it("creates structured refusal events with deduped problems", () => {
		const clock = new FakeClock();
		const event = createRefusalEvent({
			reason: "egress_ip_drift",
			target: "api.openai.com:443",
			provider: "openai",
			problems: ["egress IP changed", "egress IP changed", ""],
			clock,
		});
		expect(event).toEqual({
			at: "2026-12-10T00:00:00.000Z",
			reason: "egress_ip_drift",
			target: "api.openai.com:443",
			provider: "openai",
			problems: ["egress IP changed"],
		});
		const bare = createRefusalEvent({ reason: "forbidden_target", clock });
		expect(bare.target).toBeNull();
		expect(bare.provider).toBeNull();
		expect(bare.problems).toEqual([]);
	});

	it("formats CONNECT authorities", () => {
		expect(formatTarget("api.openai.com", 443)).toBe("api.openai.com:443");
		expect(formatTarget("2001:db8::1", 443)).toBe("[2001:db8::1]:443");
		expect(formatTarget("[2001:db8::1]", 443)).toBe("[2001:db8::1]:443");
	});
});
