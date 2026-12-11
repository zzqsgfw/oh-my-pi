import { describe, expect, test } from "bun:test";
import type {
	Clock,
	EgressProbe,
	EgressProbeRequest,
	EgressProbeResult,
	EgressVerdict,
} from "@oh-my-pi/omp-gate/shared/types";
import { createEgressGate } from "../src/egress";
import type { UpstreamEgressConfig } from "../src/shared/types";

class FakeClock implements Clock {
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

	async advance(ms: number): Promise<void> {
		this.current += ms;
		const due = this.sleepers.filter(sleeper => sleeper.at <= this.current);
		this.sleepers = this.sleepers.filter(sleeper => sleeper.at > this.current);
		for (const sleeper of due) sleeper.resolve();
		for (let i = 0; i < 8; i++) await Promise.resolve();
	}
}

class FakeProbe implements EgressProbe {
	readonly calls: EgressProbeRequest[] = [];
	private readonly queue: Array<EgressProbeResult | Error> = [];

	enqueue(outcome: EgressProbeResult | Error): this {
		this.queue.push(outcome);
		return this;
	}

	async probe(request: EgressProbeRequest): Promise<EgressProbeResult> {
		this.calls.push(request);
		const outcome = this.queue.shift();
		if (!outcome) throw new Error("FakeProbe has no queued result");
		if (outcome instanceof Error) throw outcome;
		return outcome;
	}
}

function probeOk(ip: string): EgressProbeResult {
	return {
		ok: true,
		ip,
		url: "https://probe.example.test/cdn-cgi/trace",
		at: "2026-12-10T00:00:00.000Z",
		error: null,
	};
}

function probeFailed(message = "probe timeout"): EgressProbeResult {
	return { ok: false, ip: null, url: null, at: "2026-12-10T00:00:00.000Z", error: message };
}

function egressConfig(overrides: Partial<UpstreamEgressConfig> = {}): UpstreamEgressConfig {
	return {
		policy: "enforce",
		failClosed: true,
		probeUrls: ["https://probe.example.test/cdn-cgi/trace"],
		allowed: ["203.0.113.0/24"],
		intervalMs: 3_600_000,
		freshnessMs: 15_000,
		...overrides,
	};
}

describe("createEgressGate", () => {
	test("passes when the probe IP is allowed and sanitizes status", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const gate = createEgressGate(egressConfig(), undefined, { probe, clock });

		await gate.start();
		await expect(gate.ensure()).resolves.toEqual({ ok: true });
		const status = gate.status();
		expect(status).toMatchObject({
			policy: "enforce",
			state: "ok",
			allowed: true,
			ip: "203.0.113.7",
			stale: false,
		});
		expect(JSON.stringify(status)).not.toContain("probe.example.test");
		await gate.stop();
	});

	test("refuses on drift and fires onDrift", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const gate = createEgressGate(egressConfig(), undefined, { probe, clock });
		const drifts: EgressVerdict[] = [];
		gate.onDrift(verdict => {
			drifts.push(verdict);
		});

		await gate.start();
		expect((await gate.ensure()).ok).toBe(true);

		await clock.advance(15_001);
		probe.enqueue(probeOk("198.51.100.9"));
		const verdict = await gate.ensure();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_ip_drift");
		expect(drifts).toHaveLength(1);
		expect(drifts[0]!.reason).toBe("egress_ip_drift");
		expect(gate.status()).toMatchObject({ state: "drift", allowed: false, ip: "198.51.100.9" });

		// A fresh cached drift verdict keeps refusing without another probe.
		expect((await gate.ensure()).ok).toBe(false);
		expect(probe.calls).toHaveLength(2);
		await gate.stop();
	});

	test("fails closed on probe failure and notifies drift", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const gate = createEgressGate(egressConfig(), undefined, { probe, clock });
		const drifts: EgressVerdict[] = [];
		gate.onDrift(verdict => {
			drifts.push(verdict);
		});

		await gate.start();
		await clock.advance(15_001);
		probe.enqueue(probeFailed("connect timeout"));
		const verdict = await gate.ensure();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_probe_failed");
		expect(gate.status()).toMatchObject({ state: "probe_failed", ip: null, allowed: false });
		expect(drifts).toHaveLength(1);
		expect(drifts[0]!.reason).toBe("egress_probe_failed");
		await gate.stop();
	});

	test("fails open on probe failure when failClosed is false", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeFailed());
		const gate = createEgressGate(egressConfig({ failClosed: false }), undefined, { probe, clock });

		await gate.start();
		await expect(gate.ensure()).resolves.toEqual({ ok: true });
		expect(gate.status()).toMatchObject({ state: "probe_failed", allowed: false });
		await gate.stop();
	});

	test("monitor policy refreshes but always passes", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const gate = createEgressGate(egressConfig({ policy: "monitor" }), undefined, { probe, clock });

		await gate.start();
		await clock.advance(15_001);
		probe.enqueue(probeOk("198.51.100.9"));
		await expect(gate.ensure()).resolves.toEqual({ ok: true, reason: "egress_ip_drift" });
		expect(gate.status()).toMatchObject({ policy: "monitor", state: "drift" });
		await gate.stop();
	});

	test("off policy never probes", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe();
		const gate = createEgressGate(egressConfig({ policy: "off", probeUrls: [] }), undefined, { probe, clock });

		await gate.start();
		await expect(gate.ensure()).resolves.toEqual({ ok: true });
		expect(gate.status()).toMatchObject({ policy: "off", state: "off", allowed: true });
		expect(probe.calls).toHaveLength(0);
		await gate.stop();
	});

	test("expected overrides the configured allow-list", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("198.51.100.9"));
		const gate = createEgressGate(egressConfig({ allowed: [] }), ["198.51.100.0/24"], { probe, clock });

		await gate.start();
		await expect(gate.ensure()).resolves.toEqual({ ok: true });
		expect(gate.status()).toMatchObject({ state: "ok", allowed: true });
		await gate.stop();
	});

	test("unexpected probe throw is treated as probe failure", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(new Error("boom"));
		const gate = createEgressGate(egressConfig(), undefined, { probe, clock });

		await gate.start();
		const verdict = await gate.ensure();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_probe_failed");
		await gate.stop();
	});
});
