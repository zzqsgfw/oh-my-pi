import { describe, expect, it } from "bun:test";
import { createIpWatcher } from "@oh-my-pi/omp-gate/shared/ip-watch";
import type { EgressConfig, EgressVerdict } from "@oh-my-pi/omp-gate/shared/types";
import {
	FakeClock,
	FakeEgressProbe,
	FakeTunnelRegistry,
	egressFailed,
	egressOk,
	flushMicrotasks,
	makeTunnel,
	tick,
} from "./fakes";

function egressConfig(overrides: Partial<EgressConfig> = {}): EgressConfig {
	return {
		probeUrls: ["https://probe.example/cdn-cgi/trace"],
		allowed: ["203.0.113.0/24"],
		intervalMs: 10_000,
		freshnessMs: 15_000,
		failClosed: true,
		...overrides,
	};
}

describe("egress IP watcher", () => {
	it("probes on start and exposes structured status", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe().enqueue(egressOk("203.0.113.7"));
		const watcher = createIpWatcher({ config: egressConfig(), probe, clock });
		const before = watcher.status();
		expect(before).toMatchObject({ state: "unknown", stale: true, checkedAt: null });

		const verdict = await watcher.start();
		expect(verdict.ok).toBe(true);
		expect(probe.calls).toHaveLength(1);
		expect(probe.calls[0]!.urls).toEqual(["https://probe.example/cdn-cgi/trace"]);
		expect(probe.calls[0]!.timeoutMs).toBe(10_000);

		const status = watcher.status();
		expect(status).toMatchObject({
			state: "ok",
			ip: "203.0.113.7",
			allowed: true,
			stale: false,
			checkedAt: "2026-12-10T00:00:00.000Z",
			expiresAt: "2026-12-10T00:00:15.000Z",
			problems: [],
		});
		await watcher.stop();
	});

	it("reuses a fresh cached verdict and reprobes when stale", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({
			config: egressConfig({ intervalMs: 3_600_000 }),
			probe,
			clock,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.start();
		const first = await watcher.ensure();
		expect(first.ok).toBe(true);
		expect(probe.calls).toHaveLength(1);

		await clock.advance(15_001);
		expect(watcher.status().stale).toBe(true);
		probe.enqueue(egressOk("203.0.113.8"));
		const second = await watcher.ensure();
		expect(second.ok).toBe(true);
		expect(probe.calls).toHaveLength(2);
		await watcher.stop();
	});

	it("detects drift, fires onDrift once, and kills active tunnels", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe();
		const tunnels = new FakeTunnelRegistry();
		tunnels.register(makeTunnel("tunnel-1"));
		const watcher = createIpWatcher({
			config: egressConfig({ intervalMs: 3_600_000 }),
			probe,
			clock,
			tunnels,
		});
		const drifts: EgressVerdict[] = [];
		watcher.onDrift(verdict => {
			drifts.push(verdict);
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.start();
		expect(drifts).toHaveLength(0);

		await clock.advance(15_001);
		probe.enqueue(egressOk("198.51.100.9"));
		const verdict = await watcher.ensure();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_ip_drift");
		expect(watcher.status()).toMatchObject({ state: "drift", ip: "198.51.100.9", allowed: false });
		expect(drifts).toHaveLength(1);
		expect(tunnels.closeAllCalls).toEqual(["egress_ip_drift"]);
		expect(tunnels.size).toBe(0);

		probe.enqueue(egressOk("198.51.100.10"));
		await watcher.check();
		expect(drifts).toHaveLength(1);
		await watcher.stop();
	});

	it("fails closed when the probe fails", async () => {
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({ config: egressConfig(), probe });
		probe.enqueue(egressFailed("timeout"));
		const verdict = await watcher.check();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_probe_failed");
		expect(watcher.status()).toMatchObject({ state: "probe_failed", ip: null, allowed: false });
		expect(watcher.status().problems[0]).toContain("timeout");
	});

	it("fails closed through ensure() when a refresh fails and kills tunnels", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe();
		const tunnels = new FakeTunnelRegistry();
		tunnels.register(makeTunnel("tunnel-1"));
		const watcher = createIpWatcher({
			config: egressConfig({ intervalMs: 3_600_000 }),
			probe,
			clock,
			tunnels,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.start();
		expect(tunnels.size).toBe(1);

		await clock.advance(15_001);
		probe.enqueue(egressFailed("refresh timeout"));
		const verdict = await watcher.ensure();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_probe_failed");
		expect(watcher.status().state).toBe("probe_failed");
		expect(tunnels.closeAllCalls).toEqual(["egress_probe_failed"]);
		await watcher.stop();
	});

	it("can allow probe failure when failClosed is disabled", async () => {
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({ config: egressConfig({ failClosed: false }), probe });
		probe.enqueue(egressFailed("timeout"));
		const verdict = await watcher.check();
		expect(verdict.ok).toBe(true);
		expect(watcher.status().state).toBe("probe_failed");
	});

	it("keeps tunnels on a failed probe but still kills them on real drift when failClosed is disabled", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe();
		const tunnels = new FakeTunnelRegistry();
		tunnels.register(makeTunnel("tunnel-1"));
		const watcher = createIpWatcher({
			config: egressConfig({ failClosed: false, intervalMs: 3_600_000 }),
			probe,
			clock,
			tunnels,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.start();
		expect(tunnels.size).toBe(1);

		await clock.advance(15_001);
		probe.enqueue(egressFailed("timeout"));
		const failed = await watcher.ensure();
		expect(failed.ok).toBe(true);
		expect(tunnels.closeAllCalls).toEqual([]);
		expect(tunnels.size).toBe(1);

		await clock.advance(15_001);
		probe.enqueue(egressOk("198.51.100.9"));
		const drifted = await watcher.ensure();
		expect(drifted.ok).toBe(false);
		expect(drifted.reason).toBe("egress_ip_drift");
		expect(tunnels.closeAllCalls).toEqual(["egress_ip_drift"]);
		await watcher.stop();
	});

	it("refuses every IP when the allow-list is empty", async () => {
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({ config: egressConfig({ allowed: [] }), probe });
		probe.enqueue(egressOk("203.0.113.7"));
		const verdict = await watcher.check();
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("egress_not_allowed");
		expect(watcher.status().state).toBe("drift");
	});

	it("matches exact IPs, CIDRs, ASNs, and unexpected IPs", async () => {
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({
			config: egressConfig({ allowed: ["203.0.113.7", "198.51.100.0/24"] }),
			probe,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		expect((await watcher.check()).ok).toBe(true);
		probe.enqueue(egressOk("198.51.100.42"));
		expect((await watcher.check()).ok).toBe(true);
		probe.enqueue(egressOk("192.0.2.1"));
		expect((await watcher.check()).ok).toBe(false);

		const asnProbe = new FakeEgressProbe();
		const asnWatcher = createIpWatcher({ config: egressConfig({ allowed: ["AS64500"] }), probe: asnProbe });
		asnProbe.enqueue(egressOk("203.0.113.7", { asn: 64500 }));
		expect((await asnWatcher.check()).ok).toBe(true);
		asnProbe.enqueue(egressOk("203.0.113.7", { asn: 64999 }));
		expect((await asnWatcher.check()).ok).toBe(false);
	});

	it("supports an expected override and an explicit probe timeout", async () => {
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({
			config: egressConfig({ allowed: ["192.0.2.0/24"] }),
			probe,
			expected: ["203.0.113.0/24"],
			probeTimeoutMs: 1234,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		expect((await watcher.check()).ok).toBe(true);
		expect(probe.calls[0]!.timeoutMs).toBe(1234);
	});

	it("coalesces concurrent probes into one call", async () => {
		const probe = new FakeEgressProbe();
		let release!: (result: ReturnType<typeof egressOk>) => void;
		probe.enqueue(
			() =>
				new Promise(resolve => {
					release = resolve;
				}),
		);
		const watcher = createIpWatcher({ config: egressConfig(), probe });
		const first = watcher.ensure();
		const second = watcher.ensure();
		expect(probe.calls).toHaveLength(1);
		release(egressOk("203.0.113.7"));
		const [a, b] = await Promise.all([first, second]);
		expect(a.ok).toBe(true);
		expect(b.ok).toBe(true);
		expect(probe.calls).toHaveLength(1);
	});

	it("polls on the configured interval and stops cleanly", async () => {
		const clock = new FakeClock();
		const probe = new FakeEgressProbe();
		const watcher = createIpWatcher({
			config: egressConfig({ intervalMs: 1_000, freshnessMs: 500 }),
			probe,
			clock,
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.start();
		expect(probe.calls).toHaveLength(1);

		probe.enqueue(egressOk("203.0.113.8"));
		await clock.advance(1_000);
		await flushMicrotasks();
		await tick();
		expect(probe.calls).toHaveLength(2);
		expect(watcher.status().ip).toBe("203.0.113.8");

		await watcher.stop();
		await clock.advance(5_000);
		await tick();
		expect(probe.calls).toHaveLength(2);
	});

	it("reports onVerdict for completed checks and isolates listener errors", async () => {
		const probe = new FakeEgressProbe();
		const verdicts: EgressVerdict[] = [];
		const watcher = createIpWatcher({
			config: egressConfig(),
			probe,
			onVerdict: verdict => {
				verdicts.push(verdict);
			},
		});
		watcher.onDrift(() => {
			throw new Error("listener boom");
		});
		probe.enqueue(egressOk("203.0.113.7"));
		await watcher.check();
		probe.enqueue(egressOk("192.0.2.9"));
		await watcher.check();
		expect(verdicts.map(verdict => verdict.ok)).toEqual([true, false]);
	});
});
