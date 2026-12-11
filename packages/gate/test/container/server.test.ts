import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import {
	FakeDnsLeakProbe,
	FakeProbe,
	FakePurityProbe,
	FakeResolver,
	connectThrough,
	fakePurityEvaluator,
	readUntil,
	sleep,
	startHarness,
	waitForClose,
	type Harness,
} from "./fakes";
import type { GateConfig, GateMode } from "../../src/shared/types";

const harnesses: Harness[] = [];

async function harness(options?: Parameters<typeof startHarness>[0]): Promise<Harness> {
	const created = await startHarness(options);
	harnesses.push(created);
	return created;
}

afterEach(async () => {
	while (harnesses.length > 0) {
		const current = harnesses.pop();
		if (current) await current.close();
	}
});

describe("mode matrix", () => {
	it("on refuses a drifting egress before opening an upstream connection", async () => {
		const h = await harness();
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();

		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("egress_ip_drift");
		expect(h.connector.requests).toHaveLength(0);
		expect(h.echo.connections()).toBe(0);
		expect(h.gate.getState().lastRefusal?.reason).toBe("egress_ip_drift");
	});

	it("on forwards and pipes both directions when the egress is allowed", async () => {
		const h = await harness();
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("200");
		expect(h.connector.requests).toEqual([{ host: "93.184.216.34", port: 443 }]);
		expect(h.resolver.calls).toEqual(["example.com"]);

		result.socket.write("ping");
		expect(await readUntil(result.socket, text => text.length >= 4)).toBe("ping");

		const tunnels = h.gate.tunnels.list();
		expect(tunnels).toHaveLength(1);
		expect(tunnels[0].target).toEqual({ host: "example.com", port: 443 });
		expect(tunnels[0].bytesUp).toBeGreaterThanOrEqual(4);
		expect(tunnels[0].bytesDown).toBeGreaterThanOrEqual(4);

		result.socket.destroy();
		await sleep(20);
		expect(h.gate.tunnels.size).toBe(0);
		expect(h.echo.connections()).toBe(1);
	});

	it("dry-run forwards even when checks fail and records the verdict", async () => {
		const h = await harness({ mode: "dry-run" });
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();

		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("200");
		expect(h.connector.requests).toHaveLength(1);
		result.socket.write("dry");
		expect(await readUntil(result.socket, text => text.length >= 3)).toBe("dry");
		expect(h.gate.getState().lastRefusal).toBeNull();
	});

	it("off forwards without checks, resolver, or extra probes", async () => {
		const h = await harness({ mode: "off" });
		const probesAfterStart = h.probe.calls.length;

		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("200");
		expect(h.resolver.calls).toHaveLength(0);
		expect(h.probe.calls.length).toBe(probesAfterStart);
		expect(h.connector.requests).toEqual([{ host: "example.com", port: 443 }]);
		result.socket.write("off");
		expect(await readUntil(result.socket, text => text.length >= 3)).toBe("off");
	});

	it("switches mode through the admin API and applies it to new connections", async () => {
		const h = await harness();
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();

		const first = await connectThrough(h.gate.port, "example.com:443");
		expect(first.statusLine).toContain("403");
		first.socket.destroy();

		const switched = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json", "x-omp-gate-token": "test-admin-token" },
			body: JSON.stringify({ mode: "off" }),
		});
		expect(switched.status).toBe(200);

		const second = await connectThrough(h.gate.port, "example.com:443");
		expect(second.statusLine).toContain("200");
		second.socket.destroy();
	});
});

describe("off mode watcher lifecycle", () => {
	const fastProbing = (mode: GateMode) =>
		harness({
			mode,
			configOverrides: config => {
				// Short interval so the background poll loop is observable with real timers.
				config.egress.intervalMs = 5;
			},
		});

	it("does not start the background probe loop when the gate starts off", async () => {
		const h = await fastProbing("off");
		expect(h.probe.calls).toHaveLength(0);
		expect(h.gate.getState().egress).toBeNull();
		await sleep(100);
		expect(h.probe.calls).toHaveLength(0);
		expect(h.gate.getState().egress).toBeNull();
	});

	it("starts background probing when switching off -> dry-run", async () => {
		const h = await fastProbing("off");
		await h.gate.setMode("dry-run");
		const afterSwitch = h.probe.calls.length;
		expect(afterSwitch).toBeGreaterThanOrEqual(1); // the watcher probes once on start
		await sleep(100);
		expect(h.probe.calls.length).toBeGreaterThan(afterSwitch); // and keeps polling
		expect(h.gate.getState().egress?.state).toBe("ok");
	});

	it("stops background probing when switching dry-run -> off", async () => {
		const h = await fastProbing("dry-run");
		await sleep(100);
		const beforeOff = h.probe.calls.length;
		expect(beforeOff).toBeGreaterThan(1); // startup probe plus polling
		await h.gate.setMode("off");
		const atOff = h.probe.calls.length;
		await sleep(100);
		expect(h.probe.calls.length).toBe(atOff);
	});

	it("runs a manual check in off without starting the background loop", async () => {
		const h = await fastProbing("off");
		h.probe.setIp("1.2.3.4");
		const verdict = await h.gate.checkNow();
		expect(h.probe.calls).toHaveLength(1);
		expect(verdict.egress?.ip).toBe("1.2.3.4");
		expect(h.gate.getState().egress?.ip).toBe("1.2.3.4");
		expect(h.gate.getState().lastVerdict?.egress?.ip).toBe("1.2.3.4");
		expect(h.gate.getState().health.status).toBe("ok");
		await sleep(100);
		expect(h.probe.calls).toHaveLength(1);
	});

	it("keeps drift teardown wired after switching off -> on", async () => {
		const h = await fastProbing("off");
		const tunnel = await connectThrough(h.gate.port, "example.com:443");
		expect(tunnel.statusLine).toContain("200");

		await h.gate.setMode("on");
		expect(h.gate.getState().egress?.state).toBe("ok");
		h.probe.setIp("1.2.3.4");
		h.clock.advance(60_000);
		await h.gate.ipWatcher.check();

		await waitForClose(tunnel.socket);
		expect(h.gate.tunnels.size).toBe(0);
	});
});

describe("target policy", () => {
	it("refuses private and metadata addresses before connecting upstream", async () => {
		const resolver = new FakeResolver();
		resolver.answers.set("metadata.test", [{ address: "169.254.169.254", family: 4 }]);
		resolver.answers.set("rebind.test", [
			{ address: "93.184.216.34", family: 4 },
			{ address: "127.0.0.1", family: 4 },
		]);
		const h = await harness({ resolver });

		const metadata = await connectThrough(h.gate.port, "metadata.test:443");
		expect(metadata.statusLine).toContain("403");
		expect(metadata.headers["x-omp-gate-reason"]).toBe("forbidden_target");
		const rebind = await connectThrough(h.gate.port, "rebind.test:443");
		expect(rebind.statusLine).toContain("403");
		expect(rebind.headers["x-omp-gate-reason"]).toBe("forbidden_target");
		expect(h.connector.requests).toHaveLength(0);
	});

	it("refuses non-allowlisted ports before resolving", async () => {
		const h = await harness();
		const result = await connectThrough(h.gate.port, "example.com:22");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("forbidden_target");
		expect(h.resolver.calls).toHaveLength(0);
		expect(h.connector.requests).toHaveLength(0);
	});

	it("honors configurable domain and port rules", async () => {
		const h = await harness({
			targetPolicy: {
				allowedPorts: [443],
				allowedDomains: ["openai.com", "claude.ai"],
			},
		});
		const denied = await connectThrough(h.gate.port, "example.com:443");
		expect(denied.statusLine).toContain("403");
		expect(denied.headers["x-omp-gate-reason"]).toBe("forbidden_target");

		const allowed = await connectThrough(h.gate.port, "api.openai.com:443");
		expect(allowed.statusLine).toContain("200");
		allowed.socket.destroy();
	});
});

describe("checks", () => {
	it("refuses a purity failure in on mode but only logs it in dry-run", async () => {
		const purity = fakePurityEvaluator({
			ok: false,
			problems: ["hard flag tor"],
			warnings: [],
			reason: "purity_hard_flag",
		});
		const purityProbe = new FakePurityProbe();

		const on = await harness({ purity, purityProbe });
		const refused = await connectThrough(on.gate.port, "example.com:443");
		expect(refused.statusLine).toContain("403");
		expect(refused.headers["x-omp-gate-reason"]).toBe("purity_hard_flag");
		expect(on.connector.requests).toHaveLength(0);

		const dry = await harness({ mode: "dry-run", purity, purityProbe });
		const forwarded = await connectThrough(dry.gate.port, "example.com:443");
		expect(forwarded.statusLine).toContain("200");
		forwarded.socket.destroy();
	});

	it("refuses a DNS leak in on mode", async () => {
		const dnsLeakProbe = new FakeDnsLeakProbe();
		dnsLeakProbe.snapshot = {
			resolvers: ["1.1.1.1"],
			geo: [{ ip: "1.1.1.1", countryCode: "CN", isp: "ChinaNet" }],
			hasChinaResolver: true,
			ispSet: ["ChinaNet"],
			at: new Date().toISOString(),
		};
		const h = await harness({ dnsLeakProbe });
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("dns_leak");
		expect(h.connector.requests).toHaveLength(0);
	});

	it("refuses trace mismatches collected by the shared full check", async () => {
		const at = new Date().toISOString();
		const trace = (loc: string) => ({ ip: "93.184.216.34", loc, colo: "SIN", warp: "off", gateway: "off", at });
		const fullCheck = {
			run: async () => ({
				at,
				traces: { chatgpt: trace("US"), claude: trace("US"), cloudflare: trace("US") },
				traceErrors: {},
				risks: {},
				purity: null,
				dns: {
					resolvers: ["1.1.1.1"],
					geo: [{ ip: "1.1.1.1", countryCode: "SG", isp: "Cloudflare" }],
					hasChinaResolver: false,
					ispSet: ["Cloudflare"],
					at,
				},
				apiOpenai: true,
			}),
		};
		const purity = fakePurityEvaluator({ ok: true, problems: [], warnings: [] });
		const h = await harness({ fullCheck, purity });
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("trace_mismatch");
		expect(h.connector.requests).toHaveLength(0);
	});

	it("reuses a successful full check for the cache window", async () => {
		const h = await harness({ checkCacheMs: 60_000 });
		const first = await connectThrough(h.gate.port, "example.com:443");
		first.socket.destroy();
		const probeCalls = h.probe.calls.length;

		const second = await connectThrough(h.gate.port, "example.com:443");
		second.socket.destroy();
		expect(h.probe.calls.length).toBe(probeCalls);
	});
});

describe("drift", () => {
	it("kills active tunnels and refuses new connections after an IP drift", async () => {
		const h = await harness();
		const tunnel = await connectThrough(h.gate.port, "example.com:443");
		expect(tunnel.statusLine).toContain("200");
		expect(h.gate.tunnels.size).toBe(1);

		h.clock.advance(60_000);
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();

		await waitForClose(tunnel.socket);
		expect(h.gate.tunnels.size).toBe(0);
		expect(h.gate.getState().health.healthy).toBe(false);

		const refused = await connectThrough(h.gate.port, "example.com:443");
		expect(refused.statusLine).toContain("403");
		expect(refused.headers["x-omp-gate-reason"]).toBe("egress_ip_drift");
	});

	it("keeps tunnels open across drift in off mode", async () => {
		const h = await harness({ mode: "off" });
		const tunnel = await connectThrough(h.gate.port, "example.com:443");
		expect(tunnel.statusLine).toContain("200");

		h.clock.advance(60_000);
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();
		await sleep(20);
		expect(h.gate.tunnels.size).toBe(1);
		tunnel.socket.destroy();
	});
});

describe("admin", () => {
	it("protects /admin/mode with the admin token", async () => {
		const h = await harness({ mode: "off" });
		const missing = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ mode: "on" }),
		});
		expect(missing.status).toBe(401);

		const wrong = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json", "x-omp-gate-token": "wrong" },
			body: JSON.stringify({ mode: "on" }),
		});
		expect(wrong.status).toBe(401);

		const invalid = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json", "x-omp-gate-token": "test-admin-token" },
			body: JSON.stringify({ mode: "lock" }),
		});
		expect(invalid.status).toBe(400);

		const ok = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json", "x-omp-gate-token": "test-admin-token" },
			body: JSON.stringify({ mode: "dry-run" }),
		});
		expect(ok.status).toBe(200);
		const state = (await ok.json()) as { mode: string };
		expect(state.mode).toBe("dry-run");
	});

	it("serves healthz and state without a token", async () => {
		const h = await harness();
		const health = await fetch(`${h.gate.url}/healthz`);
		expect(health.status).toBe(200);
		const healthBody = (await health.json()) as { ok: boolean; mode: string };
		expect(healthBody.ok).toBe(true);
		expect(healthBody.mode).toBe("on");

		const state = await fetch(`${h.gate.url}/state`);
		expect(state.status).toBe(200);
		const stateBody = (await state.json()) as { mode: string; version: number };
		expect(stateBody.mode).toBe("on");
		expect(stateBody.version).toBe(1);
	});

	it("reports unhealthy when the egress is not allowed", async () => {
		const h = await harness({ mode: "dry-run" });
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();
		const health = await fetch(`${h.gate.url}/healthz`);
		expect(health.status).toBe(503);
		const body = (await health.json()) as { ok: boolean };
		expect(body.ok).toBe(false);
	});
});

describe("cache and failure semantics", () => {
	it("refuses a new CONNECT after drift even while the check cache is warm", async () => {
		const h = await harness({ checkCacheMs: 60_000 });
		const warm = await connectThrough(h.gate.port, "example.com:443");
		expect(warm.statusLine).toContain("200");
		warm.socket.destroy();
		expect(h.connector.requests).toHaveLength(1);

		// The drift is detected inside the verified-check cache window; the clock
		// is deliberately not advanced (regression: the cache used to win).
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();

		const refused = await connectThrough(h.gate.port, "example.com:443");
		expect(refused.statusLine).toContain("403");
		expect(refused.headers["x-omp-gate-reason"]).toBe("egress_ip_drift");
		expect(h.connector.requests).toHaveLength(1);
	});

	it("re-checks after a dry-run -> on switch instead of reusing the dry-run verdict", async () => {
		const fullCheck = {
			run: async () => {
				throw new Error("collector bug");
			},
		};
		const h = await harness({
			mode: "dry-run",
			checkCacheMs: 60_000,
			fullCheck,
			purity: fakePurityEvaluator({ ok: true, problems: [], warnings: [] }),
		});
		const forwarded = await connectThrough(h.gate.port, "example.com:443");
		expect(forwarded.statusLine).toContain("200");
		forwarded.socket.destroy();

		const switched = await fetch(`${h.gate.url}/admin/mode`, {
			method: "POST",
			headers: { "content-type": "application/json", "x-omp-gate-token": "test-admin-token" },
			body: JSON.stringify({ mode: "on" }),
		});
		expect(switched.status).toBe(200);

		const refused = await connectThrough(h.gate.port, "example.com:443");
		expect(refused.statusLine).toContain("403");
		expect(refused.headers["x-omp-gate-reason"]).toBe("config_invalid");
	});

	it("refuses in on when the full check cannot run, but dry-run forwards", async () => {
		const fullCheck = {
			run: async () => {
				throw new Error("collector bug");
			},
		};
		const purity = fakePurityEvaluator({ ok: true, problems: [], warnings: [] });

		const on = await harness({ fullCheck, purity });
		const refused = await connectThrough(on.gate.port, "example.com:443");
		expect(refused.statusLine).toContain("403");
		expect(refused.headers["x-omp-gate-reason"]).toBe("config_invalid");
		expect(on.connector.requests).toHaveLength(0);

		const dry = await harness({ mode: "dry-run", fullCheck, purity });
		const forwarded = await connectThrough(dry.gate.port, "example.com:443");
		expect(forwarded.statusLine).toContain("200");
		forwarded.socket.destroy();
	});

	it("refuses in on when the DNS leak check did not run", async () => {
		const at = new Date().toISOString();
		const trace = { ip: "93.184.216.34", loc: "SG", colo: "SIN", warp: "off", gateway: "off", at };
		const fullCheck = {
			run: async () => ({
				at,
				traces: { chatgpt: trace, claude: trace, cloudflare: trace },
				traceErrors: {},
				risks: {},
				purity: null,
				dns: null,
				apiOpenai: true,
			}),
		};
		const h = await harness({
			fullCheck,
			purity: fakePurityEvaluator({ ok: true, problems: [], warnings: [] }),
		});
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("dns_leak");
		expect(h.connector.requests).toHaveLength(0);
	});

	it("refuses in on when configured DNS fails", async () => {
		const resolver = new FakeResolver();
		resolver.answers.set("example.com", new Error("resolver down"));
		const h = await harness({ resolver });
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("403");
		expect(result.headers["x-omp-gate-reason"]).toBe("forbidden_target");
		expect(h.connector.requests).toHaveLength(0);
	});

	it("dry-run forwards through the system resolver when configured DNS fails", async () => {
		const resolver = new FakeResolver();
		resolver.answers.set("example.com", new Error("resolver down"));
		const h = await harness({ mode: "dry-run", resolver });
		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("200");
		expect(h.connector.requests[0]?.host).toBe("example.com");
		result.socket.destroy();
	});
});

describe("health semantics", () => {
	it("stays healthy in off mode even when the egress is not allowed", async () => {
		const h = await harness({ mode: "off" });
		h.probe.setIp("1.2.3.4");
		await h.gate.ipWatcher.check();
		const health = await fetch(`${h.gate.url}/healthz`);
		expect(health.status).toBe(200);
		const body = (await health.json()) as { ok: boolean; mode: string };
		expect(body.ok).toBe(true);
		expect(body.mode).toBe("off");
	});

	it("keeps tunnels open and reports healthy when probes fail with failClosed=false", async () => {
		const h = await harness({
			configOverrides: config => {
				config.egress.failClosed = false;
			},
		});
		const tunnel = await connectThrough(h.gate.port, "example.com:443");
		expect(tunnel.statusLine).toContain("200");

		h.probe.setFailure("probe down");
		await h.gate.ipWatcher.check();
		await sleep(20);
		expect(h.gate.tunnels.size).toBe(1);

		const health = await fetch(`${h.gate.url}/healthz`);
		expect(health.status).toBe(200);
		tunnel.socket.destroy();
	});
});

describe("reload", () => {
	it("rebuilds config-bound adapters so new CONNECTs use the new resolver", async () => {
		const rebuilds: string[] = [];
		const created: FakeResolver[] = [];
		const h = await harness({
			serverOptions: {
				resolverFactory: () => {
					rebuilds.push("resolver");
					const resolver = new FakeResolver();
					created.push(resolver);
					return resolver;
				},
				purityFactory: () => {
					rebuilds.push("purity");
					return fakePurityEvaluator({ ok: true, problems: [], warnings: [] });
				},
				fullCheckFactory: () => {
					rebuilds.push("fullCheck");
					return null;
				},
			},
		});
		expect(rebuilds).toHaveLength(0);

		h.config.dns.servers = ["9.9.9.9"];
		await h.gate.reloadConfig(h.config, "hash-reloaded");
		expect(rebuilds).toEqual(["resolver", "purity", "fullCheck"]);

		const result = await connectThrough(h.gate.port, "example.com:443");
		expect(result.statusLine).toContain("200");
		expect(created[0]?.calls).toEqual(["example.com"]);
		expect(h.resolver.calls).toHaveLength(0);
		result.socket.destroy();
	});

	it("rebuilds the egress probe through probeFactory with the reloaded config", async () => {
		const built: GateConfig[] = [];
		const probes: FakeProbe[] = [];
		const h = await harness({
			serverOptions: {
				probeFactory: config => {
					built.push(config);
					const probe = new FakeProbe();
					probes.push(probe);
					return probe;
				},
			},
		});
		expect(built).toHaveLength(1);
		expect(built[0]).toBe(h.config);
		expect(probes[0]?.calls).toHaveLength(1); // watcher probed once on start

		const reloaded = structuredClone(h.config);
		reloaded.dns.servers = ["9.9.9.9"];
		reloaded.egress.probeUrls = ["https://probe2.test/trace"];
		await h.gate.reloadConfig(reloaded, "hash-probe-factory");

		expect(built).toHaveLength(2);
		expect(built[1]).toBe(reloaded);
		expect(probes[0]?.calls).toHaveLength(1); // the old probe is not reused
		expect(probes[1]?.calls).toHaveLength(1); // the rebuilt watcher probed on start
		expect(probes[1]?.calls[0]?.urls).toEqual(["https://probe2.test/trace"]);

		await h.gate.ipWatcher.check();
		expect(probes[1]?.calls).toHaveLength(2);
		expect(probes[0]?.calls).toHaveLength(1);
	});

	it("rebuilds the watcher in off on reload but keeps its loop stopped", async () => {
		const built: GateConfig[] = [];
		const probes: FakeProbe[] = [];
		const h = await harness({
			mode: "off",
			serverOptions: {
				probeFactory: config => {
					built.push(config);
					const probe = new FakeProbe();
					probes.push(probe);
					return probe;
				},
			},
		});
		expect(h.probe.calls).toHaveLength(0);

		const reloaded = structuredClone(h.config);
		reloaded.dns.servers = ["9.9.9.9"];
		await h.gate.reloadConfig(reloaded, "hash-off-reload");
		expect(built).toHaveLength(2);
		expect(built[1]).toBe(reloaded);
		expect(probes.every(probe => probe.calls.length === 0)).toBe(true); // no background probe in off

		await h.gate.setMode("dry-run");
		expect(probes[1]?.calls.length).toBeGreaterThanOrEqual(1); // the rebuilt watcher probes
		expect(probes[0]?.calls).toHaveLength(0); // the replaced watcher stays unused
	});
});

describe("resource cleanup", () => {
	it("does not leak client/upstream fds across connect cycles", async () => {
		const h = await harness();
		const countFds = (): number => {
			try {
				return fs.readdirSync("/proc/self/fd").length;
			} catch {
				return -1;
			}
		};
		if (countFds() < 0) return;

		for (let index = 0; index < 3; index++) {
			const warm = await connectThrough(h.gate.port, "example.com:443");
			warm.socket.write("warm");
			await readUntil(warm.socket, text => text.length >= 4);
			warm.socket.destroy();
			await waitForClose(warm.socket);
		}
		await sleep(50);
		const before = countFds();

		for (let index = 0; index < 30; index++) {
			const result = await connectThrough(h.gate.port, "example.com:443");
			result.socket.write("x");
			await readUntil(result.socket, text => text.length >= 1);
			result.socket.destroy();
			await waitForClose(result.socket);
		}
		await sleep(100);
		const after = countFds();
		expect(after - before).toBeLessThanOrEqual(10);
		expect(h.gate.tunnels.size).toBe(0);
	}, 20_000);
});
