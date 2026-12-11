import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { createDefaultGateConfig, resolveGatePaths } from "@oh-my-pi/omp-gate";
import type { ConfigStore, GateConfig } from "@oh-my-pi/omp-gate";
import { GateBenchError, checkFromVerdict, createBenchRunner } from "@oh-my-pi/omp-gate/host/bench";
import type { ShadowGateHandle, ShadowGateRunner, ShadowGateStartRequest } from "@oh-my-pi/omp-gate/host/bench";
import { hashGateConfig } from "@oh-my-pi/omp-gate/host/config";
import { createFakeClock, makeFullCheck, makeVerdict, startFakeGate } from "./fake-gate";
import type { FakeGate } from "./fake-gate";

class FakeShadowRunner implements ShadowGateRunner {
	readonly starts: ShadowGateStartRequest[] = [];
	readonly gates: FakeGate[] = [];
	closed = 0;

	async start(request: ShadowGateStartRequest): Promise<ShadowGateHandle> {
		this.starts.push(request);
		const gate = startFakeGate({ mode: "dry-run" });
		this.gates.push(gate);
		return {
			url: gate.url,
			token: "shadow-token",
			close: async () => {
				this.closed++;
				await gate.stop();
			},
		};
	}
}

function validConfig(): GateConfig {
	const config = createDefaultGateConfig();
	config.dns.servers = ["10.0.0.1"];
	config.egress.probeUrls = ["https://ip.example.test/echo"];
	config.egress.allowed = ["203.0.113.7"];
	return config;
}

describe("gate bench", () => {
	const gates: FakeGate[] = [];
	const runners: FakeShadowRunner[] = [];
	const tempDirs: string[] = [];

	afterEach(async () => {
		for (const gate of gates.splice(0)) {
			await gate.stop();
		}
		for (const runner of runners.splice(0)) {
			for (const gate of runner.gates) {
				await gate.stop().catch(() => {});
			}
		}
		for (const dir of tempDirs.splice(0)) {
			await fs.rm(dir, { recursive: true, force: true });
		}
	});

	function liveGate(config: Parameters<typeof startFakeGate>[0] = {}): FakeGate {
		const gate = startFakeGate(config);
		gates.push(gate);
		return gate;
	}

	function shadowRunner(): FakeShadowRunner {
		const runner = new FakeShadowRunner();
		runners.push(runner);
		return runner;
	}

	it("benchmarks the live gate and prefers the full lastCheck", async () => {
		const gate = liveGate();
		const lastCheck = makeFullCheck("2026-12-10T00:00:02.000Z");
		gate.state.lastCheck = lastCheck;
		const { clock } = createFakeClock();
		const bench = createBenchRunner({ baseUrl: gate.url, clock, timeoutMs: 1_000 });

		const result = await bench.run();
		expect(result.shadow).toBe(false);
		expect(result.mode).toBe("dry-run");
		expect(result.configHash).toBe("hash-live");
		expect(result.configPath).toBe(gate.state.configPath);
		expect(result.gateUrl).toBe(gate.url);
		expect(result.check).toEqual(lastCheck);
		expect(result.at).toBe(clock.isoNow());
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(true);
	});

	it("falls back to the verdict when lastCheck is stale", async () => {
		const gate = liveGate();
		gate.state.lastCheck = makeFullCheck("2020-01-01T00:00:00.000Z");
		const bench = createBenchRunner({ baseUrl: gate.url, timeoutMs: 1_000 });

		const result = await bench.run();
		expect(result.check.at).toBe("2026-12-10T00:00:01.000Z");
		expect(result.check.traces.cloudflare?.loc).toBe("SG");
		expect(result.check.apiOpenai).toBe(true);
	});

	it("requires --shadow for a candidate config and never touches the live gate", async () => {
		const gate = liveGate();
		const bench = createBenchRunner({ baseUrl: gate.url, timeoutMs: 1_000 });
		try {
			await bench.run({ config: validConfig() });
			throw new Error("expected shadow_required");
		} catch (error) {
			expect(error).toBeInstanceOf(GateBenchError);
			expect((error as GateBenchError).code).toBe("shadow_required");
		}
		expect(gate.requests.length).toBe(0);
	});

	it("runs a candidate config on an isolated shadow gate and closes it", async () => {
		const gate = liveGate();
		const runner = shadowRunner();
		const { clock } = createFakeClock();
		const bench = createBenchRunner({ baseUrl: gate.url, shadowRunner: runner, clock, timeoutMs: 1_000 });
		const candidate = validConfig();
		candidate.dns.servers = ["10.0.0.9"];

		const result = await bench.run({ config: candidate, shadow: true });

		expect(result.shadow).toBe(true);
		expect(result.configPath).toBeNull();
		expect(result.gateUrl).toBe(runner.gates[0].url);
		expect(result.configHash).toBe(hashGateConfig(candidate));
		expect(runner.starts).toHaveLength(1);
		expect(runner.starts[0].mode).toBe("dry-run");
		expect(runner.starts[0].configHash).toBe(hashGateConfig(candidate));
		expect(runner.starts[0].config).toEqual(candidate);
		expect(runner.closed).toBe(1);
		expect(gate.requests.length).toBe(0);
		expect(runner.gates[0].requests.every(request => request.token === "shadow-token")).toBe(true);
	});

	it("reports shadow_unavailable without a runner", async () => {
		const gate = liveGate();
		const bench = createBenchRunner({ baseUrl: gate.url, timeoutMs: 1_000 });
		await expect(bench.run({ config: validConfig(), shadow: true })).rejects.toMatchObject({
			code: "shadow_unavailable",
		});
	});

	it("reads a candidate config from disk and validates it", async () => {
		const gate = liveGate();
		const runner = shadowRunner();
		const bench = createBenchRunner({ baseUrl: gate.url, shadowRunner: runner, timeoutMs: 1_000 });
		const dir = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-bench-"));
		tempDirs.push(dir);
		const configPath = path.join(dir, "draft.json");
		const candidate = validConfig();
		await fs.writeFile(configPath, `${JSON.stringify(candidate, null, 2)}\n`);

		const result = await bench.run({ configPath, shadow: true });
		expect(result.shadow).toBe(true);
		expect(runner.starts[0].config).toEqual(candidate);

		await fs.writeFile(configPath, "{ nope");
		await expect(bench.run({ configPath, shadow: true })).rejects.toMatchObject({ code: "config_invalid" });

		await fs.rm(configPath);
		await expect(bench.run({ configPath, shadow: true })).rejects.toMatchObject({ code: "config_missing" });
	});

	it("loads the live config for a shadow run when no candidate is given", async () => {
		const gate = liveGate();
		const runner = shadowRunner();
		const config = validConfig();
		const paths = resolveGatePaths({ home: "/home/test", env: {} });
		const store = {
			load: async () => ({
				config,
				path: paths.configPath,
				hash: hashGateConfig(config),
				guardrailHash: "guardrails",
				raw: "",
			}),
		} as unknown as ConfigStore;
		const bench = createBenchRunner({
			baseUrl: gate.url,
			shadowRunner: runner,
			configStore: store,
			timeoutMs: 1_000,
		});

		const result = await bench.run({ shadow: true });
		expect(result.shadow).toBe(true);
		expect(runner.starts[0].config).toEqual(config);
	});

	it("requires a candidate or config store for a candidate-less shadow run", async () => {
		const gate = liveGate();
		const runner = shadowRunner();
		const bench = createBenchRunner({ baseUrl: gate.url, shadowRunner: runner, timeoutMs: 1_000 });
		await expect(bench.run({ shadow: true })).rejects.toMatchObject({ code: "config_required" });
		expect(runner.starts.length).toBe(0);
	});

	it("requires a gate URL for a live run", async () => {
		const bench = createBenchRunner({ timeoutMs: 1_000 });
		await expect(bench.run()).rejects.toMatchObject({ code: "config_required" });
	});

	it("converts a verdict into the bench document", () => {
		const verdict = makeVerdict("dry-run");
		const check = checkFromVerdict(verdict);
		expect(check.at).toBe(verdict.checkedAt);
		expect(check.traces).toEqual(verdict.traces);
		expect(check.purity).toBeNull();
		expect(check.dns).toBeNull();
		expect(check.risks).toEqual({});
		expect(check.apiOpenai).toBe(true);
	});
});
