import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { createDefaultGateConfig, resolveGatePaths } from "@oh-my-pi/omp-gate";
import type { GateConfig, GatePaths, HostClient } from "@oh-my-pi/omp-gate";
import type { ShadowGateHandle, ShadowGateRunner, ShadowGateStartRequest } from "@oh-my-pi/omp-gate/host/bench";
import { createHostClient } from "@oh-my-pi/omp-gate/host/client";
import { runGateCli } from "@oh-my-pi/omp-gate/host/cli";
import { createFileConfigStore } from "@oh-my-pi/omp-gate/host/config";
import { makeVerdict, startFakeGate } from "./fake-gate";
import type { FakeGate } from "./fake-gate";

function validConfig(): GateConfig {
	const config = createDefaultGateConfig();
	config.dns.servers = ["10.0.0.1", "10.0.0.2"];
	config.egress.probeUrls = ["https://ip.example.test/echo"];
	config.egress.allowed = ["203.0.113.7"];
	return config;
}

describe("omp gate CLI", () => {
	let home: string;
	let paths: GatePaths;
	const gates: FakeGate[] = [];

	beforeEach(async () => {
		home = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-cli-"));
		paths = resolveGatePaths({ home, env: {} });
	});

	afterEach(async () => {
		for (const gate of gates.splice(0)) await gate.stop();
		await fs.rm(home, { recursive: true, force: true });
	});

	async function writeLive(config: GateConfig): Promise<void> {
		await fs.mkdir(path.dirname(paths.configPath), { recursive: true });
		await fs.writeFile(paths.configPath, `${JSON.stringify(config, null, 2)}\n`);
	}

	function liveGate(mode: "on" | "dry-run" | "off" = "dry-run"): FakeGate {
		const gate = startFakeGate({ mode });
		gates.push(gate);
		return gate;
	}

	it("benches the live gate with --json", async () => {
		const gate = liveGate();
		const result = await runGateCli({
			action: "bench",
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
		});
		expect(result.code).toBe(0);
		const json = result.json as { shadow: boolean; mode: string; check: { at: string } };
		expect(json.shadow).toBe(false);
		expect(json.mode).toBe("dry-run");
		expect(json.check.at.length).toBeGreaterThan(0);
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(true);
	});

	it("benches a candidate config on the shadow runner", async () => {
		const starts: ShadowGateStartRequest[] = [];
		const shadowGates: FakeGate[] = [];
		const shadowRunner: ShadowGateRunner = {
			async start(request: ShadowGateStartRequest): Promise<ShadowGateHandle> {
				starts.push(request);
				const gate = startFakeGate({ mode: "dry-run" });
				shadowGates.push(gate);
				return {
					url: gate.url,
					token: "shadow-token",
					close: async () => {
						await gate.stop();
					},
				};
			},
		};
		try {
			const candidate = validConfig();
			candidate.dns.servers = ["10.0.0.9"];
			const candidatePath = path.join(home, "candidate.json");
			await fs.writeFile(candidatePath, `${JSON.stringify(candidate, null, 2)}\n`);

			const result = await runGateCli({
				action: "bench",
				shadow: true,
				configFile: candidatePath,
				json: true,
				paths,
				env: {},
				shadowRunner,
			});
			expect(result.code).toBe(0);
			expect((result.json as { shadow: boolean }).shadow).toBe(true);
			expect(starts).toHaveLength(1);
			expect(starts[0].config.dns.servers).toEqual(["10.0.0.9"]);
			expect(starts[0].mode).toBe("dry-run");
		} finally {
			for (const gate of shadowGates) await gate.stop().catch(() => {});
		}
	});

	it("creates the default config with config init", async () => {
		const first = await runGateCli({ action: "config", verb: "init", json: true, paths, env: {} });
		expect(first.code).toBe(0);
		expect((first.json as { created: boolean }).created).toBe(true);
		expect(await fs.readFile(paths.configPath, "utf8")).toContain('"defaultMode": "dry-run"');

		const second = await runGateCli({ action: "config", verb: "init", json: true, paths, env: {} });
		expect(second.code).toBe(0);
		expect((second.json as { created: boolean }).created).toBe(false);
	});

	it("refuses config apply outside dry-run before touching the config", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		await fs.writeFile(paths.draftPath, `${JSON.stringify(candidate, null, 2)}\n`);

		const gate = liveGate("on");
		const result = await runGateCli({
			action: "config",
			verb: "apply",
			draftPath: paths.draftPath,
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
		});
		expect(result.code).toBe(1);
		expect((result.json as { applied: boolean }).applied).toBe(false);
		expect(result.text).toContain("read-only in on mode");
		expect((await store.load()).config.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);
	});

	it("applies a dry-run draft and reloads the live gate", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		await fs.writeFile(paths.draftPath, `${JSON.stringify(candidate, null, 2)}\n`);

		const gate = liveGate("dry-run");
		const result = await runGateCli({
			action: "config",
			verb: "apply",
			draftPath: paths.draftPath,
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
		});
		expect(result.code).toBe(0);
		const json = result.json as { applied: boolean; reloaded: boolean; changedPaths: string[]; hash: string };
		expect(json.applied).toBe(true);
		expect(json.reloaded).toBe(true);
		expect(json.changedPaths).toEqual(["dns.servers"]);
		expect(gate.state.configHash).toBe(json.hash);
		expect(gate.requests.some(request => request.path === "/admin/reload")).toBe(true);
		expect((await store.load()).config.dns.servers).toEqual(["10.0.0.9"]);
	});

	it("reports an applied config whose live reload failed", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		await fs.writeFile(paths.draftPath, `${JSON.stringify(candidate, null, 2)}\n`);

		const gate = liveGate("dry-run");
		const base = createHostClient({ baseUrl: gate.url });
		const failingReload: HostClient = {
			health: () => base.health(),
			state: () => base.state(),
			setMode: mode => base.setMode(mode),
			check: () => base.check(),
			reload: async () => {
				throw new Error("reload down");
			},
		};
		const result = await runGateCli({
			action: "config",
			verb: "apply",
			draftPath: paths.draftPath,
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: failingReload,
		});
		expect(result.code).toBe(1);
		const json = result.json as { applied: boolean; reloaded: boolean; reloadError: string };
		expect(json.applied).toBe(true);
		expect(json.reloaded).toBe(false);
		expect(json.reloadError).toContain("reload down");
	});

	it("finishes an update session by auto-enabling after checks", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft({ finishMode: "on" });
		const gate = liveGate("dry-run");
		const result = await runGateCli({
			action: "update",
			verb: "finish",
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});
		expect(result.code).toBe(0);
		expect(gate.state.mode).toBe("on");
		expect((result.json as { mode: string; status: string }).mode).toBe("on");
		expect((result.json as { status: string }).status).toBe("finished");
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(true);
		expect(gate.requests.some(request => request.path === "/admin/mode")).toBe(true);
	});

	it("leaves the gate dry-run when update finish checks fail", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft({ finishMode: "on" });
		const failed = makeVerdict("dry-run");
		failed.ok = false;
		failed.problems = ["egress drift"];
		const gate = startFakeGate({ mode: "dry-run", verdict: failed });
		gates.push(gate);
		const result = await runGateCli({
			action: "update",
			verb: "finish",
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});
		expect(result.code).toBe(1);
		expect(gate.state.mode).toBe("dry-run");
		expect((result.json as { mode: string }).mode).toBe("dry-run");
		expect(result.text).toContain("auto-on was blocked");
	});

	it("keeps dry-run for --stay-dry-run and rejects a missing token", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft({ finishMode: "dry-run" });
		const gate = liveGate("dry-run");
		const result = await runGateCli({
			action: "update",
			verb: "finish",
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});
		expect(result.code).toBe(0);
		expect(gate.state.mode).toBe("dry-run");
		expect((result.json as { mode: string }).mode).toBe("dry-run");

		const missing = await runGateCli({ action: "update", verb: "finish", paths, env: {}, json: true });
		expect(missing.code).toBe(1);
		expect(missing.text).toContain("needs --session-token");
	});

	it("does not override a gate that is off during update finish", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft({ finishMode: "on" });
		const gate = liveGate("off");
		const result = await runGateCli({
			action: "update",
			verb: "finish",
			sessionToken: draft.session.token,
			json: true,
			paths,
			env: {},
			client: createHostClient({ baseUrl: gate.url }),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});
		expect(result.code).toBe(1);
		expect(gate.state.mode).toBe("off");
		expect(result.text).toContain("auto-on skipped");
	});

	it("rejects unknown commands with usage", async () => {
		const result = await runGateCli({ action: "wat", paths, env: {} });
		expect(result.code).toBe(1);
		expect(result.text).toContain("Usage: omp gate");
	});
});
