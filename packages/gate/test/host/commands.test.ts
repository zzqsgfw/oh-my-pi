import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { resolveGatePaths } from "@oh-my-pi/omp-gate";
import type { ConfigStore } from "@oh-my-pi/omp-gate";
import { createHostClient } from "@oh-my-pi/omp-gate/host/client";
import {
	type GateCommandOutput,
	parseGateCommand,
	runGateCommand,
	runGateStatus,
	runGateUpdateFinish,
} from "@oh-my-pi/omp-gate/host/commands";
import { createFileConfigStore } from "@oh-my-pi/omp-gate/host/config";
import { createFakeClock, makeFullCheck, makeVerdict, startFakeGate } from "./fake-gate";
import type { FakeGate } from "./fake-gate";

interface CapturedRuntime extends GateCommandOutput {
	lines: string[];
	reports: string[];
	confirms: { title: string; message: string }[];
}

function makeRuntime(answer?: boolean): CapturedRuntime {
	const lines: string[] = [];
	const reports: string[] = [];
	const confirms: { title: string; message: string }[] = [];
	const runtime: CapturedRuntime = {
		lines,
		reports,
		confirms,
		output: (text: string) => {
			lines.push(text);
		},
		report: (_title: string, text: string) => {
			reports.push(text);
		},
	};
	if (answer !== undefined) {
		runtime.confirm = async (title: string, message: string) => {
			confirms.push({ title, message });
			return answer;
		};
	}
	return runtime;
}

interface Fixture {
	root: string;
	paths: ReturnType<typeof resolveGatePaths>;
	store: ConfigStore;
	clock: ReturnType<typeof createFakeClock>["clock"];
}

async function makeFixture(): Promise<Fixture> {
	const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-commands-"));
	const paths = resolveGatePaths({ home: root, env: {} });
	const { clock } = createFakeClock();
	const store = createFileConfigStore({ paths, clock });
	await store.ensure();
	return { root, paths, store, clock };
}

async function exists(file: string): Promise<boolean> {
	try {
		await fs.access(file);
		return true;
	} catch {
		return false;
	}
}

describe("/ip-gate commands", () => {
	const gates: FakeGate[] = [];
	const dirs: string[] = [];

	afterEach(async () => {
		for (const gate of gates.splice(0)) {
			await gate.stop().catch(() => {});
		}
		for (const dir of dirs.splice(0)) {
			await fs.rm(dir, { recursive: true, force: true });
		}
	});

	async function setup(): Promise<Fixture> {
		const result = await makeFixture();
		dirs.push(result.root);
		return result;
	}

	function fakeGate(options: Parameters<typeof startFakeGate>[0] = {}): FakeGate {
		const gate = startFakeGate(options);
		gates.push(gate);
		return gate;
	}

	function optionsFor(fixture: Fixture, gate: FakeGate) {
		return {
			paths: fixture.paths,
			store: fixture.store,
			clock: fixture.clock,
			gateUrl: gate.url,
			client: createHostClient({ baseUrl: gate.url, token: "test-token" }),
		};
	}

	it("parses subcommands and defaults to status", () => {
		expect(parseGateCommand("")).toBe("status");
		expect(parseGateCommand("status")).toBe("status");
		expect(parseGateCommand("update")).toBe("update");
		expect(parseGateCommand("dry-run")).toBe("dry-run");
		expect(parseGateCommand("off")).toBe("off");
		expect(parseGateCommand("ON")).toBe("on");
		expect(parseGateCommand("lock")).toBeNull();
		expect(parseGateCommand("status extra")).toBe("status");
	});

	it("reports gate state without touching the model or mode", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		gate.state.lastCheck = makeFullCheck("2026-12-10T00:00:02.000Z");
		gate.state.egress = {
			state: "ok",
			ip: "203.0.113.7",
			allowed: true,
			url: "https://ip.example.test",
			checkedAt: "2026-12-10T00:00:02.000Z",
			expiresAt: "2026-12-10T00:00:17.000Z",
			stale: false,
			problems: [],
		};
		const runtime = makeRuntime();
		const result = await runGateCommand("status", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("handled");
		const report = runtime.reports.join("\n");
		expect(report).toContain("mode: dry-run");
		expect(report).toContain("egress: 203.0.113.7 allowed");
		expect(report).toContain("traces:");
		expect(gate.state.mode).toBe("dry-run");
		expect(gate.requests.some(request => request.path === "/admin/mode")).toBe(false);
	});

	it("status falls back to the gate URL when the config is missing", async () => {
		const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-noconfig-"));
		dirs.push(root);
		const paths = resolveGatePaths({ home: root, env: {} });
		const store = createFileConfigStore({ paths });
		const gate = fakeGate();
		const runtime = makeRuntime();
		const result = await runGateStatus(runtime, {
			paths,
			store,
			clock: createFakeClock().clock,
			env: { OMP_GATE_URL: gate.url },
		});
		expect(result.status).toBe("handled");
		expect(runtime.reports.join("\n")).toContain("mode: dry-run");
	});

	it("update creates a tuning draft in dry-run without changing mode", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "dry-run" });
		const runtime = makeRuntime();
		const result = await runGateCommand("update", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("tuning");
		if (result.status !== "tuning") return;
		expect(result.tuning.mode).toBe("dry-run");
		expect(result.tuning.previousMode).toBe("dry-run");
		expect(result.tuning.finishMode).toBe("on");
		expect(result.tuning.session.token.length).toBeGreaterThan(20);
		expect(await exists(result.tuning.draftPath)).toBe(true);
		expect(gate.state.mode).toBe("dry-run");
		expect(gate.requests.some(request => request.path === "/admin/mode")).toBe(false);
	});

	it("update honors --stay-dry-run for the finalizer target", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "off" });
		const runtime = makeRuntime();
		const result = await runGateCommand("update", runtime, {
			...optionsFor(fixture, gate),
			updateFinishMode: "dry-run",
		});

		expect(result.status).toBe("tuning");
		if (result.status !== "tuning") return;
		expect(result.tuning.finishMode).toBe("dry-run");
		expect(result.tuning.session.finishMode).toBe("dry-run");
	});

	it("update finish auto-enables after the same checks as on", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "dry-run" });
		const draft = await fixture.store.createDraft({ finishMode: "on" });
		const runtime = makeRuntime();

		const result = await runGateUpdateFinish(runtime, draft.session.token, {
			...optionsFor(fixture, gate),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});

		expect(result.status).toBe("finished");
		expect(result.mode).toBe("on");
		expect(gate.state.mode).toBe("on");
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(true);
		expect(runtime.lines.join("\n")).toContain("gate is on");
	});

	it("update finish leaves dry-run when the check fails and cannot be replayed", async () => {
		const fixture = await setup();
		const failed = makeVerdict("dry-run");
		failed.ok = false;
		failed.reason = "egress_ip_drift";
		failed.problems = ["egress 198.51.100.9 is not in egress.allowed"];
		const gate = fakeGate({ mode: "dry-run", verdict: failed });
		const draft = await fixture.store.createDraft({ finishMode: "on" });
		const runtime = makeRuntime();

		const result = await runGateUpdateFinish(runtime, draft.session.token, {
			...optionsFor(fixture, gate),
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});
		expect(result.status).toBe("failed");
		expect(result.mode).toBe("dry-run");
		expect(gate.state.mode).toBe("dry-run");
		expect(runtime.lines.join("\n")).toContain("auto-on was blocked");

		const replay = await runGateUpdateFinish(makeRuntime(), draft.session.token, optionsFor(fixture, gate));
		expect(replay.status).toBe("failed");
		expect(replay.sessionId).toBeNull();
	});

	it("update finish respects --stay-dry-run", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "dry-run" });
		const draft = await fixture.store.createDraft({ finishMode: "dry-run" });
		const runtime = makeRuntime();

		const result = await runGateUpdateFinish(runtime, draft.session.token, optionsFor(fixture, gate));
		expect(result.status).toBe("finished");
		expect(result.mode).toBe("dry-run");
		expect(gate.state.mode).toBe("dry-run");
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(false);
		expect(runtime.lines.join("\n")).toContain("remains dry-run");
	});

	it("update finish does not override a gate that is off", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "off" });
		const draft = await fixture.store.createDraft({ finishMode: "on" });
		const runtime = makeRuntime();

		const result = await runGateUpdateFinish(runtime, draft.session.token, optionsFor(fixture, gate));
		expect(result.status).toBe("failed");
		expect(result.mode).toBe("off");
		expect(gate.state.mode).toBe("off");
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(false);
		expect(runtime.lines.join("\n")).toContain("auto-on skipped");
	});

	it("update enters dry-run first when the gate is off", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "off" });
		const runtime = makeRuntime();
		const result = await runGateCommand("update", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("tuning");
		expect(gate.state.mode).toBe("dry-run");
		const modeCall = gate.requests.find(request => request.path === "/admin/mode");
		expect((modeCall?.body as { mode?: string } | null)?.mode).toBe("dry-run");
	});

	it("update switches an on gate to dry-run and creates a draft", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "on" });
		const runtime = makeRuntime();
		const result = await runGateCommand("update", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("tuning");
		expect(runtime.lines.join("\n")).toContain("switched on -> dry-run for tuning");
		expect(await exists(fixture.paths.draftPath)).toBe(true);
		expect(gate.state.mode).toBe("dry-run");
		const modeCall = gate.requests.find(request => request.path === "/admin/mode");
		expect((modeCall?.body as { mode?: string } | null)?.mode).toBe("dry-run");
	});

	it("dry-run and off switch the gate mode", async () => {
		const fixture = await setup();
		const gate = fakeGate({ mode: "on" });
		const runtime = makeRuntime();

		const off = await runGateCommand("off", runtime, optionsFor(fixture, gate));
		expect(off.status).toBe("handled");
		expect(gate.state.mode).toBe("off");

		const dry = await runGateCommand("dry-run", runtime, optionsFor(fixture, gate));
		expect(dry.status).toBe("handled");
		expect(gate.state.mode).toBe("dry-run");
	});

	it("on refuses when config integrity fails before asking or checking", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		const runtime = makeRuntime(true);
		const result = await runGateCommand("on", runtime, {
			...optionsFor(fixture, gate),
			verifyIntegrity: async () => ({ ok: false, reasons: ["config hash does not match the integrity marker"] }),
		});

		expect(result.status).toBe("failed");
		expect(runtime.lines.join("\n")).toContain("config integrity check failed");
		expect(runtime.confirms.length).toBe(0);
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(false);
		expect(gate.state.mode).toBe("dry-run");
	});

	it("on refuses a failed egress/purity check without confirmation", async () => {
		const fixture = await setup();
		const failed = makeVerdict("dry-run");
		failed.ok = false;
		failed.reason = "egress_ip_drift";
		failed.problems = ["egress 198.51.100.9 is not in egress.allowed"];
		const gate = fakeGate({ verdict: failed });
		const runtime = makeRuntime(true);
		const result = await runGateCommand("on", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("failed");
		expect([...runtime.lines, ...runtime.reports].join("\n")).toContain("refusing to enable");
		expect(runtime.confirms.length).toBe(0);
		expect(gate.state.mode).toBe("dry-run");
	});

	it("on refuses without an interactive confirmation surface", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		const runtime = makeRuntime();
		const result = await runGateCommand("on", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("failed");
		expect(runtime.lines.join("\n")).toContain("without user confirmation");
		expect(gate.state.mode).toBe("dry-run");
	});

	it("on does nothing when the user declines", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		const runtime = makeRuntime(false);
		const result = await runGateCommand("on", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("failed");
		expect(runtime.confirms.length).toBe(1);
		expect(runtime.lines.join("\n")).toContain("on cancelled");
		expect(gate.state.mode).toBe("dry-run");
	});

	it("on reloads a changed config, checks, then enables after confirmation", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		gate.state.configHash = "stale-hash";
		const runtime = makeRuntime(true);
		const result = await runGateCommand("on", runtime, optionsFor(fixture, gate));

		expect(result.status).toBe("handled");
		expect(runtime.confirms.length).toBe(1);
		expect(runtime.confirms[0]?.message).toContain("check: ok");
		expect(gate.requests.some(request => request.path === "/admin/reload")).toBe(true);
		expect(gate.requests.some(request => request.path === "/admin/check")).toBe(true);
		expect(gate.state.mode).toBe("on");
	});

	it("status reports an unreachable gate as a plain error", async () => {
		const fixture = await setup();
		const gate = fakeGate();
		const url = gate.url;
		await gate.stop();
		gates.length = 0;
		const runtime = makeRuntime();
		const result = await runGateStatus(runtime, {
			paths: fixture.paths,
			store: fixture.store,
			clock: fixture.clock,
			env: {},
			gateUrl: url,
		});
		expect(result.status).toBe("failed");
		expect(runtime.lines.join("\n")).toContain("cannot reach the gate");
	});
});
