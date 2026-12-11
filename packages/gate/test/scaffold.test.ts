import { describe, expect, it } from "bun:test";
import {
	GATE_MODES,
	GATE_STATE_VERSION,
	createDefaultGateConfig,
	emptyGateState,
	isGateMode,
	isGuardrailPath,
	resolveGatePaths,
} from "@oh-my-pi/omp-gate";

describe("@oh-my-pi/omp-gate scaffold", () => {
	it("exposes the mode vocabulary", () => {
		expect(GATE_MODES).toEqual(["on", "dry-run", "off"]);
		expect(isGateMode("dry-run")).toBe(true);
		expect(isGateMode("lock")).toBe(false);
	});

	it("defaults to dry-run and keeps guardrails immutable", () => {
		const config = createDefaultGateConfig();
		expect(config.gate).toEqual({ port: 3128, defaultMode: "dry-run" });
		expect(config.tuning.allowedPaths).toEqual([
			"dns.servers",
			"dns.candidates",
			"dns.protocol",
			"dns.timeoutMs",
			"dns.cacheTtlSec",
		]);
		expect(isGuardrailPath("egress.allowed")).toBe(true);
		expect(isGuardrailPath("purity.country.forbid")).toBe(true);
		expect(isGuardrailPath("dns.servers")).toBe(false);
	});

	it("creates an empty state with the design version", () => {
		const state = emptyGateState("dry-run", "hash", "2026-12-10T00:00:00.000Z");
		expect(state.version).toBe(GATE_STATE_VERSION);
		expect(state.mode).toBe("dry-run");
		expect(state.health.healthy).toBe(false);
		expect(state.lastCheck).toBeNull();
	});

	it("resolves the design config/state paths and honors overrides", () => {
		const paths = resolveGatePaths({ home: "/home/test", env: {} });
		expect(paths.configPath).toBe("/home/test/.config/omp/gate/config.json");
		expect(paths.draftPath).toBe("/home/test/.local/state/omp/gate/config.draft.json");
		expect(paths.statePath).toBe("/home/test/.local/state/omp/gate/state.json");

		const overridden = resolveGatePaths({
			home: "/home/test",
			env: { OMP_GATE_CONFIG: "/etc/gate.json", OMP_GATE_STATE_DIR: "/var/gate" },
		});
		expect(overridden.configPath).toBe("/etc/gate.json");
		expect(overridden.stateDir).toBe("/var/gate");
	});
});
