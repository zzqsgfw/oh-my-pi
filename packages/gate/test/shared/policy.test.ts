import { describe, expect, it } from "bun:test";
import {
	assertValidGateConfig,
	configWriteIssues,
	diffConfigPaths,
	guardrailHash,
	hashGateConfig,
	isTunablePath,
	modePolicy,
	tuningEntry,
	validateConfigApply,
	validateGateConfig,
	validateOnEntry,
} from "@oh-my-pi/omp-gate/shared/policy";
import { createDefaultGateConfig, type GateConfig } from "@oh-my-pi/omp-gate/shared/types";

function config(): GateConfig {
	return createDefaultGateConfig();
}

function clone(value: GateConfig): GateConfig {
	return structuredClone(value);
}

describe("config schema validation", () => {
	it("accepts the design default", () => {
		const result = validateGateConfig(config());
		expect(result.ok).toBe(true);
		expect(result.issues).toEqual([]);
		expect(result.config).not.toBeNull();
		expect(result.hash).toStartWith("sha256:");
		expect(result.guardrailHash).toBe(guardrailHash(result.config!));
	});

	it("rejects a missing section, a bad port, and a bad mode", () => {
		const raw = config() as unknown as Record<string, unknown>;
		delete raw.tuning;
		const missing = validateGateConfig(raw);
		expect(missing.ok).toBe(false);
		expect(missing.issues.some(issue => issue.path === "tuning" && issue.message.includes("missing"))).toBe(true);

		const bad = config();
		bad.gate.port = 0;
		bad.gate.defaultMode = "lock" as never;
		const result = validateGateConfig(bad);
		expect(result.ok).toBe(false);
		expect(result.issues.some(issue => issue.path === "gate.port")).toBe(true);
		expect(result.issues.some(issue => issue.path === "gate.defaultMode")).toBe(true);
	});

	it("rejects unknown fields instead of silently ignoring typos", () => {
		const raw = config() as unknown as Record<string, unknown>;
		raw.egres = raw.egress;
		(raw.egress as Record<string, unknown>).extra = true;
		const result = validateGateConfig(raw);
		expect(result.ok).toBe(false);
		expect(result.issues.map(issue => issue.path)).toContain("egres");
		expect(result.issues.map(issue => issue.path)).toContain("egress.extra");
	});

	it("validates guardrail-shaped values (IPs, countries, regex)", () => {
		const bad = config();
		bad.egress.allowed = ["not-an-ip"];
		bad.purity.country.forbid = ["sg"];
		bad.purity.classification.denyRegex = ["("];
		bad.purity.hardFlags = ["made-up" as never];
		const result = validateGateConfig(bad);
		expect(result.ok).toBe(false);
		const paths = result.issues.map(issue => issue.path);
		expect(paths).toContain("egress.allowed[0]");
		expect(paths).toContain("purity.country.forbid[0]");
		expect(paths).toContain("purity.classification.denyRegex[0]");
		expect(paths).toContain("purity.hardFlags[0]");
	});

	it("allows IP/CIDR/ASN egress entries and only DNS tunables", () => {
		const good = config();
		good.egress.allowed = ["203.0.113.7", "203.0.113.0/24", "AS64500"];
		expect(validateGateConfig(good).ok).toBe(true);

		expect(isTunablePath("dns.servers")).toBe(true);
		expect(isTunablePath("dns.candidates")).toBe(true);
		expect(isTunablePath("egress.allowed")).toBe(false);
		expect(isTunablePath("purity.maxRisk")).toBe(false);

		const guardrailAsTunable = config();
		guardrailAsTunable.tuning.allowedPaths = ["egress.allowed"];
		const result = validateGateConfig(guardrailAsTunable);
		expect(result.ok).toBe(false);
		expect(result.issues.some(issue => issue.path === "tuning.allowedPaths[0]")).toBe(true);

		const foreignTunable = config();
		foreignTunable.tuning.allowedPaths = ["purity.sources.cdnping.url"];
		expect(validateGateConfig(foreignTunable).ok).toBe(false);
	});

	it("assertValidGateConfig throws a readable message", () => {
		const bad = config();
		bad.tuning.maxIterations = -1;
		expect(() => assertValidGateConfig(bad)).toThrow(/tuning.maxIterations/);
	});
});

describe("config hashes and diffs", () => {
	it("hashes guardrails independently of tunables", () => {
		const base = config();
		const tunable = clone(base);
		tunable.dns.servers = ["198.51.100.53"];
		tunable.dns.candidates = [["198.51.100.53"]];
		expect(guardrailHash(tunable)).toBe(guardrailHash(base));
		expect(hashGateConfig(tunable)).not.toBe(hashGateConfig(base));

		const guardrail = clone(base);
		guardrail.purity.maxRisk = 99;
		expect(guardrailHash(guardrail)).not.toBe(guardrailHash(base));
		expect(hashGateConfig(guardrail)).not.toBe(hashGateConfig(base));
	});

	it("reports leaf paths for nested changes", () => {
		const left = config();
		const right = clone(left);
		right.dns.servers = ["198.51.100.53"];
		right.purity.maxRisk = 60;
		right.traces.hosts.claude = "claude.example";
		const changed = diffConfigPaths(left, right).sort();
		expect(changed).toEqual(["dns.servers", "purity.maxRisk", "traces.hosts.claude"]);
		expect(diffConfigPaths(left, clone(left))).toEqual([]);
	});
});

describe("config apply validation", () => {
	it("accepts changes inside tuning.allowedPaths", () => {
		const live = config();
		const draft = clone(live);
		draft.dns.servers = ["198.51.100.53"];
		draft.dns.protocol = "tcp";
		const check = validateConfigApply({ live, draft });
		expect(check.ok).toBe(true);
		expect(check.changedPaths).toEqual(["dns.protocol", "dns.servers"]);
		expect(check.disallowedChanges).toEqual([]);
		expect(check.configHash).toStartWith("sha256:");
	});

	it("refuses guardrail changes even when the schema is valid", () => {
		const live = config();
		const draft = clone(live);
		draft.purity.maxRisk = 99;
		draft.providers.gated.push("local-model");
		const check = validateConfigApply({ live, draft });
		expect(check.ok).toBe(false);
		expect(check.guardrailChanges.sort()).toEqual(["providers.gated", "purity.maxRisk"]);
		expect(check.issues.some(issue => issue.path === "purity.maxRisk")).toBe(true);
		expect(check.issues.some(issue => issue.path === "providers.gated")).toBe(true);
	});

	it("refuses paths outside the session allow-list", () => {
		const live = config();
		const draft = clone(live);
		draft.purity.sources.cdnping.url = "https://example.test";
		const check = validateConfigApply({ live, draft, allowedPaths: ["dns.servers"] });
		expect(check.ok).toBe(false);
		expect(check.disallowedChanges).toEqual(["purity.sources.cdnping.url"]);
	});

	it("refuses a stale tuning-session guardrail hash", () => {
		const live = config();
		const draft = clone(live);
		draft.dns.timeoutMs = 1000;
		const check = validateConfigApply({ live, draft, expectedGuardrailHash: "sha256:stale" });
		expect(check.ok).toBe(false);
		expect(check.issues.some(issue => issue.path === "guardrails")).toBe(true);
		expect(check.liveGuardrailHash).toBe(guardrailHash(live));
	});

	it("refuses an invalid draft and reports schema issues", () => {
		const live = config();
		const draft = clone(live);
		draft.dns.servers = ["not-an-ip"];
		const check = validateConfigApply({ live, draft });
		expect(check.ok).toBe(false);
		expect(check.issues.some(issue => issue.path === "dns.servers[0]")).toBe(true);
		expect(check.configHash).toBeNull();
	});
});

describe("mode guards", () => {
	it("maps on / dry-run / off to check, refuse, and write behavior", () => {
		expect(modePolicy("on")).toEqual({
			checks: true,
			refuses: true,
			configWritable: false,
			tuning: "refused",
			metrics: true,
		});
		expect(modePolicy("dry-run")).toEqual({
			checks: true,
			refuses: false,
			configWritable: true,
			tuning: "allowed",
			metrics: true,
		});
		expect(modePolicy("off")).toEqual({
			checks: false,
			refuses: false,
			configWritable: false,
			tuning: "requires-dry-run",
			metrics: false,
		});
	});

	it("only writes config in dry-run", () => {
		expect(configWriteIssues("dry-run")).toEqual([]);
		expect(configWriteIssues("on")[0]?.path).toBe("mode");
		expect(configWriteIssues("off")[0]?.path).toBe("mode");
	});

	it("starts tuning from dry-run and switches from off or on", () => {
		expect(tuningEntry("dry-run")).toMatchObject({ ok: true, requiresDryRun: false });
		expect(tuningEntry("off")).toMatchObject({ ok: true, requiresDryRun: true });
		expect(tuningEntry("on")).toMatchObject({ ok: true, requiresDryRun: true });
	});

	it("refuses on with an invalid or hand-edited config", () => {
		expect(
			validateOnEntry({
				configValid: true,
				configHash: "sha256:a",
				guardrailHash: "sha256:g",
				expectedConfigHash: "sha256:a",
				expectedGuardrailHash: "sha256:g",
			}),
		).toEqual([]);

		const invalid = validateOnEntry({
			configValid: false,
			configHash: null,
			guardrailHash: "sha256:g",
			expectedConfigHash: "sha256:a",
		});
		expect(invalid.some(issue => issue.message.includes("invalid"))).toBe(true);

		const edited = validateOnEntry({
			configValid: true,
			configHash: "sha256:b",
			guardrailHash: "sha256:g2",
			expectedConfigHash: "sha256:a",
			expectedGuardrailHash: "sha256:g",
		});
		expect(edited.map(issue => issue.path).sort()).toEqual(["config", "guardrails"]);
	});
});
