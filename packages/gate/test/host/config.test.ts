import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { createDefaultGateConfig, resolveGatePaths } from "@oh-my-pi/omp-gate";
import type { GateConfig, GatePaths } from "@oh-my-pi/omp-gate";
import {
	GateConfigError,
	changedConfigPaths,
	createFileConfigStore,
	hashGateConfig,
	hashGuardrails,
	isIpOrCidr,
	readIntegrityMarker,
	validateGateConfig,
} from "@oh-my-pi/omp-gate/host/config";
import { createFakeClock } from "./fake-gate";

function validConfig(): GateConfig {
	const config = createDefaultGateConfig();
	config.dns.servers = ["10.0.0.1", "10.0.0.2"];
	config.dns.candidates = [["10.0.0.1", "10.0.0.2"], ["10.0.0.3"]];
	config.egress.probeUrls = ["https://ip.example.test/echo"];
	config.egress.allowed = ["203.0.113.7", "203.0.113.0/24"];
	return config;
}

describe("gate config store", () => {
	let home: string;
	let paths: GatePaths;

	beforeEach(async () => {
		home = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-config-"));
		paths = resolveGatePaths({ home, env: {} });
	});

	afterEach(async () => {
		await fs.rm(home, { recursive: true, force: true });
	});

	async function writeLive(config: GateConfig): Promise<void> {
		await fs.mkdir(path.dirname(paths.configPath), { recursive: true });
		await fs.writeFile(paths.configPath, `${JSON.stringify(config, null, 2)}\n`);
	}

	it("stakes defaults on ensure and never overwrites an existing config", async () => {
		const store = createFileConfigStore({ paths });
		const loaded = await store.ensure();
		expect(loaded.config.gate).toEqual({ port: 3128, defaultMode: "dry-run" });
		expect(loaded.config.egress.allowed).toEqual([]);

		const raw = await fs.readFile(paths.configPath, "utf8");
		expect(raw.endsWith("\n")).toBe(true);
		const stat = await fs.stat(paths.configPath);
		expect(stat.mode & 0o777).toBe(0o600);

		await writeLive(validConfig());
		const again = await store.ensure();
		expect(again.config.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);
	});

	it("reports a missing config distinctly from an invalid one", async () => {
		const store = createFileConfigStore({ paths });
		await expect(store.load()).rejects.toMatchObject({ code: "missing" });

		await fs.mkdir(path.dirname(paths.configPath), { recursive: true });
		await fs.writeFile(paths.configPath, "{ not json");
		await expect(store.ensure()).rejects.toBeInstanceOf(GateConfigError);
		expect(await fs.readFile(paths.configPath, "utf8")).toBe("{ not json");
	});

	it("accepts the full design schema", () => {
		const result = validateGateConfig(validConfig());
		expect(result.ok).toBe(true);
		expect(result.config).not.toBeNull();
		expect(result.hash).toHaveLength(64);
		expect(result.guardrailHash).toHaveLength(64);
	});

	it("rejects unknown keys and malformed values with dotted paths", () => {
		const cases: Array<{ name: string; path: string; mutate: (config: Record<string, any>) => void }> = [
			{
				name: "unknown top-level key",
				path: "surprise",
				mutate: config => {
					config.surprise = true;
				},
			},
			{
				name: "unknown nested key",
				path: "gate.bogus",
				mutate: config => {
					config.gate.bogus = 1;
				},
			},
			{
				name: "port out of range",
				path: "gate.port",
				mutate: config => {
					config.gate.port = 0;
				},
			},
			{
				name: "bad default mode",
				path: "gate.defaultMode",
				mutate: config => {
					config.gate.defaultMode = "lock";
				},
			},
			{
				name: "hostname as DNS server",
				path: "dns.servers.0",
				mutate: config => {
					config.dns.servers = ["dns.example.com"];
				},
			},
			{
				name: "bad CIDR",
				path: "egress.allowed.1",
				mutate: config => {
					config.egress.allowed = ["203.0.113.7", "203.0.113.0/33"];
				},
			},
			{
				name: "non-http probe URL",
				path: "egress.probeUrls.0",
				mutate: config => {
					config.egress.probeUrls = ["ftp://example.test"];
				},
			},
			{
				name: "invalid regex",
				path: "purity.classification.denyRegex.0",
				mutate: config => {
					config.purity.classification.denyRegex = ["("];
				},
			},
			{
				name: "duplicate hard flag",
				path: "purity.hardFlags.1",
				mutate: config => {
					config.purity.hardFlags = ["tor", "tor"];
				},
			},
			{
				name: "bad hosting policy",
				path: "purity.classification.hosting",
				mutate: config => {
					config.purity.classification.hosting = "blocked";
				},
			},
			{
				name: "unknown purity source",
				path: "purity.sources.extra",
				mutate: config => {
					config.purity.sources.extra = { url: "https://example.test", timeoutMs: 10 };
				},
			},
			{
				name: "guardrail in tunables",
				path: "tuning.allowedPaths.5",
				mutate: config => {
					config.tuning.allowedPaths.push("egress.allowed");
				},
			},
			{
				name: "unknown tunable path",
				path: "tuning.allowedPaths.5",
				mutate: config => {
					config.tuning.allowedPaths.push("dns.bogus");
				},
			},
		];
		for (const testCase of cases) {
			const config = validConfig() as unknown as Record<string, any>;
			testCase.mutate(config);
			const result = validateGateConfig(config);
			expect(result.ok, testCase.name).toBe(false);
			expect(
				result.issues.map(issue => issue.path),
				testCase.name,
			).toContain(testCase.path);
		}
	});

	it("validates IPs and CIDRs", () => {
		expect(isIpOrCidr("10.0.0.1")).toBe(true);
		expect(isIpOrCidr("203.0.113.0/24")).toBe(true);
		expect(isIpOrCidr("2001:db8::/32")).toBe(true);
		expect(isIpOrCidr("10.0.0.0/33")).toBe(false);
		expect(isIpOrCidr("1.2.3.4/-1")).toBe(false);
		expect(isIpOrCidr("dns.example.com")).toBe(false);
		expect(isIpOrCidr("")).toBe(false);
	});

	it("hashes canonically and separates guardrails from tunables", () => {
		const config = validConfig();
		const reversed = Object.fromEntries(Object.entries(config).reverse()) as unknown as GateConfig;
		expect(hashGateConfig(reversed)).toBe(hashGateConfig(config));

		const changed = structuredClone(config);
		changed.dns.servers = ["10.0.0.9"];
		expect(hashGateConfig(changed)).not.toBe(hashGateConfig(config));
		expect(hashGuardrails(changed)).toBe(hashGuardrails(config));

		changed.purity.maxRisk = 60;
		expect(hashGuardrails(changed)).not.toBe(hashGuardrails(config));
	});

	it("lists changed paths with arrays as atomic tunable paths", () => {
		const before = validConfig();
		const after = structuredClone(before);
		after.dns.servers.push("10.0.0.4");
		after.dns.candidates[0].push("10.0.0.5");
		after.traces.hosts.chatgpt = "chatgpt.example.test";
		expect(changedConfigPaths(before, after)).toEqual(["dns.candidates", "dns.servers", "traces.hosts.chatgpt"]);
		expect(changedConfigPaths(before, structuredClone(before))).toEqual([]);
	});

	it("creates a draft + tuning session and applies a whitelisted change", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		expect(draft.path).toBe(paths.draftPath);
		expect(draft.session.token.length).toBeGreaterThanOrEqual(32);
		expect(draft.session.guardrailHash).toBe(hashGuardrails(draft.config));
		expect(JSON.parse(await fs.readFile(paths.draftPath, "utf8"))).toEqual(draft.config);
		const sessionFile = path.join(paths.stateDir, "sessions", `${draft.session.id}.json`);
		expect((await fs.stat(sessionFile)).mode & 0o777).toBe(0o600);

		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		const result = await store.apply({ sessionToken: draft.session.token, draft: candidate });

		expect(result.applied).toBe(true);
		expect(result.changedPaths).toEqual(["dns.servers"]);
		expect(result.backupPath).not.toBeNull();
		const live = await store.load();
		expect(live.config.dns.servers).toEqual(["10.0.0.9"]);
		expect(live.hash).toBe(hashGateConfig(live.config));

		const backup = JSON.parse(await fs.readFile(result.backupPath as string, "utf8")) as GateConfig;
		expect(backup.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);

		const marker = await readIntegrityMarker(paths.configPath);
		expect(marker?.hash).toBe(live.hash);
		expect(marker?.guardrailHash).toBe(hashGuardrails(live.config));
		expect((await store.verifyIntegrity()).ok).toBe(true);

		const leftovers = (await fs.readdir(path.dirname(paths.configPath))).filter(name => name.includes(".tmp-"));
		expect(leftovers).toEqual([]);

		// The session token is single-use.
		const replay = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(replay.applied).toBe(false);
		expect(replay.issues[0]?.path).toBe("session");
	});

	it("applies the draft file edited by the tuning skill", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.protocol = "tcp";
		await fs.writeFile(paths.draftPath, `${JSON.stringify(candidate, null, 2)}\n`);

		const result = await store.apply({ sessionToken: draft.session.token });
		expect(result.applied).toBe(true);
		expect(result.changedPaths).toEqual(["dns.protocol"]);
		expect((await store.load()).config.dns.protocol).toBe("tcp");
	});

	it("treats an unchanged draft as an idempotent apply without a backup", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const result = await store.apply({ sessionToken: draft.session.token, draft: draft.config });
		expect(result.applied).toBe(true);
		expect(result.changedPaths).toEqual([]);
		expect(result.backupPath).toBeNull();
	});

	it("rejects guardrail changes and leaves the live config untouched", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.purity.maxRisk = 80;
		candidate.egress.allowed = ["198.51.100.1"];

		const before = await fs.readFile(paths.configPath, "utf8");
		const result = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(result.applied).toBe(false);
		expect(result.issues.map(issue => issue.path)).toContain("purity.maxRisk");
		expect(result.issues.map(issue => issue.path)).toContain("egress.allowed");
		expect(await fs.readFile(paths.configPath, "utf8")).toBe(before);
		expect(await store.verifyIntegrity().then(status => status.ok)).toBe(false);
	});

	it("rejects changes outside tuning.allowedPaths", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.traces.hosts.chatgpt = "chatgpt.example.test";
		candidate.tuning.maxIterations = 10;

		const result = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(result.applied).toBe(false);
		expect(result.issues.map(issue => issue.path)).toContain("traces.hosts.chatgpt");
		expect(result.issues.map(issue => issue.path)).toContain("tuning.maxIterations");
	});

	it("rejects a live config that widens tuning.allowedPaths beyond the built-in tunables", async () => {
		const widened = validConfig();
		widened.tuning.allowedPaths = ["dns.servers", "purity.blockSuspicious"];
		const validation = validateGateConfig(widened);
		expect(validation.ok).toBe(false);
		expect(validation.issues.some(issue => issue.path === "tuning.allowedPaths.1")).toBe(true);

		// The same file cannot be loaded as the live config, so apply never sees
		// a self-widened whitelist.
		await writeLive(widened);
		const store = createFileConfigStore({ paths });
		await expect(store.load()).rejects.toBeInstanceOf(GateConfigError);
	});

	it("rejects config apply outside dry-run mode", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];

		for (const mode of ["on", "off"] as const) {
			const result = await store.apply({ sessionToken: draft.session.token, draft: candidate, mode });
			expect(result.applied).toBe(false);
			expect(result.issues[0]?.path).toBe("mode");
		}
		expect((await store.load()).config.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);

		const applied = await store.apply({ sessionToken: draft.session.token, draft: candidate, mode: "dry-run" });
		expect(applied.applied).toBe(true);
		expect((await store.load()).config.dns.servers).toEqual(["10.0.0.9"]);
	});

	it("persists the update finish mode and consumes the session once", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft({ finishMode: "dry-run" });
		expect(draft.session.finishMode).toBe("dry-run");

		const info = await store.consumeUpdateSession(draft.session.token);
		expect(info?.applied).toBe(false);
		expect(info?.session.finishMode).toBe("dry-run");
		expect(await store.consumeUpdateSession(draft.session.token)).toBeNull();
	});

	it("allows update finish after apply and rejects config apply after finish", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		expect(draft.session.finishMode).toBe("on");
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		const applied = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(applied.applied).toBe(true);

		const info = await store.consumeUpdateSession(draft.session.token);
		expect(info?.applied).toBe(true);
		const replayed = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(replayed.applied).toBe(false);
		expect(replayed.issues[0]?.message).toContain("finished");
	});

	it("refuses to consume an expired update session", async () => {
		await writeLive(validConfig());
		const { clock, advance } = createFakeClock();
		const store = createFileConfigStore({ paths, clock, sessionTtlMs: 1_000 });
		const draft = await store.createDraft();
		advance(2_000);
		expect(await store.consumeUpdateSession(draft.session.token)).toBeNull();
	});

	it("rejects unknown, replayed, and expired tuning tokens", async () => {
		await writeLive(validConfig());
		const { clock, advance } = createFakeClock();
		const store = createFileConfigStore({ paths, clock, sessionTtlMs: 1_000 });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];

		const unknown = await store.apply({ sessionToken: "not-a-real-token", draft: candidate });
		expect(unknown.applied).toBe(false);
		expect(unknown.issues[0]?.path).toBe("session");

		advance(2_000);
		const expired = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(expired.applied).toBe(false);
		expect(expired.issues[0]?.message).toContain("expired");
	});

	it("rejects a session whose guardrails drifted under it", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();

		const drifted = validConfig();
		drifted.purity.maxRisk = 80;
		await writeLive(drifted);

		const result = await store.apply({ sessionToken: draft.session.token, draft: draft.config });
		expect(result.applied).toBe(false);
		expect(result.issues[0]?.message).toContain("guardrails changed");
	});

	it("restores a backup and re-signs the config", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		const draft = await store.createDraft();
		const candidate = structuredClone(draft.config);
		candidate.dns.servers = ["10.0.0.9"];
		const applied = await store.apply({ sessionToken: draft.session.token, draft: candidate });
		expect(applied.applied).toBe(true);

		const restored = await store.restore(applied.backupPath as string);
		expect(restored.config.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);
		expect((await store.load()).config.dns.servers).toEqual(["10.0.0.1", "10.0.0.2"]);
		expect((await store.verifyIntegrity()).ok).toBe(true);
	});

	it("rejects a draft file that is not valid JSON", async () => {
		await writeLive(validConfig());
		const store = createFileConfigStore({ paths });
		await fs.mkdir(paths.stateDir, { recursive: true });
		await fs.writeFile(paths.draftPath, "{ nope");
		await expect(store.readDraft()).rejects.toBeInstanceOf(GateConfigError);
	});

	it("surfaces a manually edited live config through integrity verification", async () => {
		const store = createFileConfigStore({ paths });
		await store.ensure();
		expect((await store.verifyIntegrity()).ok).toBe(true);

		const tampered = validConfig();
		await writeLive(tampered);
		const status = await store.verifyIntegrity();
		expect(status.ok).toBe(false);
		expect(status.reasons.join(" ")).toContain("hash");
	});
});
