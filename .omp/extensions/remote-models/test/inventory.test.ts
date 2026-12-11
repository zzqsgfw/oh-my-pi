import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	configHash,
	legacyEntryFromConfig,
	loadAllRemotes,
	parseRemoteEntry,
	readRemoteEntry,
	readTokenFile,
	remoteHome,
	remotesDir,
	removeRemoteEntry,
	REMOTE_FILE_MODE,
	RemoteInventoryError,
	writeRemoteEntryAtomic,
	type RemoteBridgeTls,
	type RemoteEntry,
} from "../src/inventory";
import { parseRemoteConfig } from "../src/config";

const minimal = { id: "uk", provider: "uk", baseUrl: "https://gateway.example/v1" };

const dirs: string[] = [];

afterEach(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "remote-models-inventory-"));
	dirs.push(dir);
	return dir;
}

function writeFile(file: string, value: unknown, mode = REMOTE_FILE_MODE): string {
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value), { mode });
	chmodSync(file, mode);
	return file;
}

/** Create a remote home with one `remotes/<name>.json` per entry. */
function makeHome(files: Record<string, unknown>, extras: Record<string, string> = {}): string {
	const home = tempDir();
	const remotes = join(home, "remotes");
	mkdirSync(remotes, { recursive: true, mode: 0o700 });
	for (const [name, value] of Object.entries(files)) writeFile(join(remotes, name), value);
	for (const [name, contents] of Object.entries(extras)) writeFile(join(remotes, name), contents);
	return home;
}

function validEntry(id: string): Record<string, unknown> {
	return { id, provider: id, baseUrl: `https://${id}.example/v1` };
}

describe("remote directory derivation", () => {
	test("falls back to $HOME/.omp/remote-models", () => {
		expect(remoteHome({ HOME: "/tmp/inventory-home" })).toBe("/tmp/inventory-home/.omp/remote-models");
		expect(remotesDir({ HOME: "/tmp/inventory-home" })).toBe("/tmp/inventory-home/.omp/remote-models/remotes");
	});

	test("derives from the parent of PI_CODING_AGENT_DIR", () => {
		const home = tempDir();
		expect(remoteHome({ HOME: home, PI_CODING_AGENT_DIR: join(home, ".omp", "agent") })).toBe(
			join(home, ".omp", "remote-models"),
		);
		expect(remoteHome({ HOME: home, PI_CODING_AGENT_DIR: "/srv/agents/work" })).toBe("/srv/agents/remote-models");
	});

	test("OMP_REMOTE_HOME wins and must be absolute", () => {
		expect(remoteHome({ HOME: "/tmp/inventory-home", OMP_REMOTE_HOME: "/tmp/inventory-remote" })).toBe(
			"/tmp/inventory-remote",
		);
		expect(() => remoteHome({ HOME: "/tmp/inventory-home", OMP_REMOTE_HOME: "relative" })).toThrow(
			RemoteInventoryError,
		);
	});
});

describe("parseRemoteEntry", () => {
	test("applies defaults: provider = id, bridge always-on", () => {
		const entry = parseRemoteEntry({ id: "volc", baseUrl: "https://gateway.example/v1" });
		expect(entry).toEqual({
			id: "volc",
			provider: "volc",
			baseUrl: "https://gateway.example/v1",
			bridge: { enabled: true },
		});
	});

	test("normalizes baseUrl and keeps user provider namespaces", () => {
		const entry = parseRemoteEntry({ ...minimal, baseUrl: "https://gateway.example/v1/" });
		expect(entry.baseUrl).toBe("https://gateway.example/v1");
		expect(entry.provider).toBe("uk");
	});

	test("rejects built-in provider names unless forceProvider is explicit", () => {
		for (const provider of [
			"openai",
			"anthropic",
			"google",
			"google-vertex",
			"openai-codex",
			"ollama",
			"lm-studio",
			"llama.cpp",
		]) {
			expect(() => parseRemoteEntry({ ...minimal, provider })).toThrow(/built-in provider name/);
		}
		expect(() => parseRemoteEntry({ ...minimal, provider: "OpenAI" })).toThrow(/built-in provider name/);
		const forced = parseRemoteEntry({ ...minimal, provider: "openai" }, { forceProvider: true });
		expect(forced.provider).toBe("openai");
	});

	test("validates id and provider characters", () => {
		expect(() => parseRemoteEntry({ ...minimal, id: "../evil" })).toThrow(/path-safe/);
		expect(() => parseRemoteEntry({ ...minimal, id: "" })).toThrow(/non-empty/);
		expect(() => parseRemoteEntry({ ...minimal, provider: "bad name" })).toThrow(/must match/);
		expect(() => parseRemoteEntry({ ...minimal, provider: "bad/name" })).toThrow(/must match/);
	});

	test("accepts one token source only and expands ~", () => {
		const home = tempDir();
		expect(parseRemoteEntry({ ...minimal, tokenEnv: "UK_MODEL_TOKEN" }).tokenEnv).toBe("UK_MODEL_TOKEN");
		const byFile = parseRemoteEntry({ ...minimal, tokenFile: "~/uk/model.token" }, { homeDir: home });
		expect(byFile.tokenFile).toBe(join(home, "uk", "model.token"));
		expect(() =>
			parseRemoteEntry(
				{ ...minimal, tokenEnv: "UK_MODEL_TOKEN", tokenFile: join(home, "uk", "model.token") },
				{ homeDir: home },
			),
		).toThrow(/cannot both be set/);
		expect(() => parseRemoteEntry({ ...minimal, tokenEnv: "1BAD" })).toThrow(/environment variable name/);
		expect(() => parseRemoteEntry({ ...minimal, tokenFile: "relative.token" })).toThrow(/absolute path/);
	});

	test("enforces TLS absolute paths and the cert/key pair", () => {
		const home = tempDir();
		expect(() => parseRemoteEntry({ ...minimal, tls: { caFile: "relative/ca.pem" } }, { homeDir: home })).toThrow(
			/absolute path/,
		);
		expect(() =>
			parseRemoteEntry({ ...minimal, tls: { certFile: join(home, "client.crt") } }, { homeDir: home }),
		).toThrow(/provided together/);
		expect(() =>
			parseRemoteEntry({ ...minimal, tls: { keyFile: join(home, "client.key") } }, { homeDir: home }),
		).toThrow(/provided together/);

		const tls = parseRemoteEntry(
			{
				...minimal,
				tls: { caFile: "~/ca.pem", certFile: "~/client.crt", keyFile: "~/client.key" },
			},
			{ homeDir: home },
		).tls;
		expect(tls).toEqual({
			caFile: join(home, "ca.pem"),
			certFile: join(home, "client.crt"),
			keyFile: join(home, "client.key"),
		});
	});

	test("requires https except for a loopback host without TLS files", () => {
		expect(() => parseRemoteEntry({ ...minimal, baseUrl: "http://gateway.example/v1" })).toThrow(
			/https for a non-loopback host/,
		);
		const loopback = parseRemoteEntry({ ...minimal, baseUrl: "http://127.0.0.1:8080/v1" });
		expect(loopback.baseUrl).toBe("http://127.0.0.1:8080/v1");
		expect(() =>
			parseRemoteEntry({
				...minimal,
				baseUrl: "http://127.0.0.1:8080/v1",
				tls: { caFile: join(tempDir(), "ca.pem") },
			}),
		).toThrow(/must use https/);
	});

	test("defaults the Gemini provider to <provider>-gemini and normalizes /v1beta", () => {
		const entry = parseRemoteEntry({
			...minimal,
			gemini: { enabled: true, baseUrl: "https://gateway.example" },
		});
		expect(entry.gemini).toEqual({
			enabled: true,
			provider: "uk-gemini",
			baseUrl: "https://gateway.example/v1beta",
		});
	});

	test("parses an explicit Gemini section and static models", () => {
		const home = tempDir();
		const entry = parseRemoteEntry(
			{
				...minimal,
				gemini: {
					enabled: true,
					provider: "uk-gemini-native",
					baseUrl: "https://gateway.example/v1beta/",
					tokenFile: "~/uk/gemini.token",
					models: [{ id: "gemini-static" }],
				},
			},
			{ homeDir: home },
		);
		expect(entry.gemini?.provider).toBe("uk-gemini-native");
		expect(entry.gemini?.baseUrl).toBe("https://gateway.example/v1beta");
		expect(entry.gemini?.tokenFile).toBe(join(home, "uk", "gemini.token"));
		expect(entry.gemini?.models?.map(model => model.id)).toEqual(["gemini-static"]);
	});

	test("treats a bare disabled Gemini marker as absent and validates the section", () => {
		expect(parseRemoteEntry({ ...minimal, gemini: { enabled: false } }).gemini).toBeUndefined();
		expect(
			parseRemoteEntry({ ...minimal, gemini: { baseUrl: "https://gateway.example/v1beta" } }).gemini?.enabled,
		).toBe(false);
		expect(() => parseRemoteEntry({ ...minimal, gemini: { enabled: true } })).toThrow(/baseUrl is missing/);
		expect(() => parseRemoteEntry({ ...minimal, gemini: { enabled: "yes", baseUrl: "https://x.example" } })).toThrow(
			/boolean/,
		);
		expect(() =>
			parseRemoteEntry({ ...minimal, gemini: { enabled: true, baseUrl: "http://gateway.example/v1beta" } }),
		).toThrow(/https for a non-loopback host/);
		expect(() =>
			parseRemoteEntry({
				...minimal,
				gemini: { enabled: true, baseUrl: "https://gateway.example/v1beta", provider: "openai" },
			}),
		).toThrow(/built-in provider name/);
		expect(() =>
			parseRemoteEntry({
				...minimal,
				gemini: { enabled: true, baseUrl: "https://gateway.example/v1beta", provider: "uk" },
			}),
		).toThrow(/must differ/);
	});

	test("bridge defaults to enabled, parses transport and preserves policy fields", () => {
		const entry = parseRemoteEntry({
			...minimal,
			bridge: {
				url: "wss://gateway.example/v1/tools/bridge/",
				tokenEnv: "UK_TOOLS_TOKEN",
				allowlist: ["echo"],
				cwdRoot: "/tmp/inventory-work",
				defaultTimeoutMs: 5000,
			},
		});
		expect(entry.bridge.enabled).toBe(true);
		expect(entry.bridge.url).toBe("wss://gateway.example/v1/tools/bridge");
		expect(entry.bridge.tokenEnv).toBe("UK_TOOLS_TOKEN");
		expect(entry.bridge.allowlist).toEqual(["echo"]);
		expect(entry.bridge.cwdRoot).toBe("/tmp/inventory-work");
		expect(entry.bridge.defaultTimeoutMs).toBe(5000);

		const disabled = parseRemoteEntry({ ...minimal, bridge: { enabled: false } });
		expect(disabled.bridge).toEqual({ enabled: false });
	});

	test("bridge inherits top-level TLS and keeps rejectUnauthorized", () => {
		const home = tempDir();
		const entry = parseRemoteEntry(
			{
				...minimal,
				tls: { caFile: join(home, "ca.pem") },
				bridge: { url: "wss://gateway.example/v1/tools/bridge", tokenEnv: "UK_TOOLS_TOKEN" },
			},
			{ homeDir: home },
		);
		expect(entry.bridge.tls).toEqual({ caFile: join(home, "ca.pem") });
		expect(entry.tls).toEqual({ caFile: join(home, "ca.pem") });

		const explicit = parseRemoteEntry(
			{
				...minimal,
				bridge: {
					url: "wss://gateway.example/v1/tools/bridge",
					tokenEnv: "UK_TOOLS_TOKEN",
					tls: { caFile: join(home, "ca.pem"), rejectUnauthorized: false },
				},
			},
			{ homeDir: home },
		);
		expect((explicit.bridge.tls as RemoteBridgeTls).rejectUnauthorized).toBe(false);
	});

	test("bridge transport floor and token rules", () => {
		expect(() => parseRemoteEntry({ ...minimal, bridge: { url: "ws://127.0.0.1:8080/bridge" } })).toThrow(/wss/);
		expect(
			parseRemoteEntry({
				...minimal,
				bridge: { url: "ws://127.0.0.1:8080/bridge", allowInsecureWs: true },
			}).bridge.url,
		).toBe("ws://127.0.0.1:8080/bridge");
		expect(() =>
			parseRemoteEntry({
				...minimal,
				bridge: { url: "ws://gateway.example/bridge", allowInsecureWs: true },
			}),
		).toThrow(/loopback/);
		expect(() =>
			parseRemoteEntry({
				...minimal,
				tls: { caFile: join(tempDir(), "ca.pem") },
				bridge: { url: "ws://127.0.0.1:8080/bridge", allowInsecureWs: true },
			}),
		).toThrow(/wss/);
		expect(() =>
			parseRemoteEntry({
				...minimal,
				bridge: { url: "wss://gateway.example/bridge", tokenEnv: "T", tokenFile: "/tmp/t" },
			}),
		).toThrow(/cannot both be set/);
	});

	test("ssh data is validated but stays out of the endpoint", () => {
		const entry = parseRemoteEntry({ ...minimal, ssh: { alias: "relay-uk" } });
		expect(entry.ssh).toEqual({ alias: "relay-uk" });
		expect(entry.baseUrl).toBe(minimal.baseUrl);

		const host = parseRemoteEntry({
			...minimal,
			ssh: { host: "relay.example", user: "wuji", port: 2222 },
		});
		expect(host.ssh).toEqual({ host: "relay.example", user: "wuji", port: 2222 });
		expect(() => parseRemoteEntry({ ...minimal, ssh: {} })).toThrow(/alias or host/);
		expect(() => parseRemoteEntry({ ...minimal, ssh: { port: 22 } })).toThrow(/alias or host/);
		expect(() => parseRemoteEntry({ ...minimal, ssh: { alias: "a", port: 0 } })).toThrow(/port/);
		expect(() => parseRemoteEntry({ ...minimal, ssh: { alias: "-oProxyCommand" } })).toThrow(/must not start/);
		expect(() => parseRemoteEntry({ ...minimal, ssh: { host: "relay example" } })).toThrow(/whitespace/);
	});
});

describe("loadAllRemotes", () => {
	test("loads one entry per remotes/*.json file in filename order", async () => {
		const home = makeHome({
			"b.json": validEntry("volc"),
			"a.json": validEntry("uk"),
		});
		const inventory = await loadAllRemotes({ home });
		expect(inventory.ok).toBe(true);
		expect(inventory.legacy).toBe(false);
		expect(inventory.entries.map(entry => entry.id)).toEqual(["uk", "volc"]);
		expect(inventory.entries.every(entry => entry.bridge.enabled)).toBe(true);
	});

	test("ignores non-JSON files and directories", async () => {
		const home = makeHome({ "uk.json": validEntry("uk") }, { "notes.txt": "not json" });
		mkdirSync(join(home, "remotes", "dir.json"));
		const inventory = await loadAllRemotes({ home });
		expect(inventory.ok).toBe(true);
		expect(inventory.entries).toHaveLength(1);
	});

	test("rejects duplicate ids and providers across files", async () => {
		const duplicateProvider = makeHome({
			"a.json": validEntry("uk"),
			"b.json": { ...validEntry("other"), provider: "uk" },
		});
		const byProvider = await loadAllRemotes({ home: duplicateProvider });
		expect(byProvider.ok).toBe(false);
		expect(byProvider.entries.map(entry => entry.id)).toEqual(["uk"]);
		expect(byProvider.issues[0]?.error).toMatch(/duplicate provider "uk"/);

		const duplicateId = makeHome({
			"a.json": validEntry("uk"),
			"b.json": { id: "uk", provider: "other", baseUrl: "https://other.example/v1" },
		});
		const byId = await loadAllRemotes({ home: duplicateId });
		expect(byId.ok).toBe(false);
		expect(byId.entries.map(entry => entry.provider)).toEqual(["uk"]);
		expect(byId.issues[0]?.error).toMatch(/duplicate id "uk"/);
	});

	test("rejects a Gemini provider that collides with another remote", async () => {
		const home = makeHome({
			"a.json": {
				...validEntry("a"),
				gemini: { enabled: true, provider: "shared", baseUrl: "https://a.example/v1beta" },
			},
			"b.json": {
				...validEntry("b"),
				gemini: { enabled: true, provider: "shared", baseUrl: "https://b.example/v1beta" },
			},
		});
		const inventory = await loadAllRemotes({ home });
		expect(inventory.ok).toBe(false);
		expect(inventory.entries).toHaveLength(1);
		expect(inventory.issues[0]?.error).toMatch(/duplicate provider "shared"/);
	});

	test("reports a broken file without dropping the healthy ones", async () => {
		const home = makeHome({ "good.json": validEntry("uk") }, { "bad.json": "{ not json" });
		const inventory = await loadAllRemotes({ home });
		expect(inventory.ok).toBe(false);
		expect(inventory.entries.map(entry => entry.id)).toEqual(["uk"]);
		expect(inventory.issues[0]?.error).toMatch(/not valid JSON/);

		writeFile(join(home, "remotes", "builtin.json"), {
			id: "builtin",
			provider: "anthropic",
			baseUrl: "https://builtin.example/v1",
		});
		rmSync(join(home, "remotes", "bad.json"));
		const forced = await loadAllRemotes({ home, forceProvider: true });
		expect(forced.entries.map(entry => entry.provider)).toEqual(["anthropic", "uk"]);
	});

	test("returns an empty inventory when nothing is configured", async () => {
		const home = tempDir();
		const inventory = await loadAllRemotes({ home, env: { HOME: home } });
		expect(inventory).toMatchObject({ entries: [], issues: [], legacy: false, ok: true });
	});

	test("remotes files win over the legacy OMP_REMOTE_CONFIG and report it as ignored", async () => {
		const home = makeHome({ "uk.json": validEntry("uk") });
		const legacyPath = join(tempDir(), "config.json");
		writeFile(legacyPath, { baseUrl: "https://legacy.example/v1", tokenEnv: "LEGACY_TOKEN" });
		const inventory = await loadAllRemotes({
			home,
			env: { HOME: home, OMP_REMOTE_CONFIG: legacyPath },
		});
		expect(inventory.legacy).toBe(false);
		expect(inventory.legacyIgnoredPath).toBe(legacyPath);
		expect(inventory.entries.map(entry => entry.id)).toEqual(["uk"]);
	});
});

describe("legacy OMP_REMOTE_CONFIG compatibility", () => {
	test("loads one legacy entry when no remotes exist", async () => {
		const home = tempDir();
		const configPath = join(tempDir(), "config.json");
		writeFile(configPath, {
			baseUrl: "https://legacy.example/v1",
			tokenEnv: "LEGACY_MODEL_TOKEN",
			discovery: true,
			gemini: {
				enabled: true,
				baseUrl: "https://legacy.example/v1beta",
				tokenEnv: "LEGACY_GEMINI_TOKEN",
			},
		});

		const inventory = await loadAllRemotes({
			home,
			env: { HOME: home, OMP_REMOTE_CONFIG: configPath },
		});
		expect(inventory.ok).toBe(true);
		expect(inventory.legacy).toBe(true);
		expect(inventory.legacyConfigPath).toBe(configPath);
		expect(inventory.entries).toHaveLength(1);

		const entry = inventory.entries[0]!;
		expect(entry.id).toBe("remote-models");
		expect(entry.provider).toBe("remote-models");
		expect(entry.baseUrl).toBe("https://legacy.example/v1");
		expect(entry.tokenEnv).toBe("LEGACY_MODEL_TOKEN");
		expect(entry.gemini).toEqual({
			enabled: true,
			provider: "remote-gemini",
			baseUrl: "https://legacy.example/v1beta",
			tokenEnv: "LEGACY_GEMINI_TOKEN",
			models: [],
		});
		expect(entry.bridge).toEqual({ enabled: false });
	});

	test("accepts an explicit configPath option", async () => {
		const home = tempDir();
		const configPath = join(tempDir(), "config.json");
		writeFile(configPath, { baseUrl: "https://legacy.example/v1", tokenEnv: "LEGACY_TOKEN" });
		const inventory = await loadAllRemotes({ home, configPath });
		expect(inventory.legacy).toBe(true);
		expect(inventory.entries[0]?.id).toBe("remote-models");
	});

	test("legacyEntryFromConfig preserves the parsed faces", () => {
		const config = parseRemoteConfig({
			provider: "uk",
			baseUrl: "https://legacy.example/v1",
			tokenEnv: "LEGACY_TOKEN",
			bridge: {
				enabled: true,
				url: "wss://legacy.example/v1/tools/bridge",
				tokenEnv: "LEGACY_TOOLS_TOKEN",
				allowlist: ["echo"],
				cwdRoot: "/tmp/legacy-work",
				safePath: "/usr/bin:/bin",
			},
		});
		const { entry, issues } = legacyEntryFromConfig(config);
		expect(issues).toEqual([]);
		expect(entry.id).toBe("uk");
		expect(entry.provider).toBe("uk");
		expect(entry.tokenEnv).toBe("LEGACY_TOKEN");
		expect(entry.bridge.enabled).toBe(true);
		expect(entry.bridge.url).toBe("wss://legacy.example/v1/tools/bridge");
		expect(entry.bridge.tokenEnv).toBe("LEGACY_TOOLS_TOKEN");
		expect(entry.bridge.allowlist).toEqual(["echo"]);
	});

	test("degrades broken optional legacy gemini/bridge sections to warnings", () => {
		const config = parseRemoteConfig({
			provider: "uk",
			baseUrl: "https://legacy.example/v1",
			tokenEnv: "LEGACY_TOKEN",
			gemini: { enabled: true },
			bridge: { enabled: true, url: "ws://broker.example/bridge" },
		});
		expect(config.gemini.error).toBeDefined();
		expect(config.bridge.error).toBeDefined();

		const { entry, issues } = legacyEntryFromConfig(config);
		// The main OpenAI provider survives; only the broken optional faces drop.
		expect(entry.provider).toBe("uk");
		expect(entry.baseUrl).toBe("https://legacy.example/v1");
		expect(entry.tokenEnv).toBe("LEGACY_TOKEN");
		expect(entry.gemini).toBeUndefined();
		expect(entry.bridge).toEqual({ enabled: false });
		expect(issues).toHaveLength(2);
		expect(issues.join("\n")).toMatch(/gemini/);
		expect(issues.join("\n")).toMatch(/bridge/);
	});

	test("reports a missing legacy config as an error but keeps optional-section problems non-fatal", async () => {
		const home = tempDir();
		const missing = await loadAllRemotes({ home, configPath: join(home, "absent.json") });
		expect(missing).toMatchObject({ legacy: true, ok: false, entries: [] });
		expect(missing.issues[0]?.error).toMatch(/does not exist/);
		expect(missing.issues[0]?.severity).toBeUndefined();

		const configPath = join(tempDir(), "config.json");
		writeFile(configPath, {
			baseUrl: "https://legacy.example/v1",
			tokenEnv: "LEGACY_TOKEN",
			gemini: { enabled: true },
			bridge: { enabled: true, url: "ws://broker.example/bridge" },
		});
		const malformed = await loadAllRemotes({ home, configPath });
		expect(malformed.ok).toBe(true);
		expect(malformed.legacy).toBe(true);
		expect(malformed.entries).toHaveLength(1);
		expect(malformed.entries[0]?.provider).toBe("remote-models");
		expect(malformed.issues).toHaveLength(2);
		expect(malformed.issues.every(issue => issue.severity === "warning")).toBe(true);
		expect(malformed.issues.map(issue => issue.error).join("\n")).toMatch(/gemini/);
		expect(malformed.issues.map(issue => issue.error).join("\n")).toMatch(/bridge/);
	});
});

describe("readRemoteEntry / readTokenFile", () => {
	test("wraps file and JSON errors with the basename", async () => {
		const home = tempDir();
		await expect(readRemoteEntry(join(home, "missing.json"))).rejects.toThrow(/cannot read remote file missing.json/);

		const bad = writeFile(join(home, "bad.json"), "{ not json");
		await expect(readRemoteEntry(bad)).rejects.toThrow(/bad\.json is not valid JSON/);

		const invalid = writeFile(join(home, "invalid.json"), { id: "bad id", baseUrl: "https://x.example" });
		await expect(readRemoteEntry(invalid)).rejects.toThrow(/invalid.json: id must match/);
	});

	test("reads a trimmed token file and rejects unusable contents", async () => {
		const home = tempDir();
		const tokenFile = writeFile(join(home, "model.token"), "secret-token\n");
		expect(await readTokenFile(tokenFile)).toBe("secret-token");
		expect(await readTokenFile("~/model.token", { homeDir: home })).toBe("secret-token");

		writeFile(join(home, "empty.token"), "\n");
		await expect(readTokenFile(join(home, "empty.token"))).rejects.toThrow(/empty/);

		writeFile(join(home, "multi.token"), "line-one\nline-two");
		await expect(readTokenFile(join(home, "multi.token"))).rejects.toThrow(/control characters/);

		await expect(readTokenFile(join(home, "absent.token"))).rejects.toThrow(/cannot read tokenFile/);
	});
});

describe("atomic writes", () => {
	test("writes mode 600, replaces atomically and leaves no temp files", async () => {
		const home = tempDir();
		const entry: RemoteEntry = {
			id: "uk",
			provider: "uk",
			baseUrl: "https://gateway.example/v1/",
			bridge: { enabled: true },
		};
		const file = await writeRemoteEntryAtomic(entry, { home });
		expect(file).toBe(join(home, "remotes", "uk.json"));
		expect(statSync(file).mode & 0o777).toBe(REMOTE_FILE_MODE);
		expect((await readRemoteEntry(file)).baseUrl).toBe("https://gateway.example/v1");

		const rewritten = await writeRemoteEntryAtomic(
			{ id: "uk", provider: "uk", baseUrl: "https://gateway.example/v2", bridge: { enabled: false } },
			{ home },
		);
		expect(rewritten).toBe(file);
		const loaded = await readRemoteEntry(file);
		expect(loaded.baseUrl).toBe("https://gateway.example/v2");
		expect(loaded.bridge.enabled).toBe(false);
		expect(readdirSync(join(home, "remotes"))).toEqual(["uk.json"]);
	});

	test("validates before writing and refuses path traversal", async () => {
		const home = tempDir();
		await expect(
			writeRemoteEntryAtomic(
				{ id: "../evil", provider: "evil", baseUrl: "https://x.example/v1", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/path-safe/);
		await expect(
			writeRemoteEntryAtomic(
				{ id: "openai", provider: "openai", baseUrl: "https://x.example/v1", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/built-in provider name/);
		await expect(
			writeRemoteEntryAtomic(
				{ id: "bad", provider: "bad", baseUrl: "http://gateway.example/v1", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/https/);
		expect(existsSync(join(home, "remotes", "bad.json"))).toBe(false);

		await writeRemoteEntryAtomic(
			{ id: "openai", provider: "openai", baseUrl: "https://x.example/v1", bridge: { enabled: true } },
			{ home, forceProvider: true },
		);
		expect(existsSync(join(home, "remotes", "openai.json"))).toBe(true);
	});

	test("removeRemoteEntry deletes the file once", async () => {
		const home = tempDir();
		await writeRemoteEntryAtomic(
			{ id: "uk", provider: "uk", baseUrl: "https://gateway.example/v1", bridge: { enabled: true } },
			{ home },
		);
		expect(await removeRemoteEntry("uk", { home })).toBe(true);
		expect(existsSync(join(home, "remotes", "uk.json"))).toBe(false);
		expect(await removeRemoteEntry("uk", { home })).toBe(false);
		await expect(removeRemoteEntry("../evil", { home })).rejects.toThrow(RemoteInventoryError);
	});

	test("a written inventory round-trips through loadAllRemotes", async () => {
		const home = tempDir();
		await writeRemoteEntryAtomic(
			{ id: "uk", provider: "uk", baseUrl: "https://gateway.example/v1", bridge: { enabled: true } },
			{ home },
		);
		const inventory = await loadAllRemotes({ home });
		expect(inventory.ok).toBe(true);
		expect(inventory.entries[0]?.id).toBe("uk");
	});
});

describe("configHash", () => {
	test("is order-independent and changes with the entry content", () => {
		const a = parseRemoteEntry(validEntry("a"));
		const b = parseRemoteEntry(validEntry("b"));
		const changed = parseRemoteEntry({ ...validEntry("b"), baseUrl: "https://b.example/v2" });
		expect(configHash([a, b])).toBe(configHash([b, a]));
		expect(configHash([a, b])).not.toBe(configHash([a, changed]));
		expect(configHash([])).toMatch(/^[0-9a-f]{64}$/);
	});
});
