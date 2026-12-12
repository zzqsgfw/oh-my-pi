import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	configHash,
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

const minimal = { id: "uk", provider: "uk", baseUrl: "https://gateway.example" };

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
	return { id, provider: id, baseUrl: `https://${id}.example` };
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
		const entry = parseRemoteEntry({ id: "volc", baseUrl: "https://gateway.example" });
		expect(entry).toEqual({
			id: "volc",
			provider: "volc",
			baseUrl: "https://gateway.example",
			bridge: { enabled: true },
		});
	});

	test("normalizes baseUrl and keeps user provider namespaces", () => {
		const entry = parseRemoteEntry({ ...minimal, baseUrl: "https://gateway.example/" });
		expect(entry.baseUrl).toBe("https://gateway.example");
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

	test("resolves tls.pinFile and allows a pin-only TLS block", () => {
		const home = tempDir();
		expect(() =>
			parseRemoteEntry({ ...minimal, tls: { pinFile: "relative/server.pin" } }, { homeDir: home }),
		).toThrow(/absolute path/);

		const entry = parseRemoteEntry({ ...minimal, tls: { pinFile: "~/server.pin" } }, { homeDir: home });
		expect(entry.tls).toEqual({ pinFile: join(home, "server.pin") });
		expect(
			parseRemoteEntry(
				{ ...minimal, tls: { caFile: "~/ca.pem", pinFile: "~/server.pin" } },
				{ homeDir: home },
			).tls,
		).toEqual({ caFile: join(home, "ca.pem"), pinFile: join(home, "server.pin") });

		expect(() =>
			parseRemoteEntry(
				{ ...minimal, baseUrl: "http://127.0.0.1:8080", tls: { pinFile: join(home, "server.pin") } },
				{ homeDir: home },
			),
		).toThrow(/must use https/);
	});

	test("accepts bridge.tls.pinFile and inherits the top-level pin", () => {
		const home = tempDir();
		const own = parseRemoteEntry(
			{
				...minimal,
				bridge: {
					url: "wss://gateway.example/v1/tools/bridge",
					tokenEnv: "UK_TOOLS_TOKEN",
					tls: { pinFile: "~/bridge.pin" },
				},
			},
			{ homeDir: home },
		);
		expect(own.bridge.tls).toEqual({ pinFile: join(home, "bridge.pin") });

		const inherited = parseRemoteEntry(
			{
				...minimal,
				tls: { caFile: "~/ca.pem", pinFile: "~/server.pin" },
				bridge: {
					url: "wss://gateway.example/v1/tools/bridge",
					tokenEnv: "UK_TOOLS_TOKEN",
				},
			},
			{ homeDir: home },
		);
		expect(inherited.bridge.tls).toEqual({ caFile: join(home, "ca.pem"), pinFile: join(home, "server.pin") });

		// A pin-only bridge TLS configuration still forces wss.
		expect(() =>
			parseRemoteEntry(
				{
					...minimal,
					bridge: {
						url: "ws://127.0.0.1:8789/v1/tools/bridge",
						allowInsecureWs: true,
						tokenEnv: "UK_TOOLS_TOKEN",
						tls: { pinFile: join(home, "server.pin") },
					},
				},
				{ homeDir: home },
			),
		).toThrow(/must use wss/);

		expect(() =>
			parseRemoteEntry(
				{
					...minimal,
					bridge: {
						url: "wss://gateway.example/v1/tools/bridge",
						tokenEnv: "UK_TOOLS_TOKEN",
						tls: { pinFile: "relative/server.pin" },
					},
				},
				{ homeDir: home },
			),
		).toThrow(/absolute path/);
	});

	test("requires https except for a loopback host without TLS files", () => {
		expect(() => parseRemoteEntry({ ...minimal, baseUrl: "http://gateway.example" })).toThrow(
			/https for a non-loopback host/,
		);
		const loopback = parseRemoteEntry({ ...minimal, baseUrl: "http://127.0.0.1:8080" });
		expect(loopback.baseUrl).toBe("http://127.0.0.1:8080");
		expect(() =>
			parseRemoteEntry({
				...minimal,
				baseUrl: "http://127.0.0.1:8080",
				tls: { caFile: join(tempDir(), "ca.pem") },
			}),
		).toThrow(/must use https/);
	});

	test("rejects a legacy OpenAI /v1 baseUrl", () => {
		for (const baseUrl of ["https://gateway.example/v1", "https://gateway.example/v1/"]) {
			expect(() => parseRemoteEntry({ ...minimal, baseUrl })).toThrow(/ends in \/v1.*legacy OpenAI/);
		}
		// A path that merely starts with /v1 is not the legacy endpoint.
		expect(parseRemoteEntry({ ...minimal, baseUrl: "https://gateway.example/v10" }).baseUrl).toBe(
			"https://gateway.example/v10",
		);
	});

	test("rejects a removed gemini section with guidance", () => {
		expect(() =>
			parseRemoteEntry({
				...minimal,
				gemini: { enabled: true, baseUrl: "https://gateway.example/v1beta", tokenEnv: "GEMINI_TOKEN" },
			}),
		).toThrow(/gemini is no longer a separate provider.*pi-native catalog models/);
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

	test("install manifest login command is validated; other install fields are lenient", () => {
		const entry = parseRemoteEntry({
			...minimal,
			install: {
				schema: 1,
				binaries: { relay: "/usr/local/bin/omp-relay", auth: "/usr/local/bin/omp-auth" },
				login: { command: ["/usr/local/bin/omp-relay", "login"] },
				service: { user: "root", home: "/var/lib/omp-relay" },
				services: { edge: "omp-relay", tools: "omp-relay-tools" },
				ports: { edge: 443 },
				migration: { note: "unknown fields are ignored" },
			},
		});
		expect(entry.install).toEqual({
			schema: 1,
			binaries: { relay: "/usr/local/bin/omp-relay", auth: "/usr/local/bin/omp-auth" },
			login: { command: ["/usr/local/bin/omp-relay", "login"] },
			service: { user: "root", home: "/var/lib/omp-relay" },
			services: { edge: "omp-relay", tools: "omp-relay-tools" },
			ports: { edge: 443 },
		});
		// Old inventories without the block keep loading unchanged.
		expect(parseRemoteEntry(minimal).install).toBeUndefined();
		// Wrong-typed optional fields are dropped instead of failing the entry.
		const lenient = parseRemoteEntry({
			...minimal,
			install: { schema: "1", binaries: "x", service: { user: 7 }, ports: { edge: 70000 } },
		});
		expect(lenient.install).toBeUndefined();
		expect(() => parseRemoteEntry({ ...minimal, install: "x" })).toThrow(/install must be a JSON object/);
		expect(() => parseRemoteEntry({ ...minimal, install: { login: "x" } })).toThrow(
			/install\.login must be a JSON object/,
		);
		expect(() => parseRemoteEntry({ ...minimal, install: { login: { command: [] } } })).toThrow(/non-empty array/);
		expect(() => parseRemoteEntry({ ...minimal, install: { login: { command: "omp login" } } })).toThrow(
			/non-empty array/,
		);
		expect(() => parseRemoteEntry({ ...minimal, install: { login: { command: ["omp", ""] } } })).toThrow(
			/command\[1\] must be a non-empty string/,
		);
		expect(() => parseRemoteEntry({ ...minimal, install: { login: { command: ["omp", "log\nin"] } } })).toThrow(
			/control characters/,
		);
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
			"b.json": { id: "uk", provider: "other", baseUrl: "https://other.example" },
		});
		const byId = await loadAllRemotes({ home: duplicateId });
		expect(byId.ok).toBe(false);
		expect(byId.entries.map(entry => entry.provider)).toEqual(["uk"]);
		expect(byId.issues[0]?.error).toMatch(/duplicate id "uk"/);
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
			baseUrl: "https://builtin.example",
		});
		rmSync(join(home, "remotes", "bad.json"));
		const forced = await loadAllRemotes({ home, forceProvider: true });
		expect(forced.entries.map(entry => entry.provider)).toEqual(["anthropic", "uk"]);
	});

	test("returns an empty inventory when nothing is configured", async () => {
		const home = tempDir();
		const inventory = await loadAllRemotes({ home, env: { HOME: home } });
		expect(inventory).toMatchObject({ entries: [], issues: [], ok: true });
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
			baseUrl: "https://gateway.example/",
			bridge: { enabled: true },
		};
		const file = await writeRemoteEntryAtomic(entry, { home });
		expect(file).toBe(join(home, "remotes", "uk.json"));
		expect(statSync(file).mode & 0o777).toBe(REMOTE_FILE_MODE);
		expect((await readRemoteEntry(file)).baseUrl).toBe("https://gateway.example");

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
				{ id: "../evil", provider: "evil", baseUrl: "https://x.example", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/path-safe/);
		await expect(
			writeRemoteEntryAtomic(
				{ id: "openai", provider: "openai", baseUrl: "https://x.example", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/built-in provider name/);
		await expect(
			writeRemoteEntryAtomic(
				{ id: "bad", provider: "bad", baseUrl: "http://gateway.example", bridge: { enabled: true } },
				{ home },
			),
		).rejects.toThrow(/https/);
		expect(existsSync(join(home, "remotes", "bad.json"))).toBe(false);

		await writeRemoteEntryAtomic(
			{ id: "openai", provider: "openai", baseUrl: "https://x.example", bridge: { enabled: true } },
			{ home, forceProvider: true },
		);
		expect(existsSync(join(home, "remotes", "openai.json"))).toBe(true);
	});

	test("removeRemoteEntry deletes the file once", async () => {
		const home = tempDir();
		await writeRemoteEntryAtomic(
			{ id: "uk", provider: "uk", baseUrl: "https://gateway.example", bridge: { enabled: true } },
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
			{ id: "uk", provider: "uk", baseUrl: "https://gateway.example", bridge: { enabled: true } },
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
