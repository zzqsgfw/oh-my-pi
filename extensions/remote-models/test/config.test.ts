import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadRemoteConfigFromEnv, normalizeBaseUrl, parseRemoteConfig, RemoteConfigError } from "../src/config";

const minimal = { baseUrl: "https://gateway.example/v1", tokenEnv: "REMOTE_TOKEN" };

const validBridge = {
	enabled: true,
	url: "wss://broker.example/v1/tools/bridge",
	tokenEnv: "REMOTE_BRIDGE_TOKEN",
	allowlist: ["echo"],
	cwdRoot: "/tmp/remote-models-test-work",
	safePath: "/usr/bin:/bin",
};

describe("parseRemoteConfig", () => {
	test("applies provider defaults", () => {
		const config = parseRemoteConfig(minimal);
		expect(config.provider).toBe("remote-models");
		expect(config.baseUrl).toBe("https://gateway.example/v1");
		expect(config.tokenEnv).toBe("REMOTE_TOKEN");
		expect(config.api).toBe("openai-completions");
		expect(config.discovery).toBe(false);
		expect(config.tls).toBeUndefined();
		expect(config.models).toEqual([]);
		expect(config.bridge.present).toBe(false);
	});

	test("trims a trailing slash but keeps the /v1 path", () => {
		expect(normalizeBaseUrl("https://gateway.example/v1/")).toBe("https://gateway.example/v1");
		expect(normalizeBaseUrl("https://gateway.example/")).toBe("https://gateway.example");
		expect(normalizeBaseUrl("http://127.0.0.1:8080/openai/v1/")).toBe("http://127.0.0.1:8080/openai/v1");
	});

	test("accepts discovery, tls.caFile and static models", () => {
		const config = parseRemoteConfig({
			...minimal,
			discovery: true,
			tls: { caFile: "/tmp/remote-models-test/ca.pem" },
			models: [{ id: "static-model" }],
		});
		expect(config.discovery).toBe(true);
		expect(config.tls?.caFile).toBe("/tmp/remote-models-test/ca.pem");
		expect(config.models).toHaveLength(1);
		expect(config.models[0]!.name).toBe("static-model");
		expect(config.models[0]!.input).toEqual(["text"]);
		expect(config.models[0]!.contextWindow).toBe(128_000);
		expect(config.models[0]!.maxTokens).toBe(32_768);
		expect(config.models[0]!.cost).toEqual({ input: 0, output: 0, cacheRead: 0, cacheWrite: 0 });
	});

	test("rejects a missing or malformed baseUrl", () => {
		expect(() => parseRemoteConfig({ tokenEnv: "REMOTE_TOKEN" })).toThrow(RemoteConfigError);
		expect(() => parseRemoteConfig({ baseUrl: "gateway.example/v1", tokenEnv: "REMOTE_TOKEN" })).toThrow(
			/absolute URL/,
		);
		expect(() => parseRemoteConfig({ baseUrl: "ftp://gateway.example", tokenEnv: "REMOTE_TOKEN" })).toThrow(
			/ http or https/,
		);
		expect(() =>
			parseRemoteConfig({ baseUrl: "https://user:pass@gateway.example", tokenEnv: "REMOTE_TOKEN" }),
		).toThrow(/credentials/);
		expect(() => parseRemoteConfig({ baseUrl: "https://gateway.example/?x=1", tokenEnv: "REMOTE_TOKEN" })).toThrow(
			/query or fragment/,
		);
		expect(() => parseRemoteConfig({ baseUrl: "https://gateway.example/#frag", tokenEnv: "REMOTE_TOKEN" })).toThrow(
			/query or fragment/,
		);
	});

	test("rejects invalid tokenEnv, api, discovery and tls", () => {
		expect(() => parseRemoteConfig({ ...minimal, tokenEnv: "1BAD" })).toThrow(/environment variable name/);
		expect(() => parseRemoteConfig({ ...minimal, api: "anthropic-messages" })).toThrow(/openai-completions/);
		expect(() => parseRemoteConfig({ ...minimal, discovery: "yes" })).toThrow(/boolean/);
		expect(() => parseRemoteConfig({ ...minimal, tls: { caFile: "relative/ca.pem" } })).toThrow(/absolute path/);
		expect(() => parseRemoteConfig({ ...minimal, tls: "ca.pem" })).toThrow(/JSON object/);
		expect(() => parseRemoteConfig({ ...minimal, models: [{}] })).toThrow(/non-empty string id/);
	});

	test("parses a full bridge section with enabled defaulting to false", () => {
		const withoutEnabled = { ...validBridge } as Record<string, unknown>;
		delete withoutEnabled.enabled;
		const config = parseRemoteConfig({ ...minimal, bridge: withoutEnabled });
		expect(config.bridge.present).toBe(true);
		expect(config.bridge.enabled).toBe(false);
		expect(config.bridge.error).toBeUndefined();
		expect(config.bridge.config).toBeDefined();
		const bridge = config.bridge.config!;
		expect(bridge.enabled).toBe(false);
		expect(bridge.url).toBe(validBridge.url);
		expect(bridge.allowlist).toEqual(["echo"]);
		expect(bridge.defaultTimeoutMs).toBe(10_000);
		expect(bridge.maxTimeoutMs).toBe(30_000);
		expect(bridge.maxOutputBytes).toBe(256 * 1024);
		expect(bridge.maxConcurrentJobs).toBe(2);
		expect(bridge.reconnectMinMs).toBe(1_000);
		expect(bridge.reconnectMaxMs).toBe(30_000);
		expect(bridge.allowInsecureWs).toBe(false);
	});

	test("treats a bare disabled marker as a clean disabled state", () => {
		const config = parseRemoteConfig({ ...minimal, bridge: { enabled: false } });
		expect(config.bridge).toEqual({ present: true, enabled: false, config: undefined });
	});

	test("reports bridge errors without failing the provider config", () => {
		const badUrl = parseRemoteConfig({ ...minimal, bridge: { ...validBridge, url: "ws://broker.example/bridge" } });
		expect(badUrl.bridge.present).toBe(true);
		expect(badUrl.bridge.enabled).toBe(true);
		expect(badUrl.bridge.config).toBeUndefined();
		expect(badUrl.bridge.error).toMatch(/wss/);

		const enabledMissing = parseRemoteConfig({ ...minimal, bridge: { enabled: true } });
		expect(enabledMissing.bridge.error).toMatch(/missing/);

		const badFlag = parseRemoteConfig({ ...minimal, bridge: { enabled: "yes" } });
		expect(badFlag.bridge.error).toMatch(/boolean/);
	});
});

describe("loadRemoteConfigFromEnv", () => {
	test("returns an error instead of throwing when the env var is missing", async () => {
		const loaded = await loadRemoteConfigFromEnv({});
		expect(loaded.config).toBeUndefined();
		expect(loaded.error).toBe("OMP_REMOTE_CONFIG is not set");
	});

	test("returns an error for a missing or invalid file", async () => {
		const dir = mkdtempSync(join(tmpdir(), "remote-models-config-"));
		try {
			const missing = await loadRemoteConfigFromEnv({ OMP_REMOTE_CONFIG: join(dir, "absent.json") });
			expect(missing.error).toMatch(/does not exist/);

			const invalidPath = join(dir, "invalid.json");
			writeFileSync(invalidPath, "{not-json");
			const invalid = await loadRemoteConfigFromEnv({ OMP_REMOTE_CONFIG: invalidPath });
			expect(invalid.error).toMatch(/not valid JSON/);

			const validPath = join(dir, "valid.json");
			writeFileSync(validPath, JSON.stringify(minimal));
			const valid = await loadRemoteConfigFromEnv({ OMP_REMOTE_CONFIG: validPath });
			expect(valid.error).toBeUndefined();
			expect(valid.config?.provider).toBe("remote-models");
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("mTLS tls section", () => {
	test("parses caFile, certFile and keyFile", () => {
		const config = parseRemoteConfig({
			...minimal,
			tls: {
				caFile: "/tmp/remote-models-test/ca.pem",
				certFile: "/tmp/remote-models-test/client.pem",
				keyFile: "/tmp/remote-models-test/client.key",
			},
		});
		expect(config.tls).toEqual({
			caFile: "/tmp/remote-models-test/ca.pem",
			certFile: "/tmp/remote-models-test/client.pem",
			keyFile: "/tmp/remote-models-test/client.key",
		});
	});

	test("requires certFile and keyFile as a pair", () => {
		expect(() =>
			parseRemoteConfig({ ...minimal, tls: { caFile: "/tmp/ca.pem", certFile: "/tmp/client.pem" } }),
		).toThrow(/provided together/);
		expect(() =>
			parseRemoteConfig({ ...minimal, tls: { caFile: "/tmp/ca.pem", keyFile: "/tmp/client.key" } }),
		).toThrow(/provided together/);
	});

	test("rejects relative cert and key paths", () => {
		expect(() =>
			parseRemoteConfig({ ...minimal, tls: { certFile: "client.pem", keyFile: "/tmp/client.key" } }),
		).toThrow(/tls\.certFile must be an absolute path/);
		expect(() =>
			parseRemoteConfig({ ...minimal, tls: { certFile: "/tmp/client.pem", keyFile: "client.key" } }),
		).toThrow(/tls\.keyFile must be an absolute path/);
	});
});

describe("transport security", () => {
	test("rejects plain http for a non-loopback baseUrl", () => {
		expect(() => parseRemoteConfig({ ...minimal, baseUrl: "http://gateway.example/v1" })).toThrow(
			/baseUrl must use https for a non-loopback host/,
		);
	});

	test("any TLS file forces https even on loopback", () => {
		for (const tls of [
			{ caFile: "/tmp/remote-models-test/ca.pem" },
			{ certFile: "/tmp/remote-models-test/client.pem", keyFile: "/tmp/remote-models-test/client.key" },
		]) {
			expect(() =>
				parseRemoteConfig({ ...minimal, baseUrl: "http://127.0.0.1:8080/v1", tls }),
			).toThrow(/must use https when tls\./);
		}
	});

	test("allows loopback http only without TLS files", () => {
		for (const baseUrl of ["http://127.0.0.1:8080/v1", "http://127.0.0.2:8080", "http://localhost:8080/v1"]) {
			const config = parseRemoteConfig({ ...minimal, baseUrl });
			expect(config.baseUrl).toBe(baseUrl.replace(/\/+$/, ""));
		}
		expect(parseRemoteConfig({ ...minimal, baseUrl: "http://[::1]:8080/v1" }).baseUrl).toBe("http://[::1]:8080/v1");
	});

	test("allows https for non-loopback hosts", () => {
		const config = parseRemoteConfig({ ...minimal, baseUrl: "https://gateway.example/v1" });
		expect(config.baseUrl).toBe("https://gateway.example/v1");
	});

	test("applies the same floor to the Gemini baseUrl", () => {
		const httpNonLoopback = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "http://gemini.example", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(httpNonLoopback.gemini.error).toMatch(/baseUrl must use https for a non-loopback host/);

		const httpWithTls = parseRemoteConfig({
			...minimal,
			tls: { caFile: "/tmp/remote-models-test/ca.pem" },
			gemini: { enabled: true, baseUrl: "http://127.0.0.1:8081", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(httpWithTls.gemini.error).toMatch(/must use https when tls\./);

		const loopbackNoTls = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "http://127.0.0.1:8081", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(loopbackNoTls.gemini.error).toBeUndefined();
		expect(loopbackNoTls.gemini.config!.baseUrl).toBe("http://127.0.0.1:8081/v1beta");
	});
});

describe("gemini section", () => {
	test("is absent by default", () => {
		const config = parseRemoteConfig(minimal);
		expect(config.gemini).toEqual({ present: false, enabled: false });
	});

	test("parses an enabled gemini provider and normalizes the /v1beta segment", () => {
		const config = parseRemoteConfig({
			...minimal,
			gemini: {
				enabled: true,
				baseUrl: "https://gemini.example",
				tokenEnv: "OMP_REMOTE_GEMINI_TOKEN",
				models: [{ id: "gemini-static" }],
			},
		});
		expect(config.gemini.present).toBe(true);
		expect(config.gemini.enabled).toBe(true);
		expect(config.gemini.error).toBeUndefined();
		const gemini = config.gemini.config!;
		expect(gemini.provider).toBe("remote-gemini");
		expect(gemini.baseUrl).toBe("https://gemini.example/v1beta");
		expect(gemini.tokenEnv).toBe("OMP_REMOTE_GEMINI_TOKEN");
		expect(gemini.models).toHaveLength(1);
		expect(gemini.models[0]!.id).toBe("gemini-static");

		// A trailing slash and an existing /v1beta do not duplicate the segment.
		const again = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "https://gemini.example/v1beta/", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(again.gemini.config!.baseUrl).toBe("https://gemini.example/v1beta");

		const prefixed = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "https://gemini.example/gw", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(prefixed.gemini.config!.baseUrl).toBe("https://gemini.example/gw/v1beta");
	});

	test("accepts a custom provider name", () => {
		const config = parseRemoteConfig({
			...minimal,
			gemini: {
				enabled: true,
				provider: "team-gemini",
				baseUrl: "https://gemini.example/v1beta",
				tokenEnv: "GEMINI_TOKEN",
			},
		});
		expect(config.gemini.config!.provider).toBe("team-gemini");
	});

	test("keeps a malformed gemini section from failing the OpenAI config", () => {
		const badUrl = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "ftp://gemini.example", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(badUrl.provider).toBe("remote-models");
		expect(badUrl.gemini.present).toBe(true);
		expect(badUrl.gemini.enabled).toBe(true);
		expect(badUrl.gemini.config).toBeUndefined();
		expect(badUrl.gemini.error).toMatch(/^gemini: .*http or https/);

		const missing = parseRemoteConfig({ ...minimal, gemini: { enabled: true } });
		expect(missing.gemini.error).toMatch(/missing/);

		const notObject = parseRemoteConfig({ ...minimal, gemini: "on" });
		expect(notObject.gemini.error).toMatch(/JSON object/);

		const badFlag = parseRemoteConfig({ ...minimal, gemini: { enabled: "yes" } });
		expect(badFlag.gemini.error).toMatch(/boolean/);
	});

	test("rejects gemini baseUrl credentials, query, fragment and bad tokenEnv", () => {
		const cases: Array<{ baseUrl: string; re: RegExp }> = [
			{ baseUrl: "https://user:pass@gemini.example/v1beta", re: /credentials/ },
			{ baseUrl: "https://gemini.example/v1beta?x=1", re: /query or fragment/ },
			{ baseUrl: "https://gemini.example/v1beta#frag", re: /query or fragment/ },
		];
		for (const entry of cases) {
			const config = parseRemoteConfig({
				...minimal,
				gemini: { enabled: true, baseUrl: entry.baseUrl, tokenEnv: "GEMINI_TOKEN" },
			});
			expect(config.gemini.error).toMatch(entry.re);
		}

		const badEnv = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, baseUrl: "https://gemini.example/v1beta", tokenEnv: "1BAD" },
		});
		expect(badEnv.gemini.error).toMatch(/environment variable name/);

		const badProvider = parseRemoteConfig({
			...minimal,
			gemini: { enabled: true, provider: "bad provider", baseUrl: "https://gemini.example", tokenEnv: "G" },
		});
		expect(badProvider.gemini.error).toMatch(/provider must match/);
	});

	test("treats a bare disabled marker as a clean disabled state", () => {
		const config = parseRemoteConfig({ ...minimal, gemini: { enabled: false } });
		expect(config.gemini).toEqual({ present: true, enabled: false, config: undefined });
	});
});

describe("bridge TLS and transport", () => {
	const clientTls = {
		caFile: "/tmp/remote-models-test/ca.pem",
		certFile: "/tmp/remote-models-test/client.pem",
		keyFile: "/tmp/remote-models-test/client.key",
	};

	test("accepts wss with a paired client certificate and CA", () => {
		const config = parseRemoteConfig({ ...minimal, bridge: { ...validBridge, tls: clientTls } });
		expect(config.bridge.error).toBeUndefined();
		expect(config.bridge.config!.tls).toEqual({ ...clientTls, rejectUnauthorized: true });
	});

	test("requires certFile and keyFile together", () => {
		const missingKey = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, tls: { caFile: clientTls.caFile, certFile: clientTls.certFile } },
		});
		expect(missingKey.bridge.error).toMatch(/provided together/);

		const missingCert = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, tls: { caFile: clientTls.caFile, keyFile: clientTls.keyFile } },
		});
		expect(missingCert.bridge.error).toMatch(/provided together/);
	});

	test("requires absolute TLS paths", () => {
		const relative = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, tls: { caFile: "ca.pem", certFile: clientTls.certFile, keyFile: clientTls.keyFile } },
		});
		expect(relative.bridge.error).toMatch(/absolute path/);
	});

	test("any configured TLS file requires wss", () => {
		const result = parseRemoteConfig({
			...minimal,
			bridge: {
				...validBridge,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
				tls: clientTls,
			},
		});
		expect(result.bridge.error).toMatch(/wss when tls/);
	});

	test("inherits top-level CA and client certificate files", () => {
		const config = parseRemoteConfig({ ...minimal, tls: clientTls, bridge: { ...validBridge } });
		expect(config.bridge.error).toBeUndefined();
		expect(config.bridge.config!.tls).toEqual({ ...clientTls, rejectUnauthorized: true });

		// Inheriting TLS files also forces wss.
		const plain = parseRemoteConfig({
			...minimal,
			tls: clientTls,
			bridge: {
				...validBridge,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
			},
		});
		expect(plain.bridge.error).toMatch(/wss when tls/);
	});

	test("bridge.tls overrides individual inherited files", () => {
		const config = parseRemoteConfig({
			...minimal,
			tls: { caFile: "/tmp/remote-models-test/top-ca.pem" },
			bridge: {
				...validBridge,
				tls: { caFile: clientTls.caFile, certFile: clientTls.certFile, keyFile: clientTls.keyFile },
			},
		});
		expect(config.bridge.error).toBeUndefined();
		expect(config.bridge.config!.tls?.caFile).toBe(clientTls.caFile);
		expect(config.bridge.config!.tls?.certFile).toBe(clientTls.certFile);
	});

	test("allowInsecureWs is a loopback-only development escape hatch", () => {
		const loopback = parseRemoteConfig({
			...minimal,
			bridge: {
				...validBridge,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
			},
		});
		expect(loopback.bridge.error).toBeUndefined();
		expect(loopback.bridge.config!.url).toContain("ws://127.0.0.1");

		const remote = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, url: "ws://broker.example/v1/tools/bridge", allowInsecureWs: true },
		});
		expect(remote.bridge.error).toMatch(/loopback/);

		const noOptIn = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, url: "ws://127.0.0.1:8789/v1/tools/bridge" },
		});
		expect(noOptIn.bridge.error).toMatch(/wss/);
	});

	test("rejects URLs that embed credentials or a query", () => {
		const credentials = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, url: "wss://user:pass@broker.example/v1/tools/bridge" },
		});
		expect(credentials.bridge.error).toMatch(/credentials/);

		const query = parseRemoteConfig({
			...minimal,
			bridge: { ...validBridge, url: "wss://broker.example/v1/tools/bridge?x=1" },
		});
		expect(query.bridge.error).toMatch(/query or fragment/);
	});
});
