import { describe, expect, test } from "bun:test";
import { parseRemoteConfig } from "../src/config";
import { ModelDiscovery } from "../src/discovery";
import { runDiscoveryProbe, runDoctor } from "../src/status";
import type { TlsProxyHandle } from "../src/tls-proxy";

const SECRET = "super-secret-token-value";

function mockGateway(state: { failModels?: boolean }) {
	const calls: Array<{ url: string; authorization?: string }> = [];
	const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
		const url = String(input);
		const headers = (init?.headers ?? {}) as Record<string, string>;
		calls.push({ url, authorization: headers.authorization });
		if (url.endsWith("/healthz")) return new Response("ok", { status: 200 });
		if (state.failModels) {
			const error = new TypeError("fetch failed");
			(error as { cause?: unknown }).cause = { code: "ECONNREFUSED" };
			throw error;
		}
		return new Response(JSON.stringify({ data: [{ id: "alpha" }, { id: "beta" }] }), { status: 200 });
	}) as unknown as typeof fetch;
	return { calls, fetchImpl };
}

describe("status report", () => {
	test("reports health, discovery and redacts the token", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			discovery: true,
		});
		const { calls, fetchImpl } = mockGateway({});
		const discovery = new ModelDiscovery({ fetchImpl });
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: config.baseUrl,
			bridge: { configured: false, enabled: false },
			env: { REMOTE_TOKEN: SECRET },
			discovery,
			fetchImpl,
		});

		const text = report.lines.join("\n");
		expect(report.ok).toBe(true);
		expect(text).toContain("server-healthz");
		expect(text).toContain("HTTP 200");
		expect(text).toContain("2 model(s)");
		expect(text).toContain("alpha");
		expect(text).toContain("REMOTE_TOKEN is set (value redacted)");
		expect(text).not.toContain(SECRET);
		// The probe sends the bearer token but the token never reaches the report.
		expect(calls.some(call => call.authorization === `Bearer ${SECRET}`)).toBe(true);
	});

	test("fails cleanly when the config did not load", async () => {
		const report = await runDoctor({
			configError: "OMP_REMOTE_CONFIG is not set",
			bridge: { configured: false, enabled: false },
			discovery: new ModelDiscovery(),
			env: {},
		});
		expect(report.ok).toBe(false);
		expect(report.lines[0]).toBe("remote-models status: FAILED");
		expect(report.lines.join("\n")).toContain("OMP_REMOTE_CONFIG is not set");
	});

	test("reports a broken bridge section but keeps provider checks", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			discovery: false,
			models: [{ id: "static-model" }],
		});
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: config.baseUrl,
			bridge: { configured: true, enabled: true, error: "url must use wss" },
			env: { REMOTE_TOKEN: SECRET },
			discovery: new ModelDiscovery(),
			fetchImpl: mockGateway({}).fetchImpl,
		});
		const text = report.lines.join("\n");
		expect(text).toContain("discovery off; 1 static model(s)");
		expect(text).toContain("FAIL bridge: url must use wss");
		expect(text).not.toContain(SECRET);
	});
});

describe("discovery probe", () => {
	test("forces a refresh and falls back to cache on failure", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			discovery: true,
		});
		const state: { failModels?: boolean } = {};
		const { fetchImpl } = mockGateway(state);
		const discovery = new ModelDiscovery({ fetchImpl });
		const inputs = {
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: config.baseUrl,
			bridge: { configured: false, enabled: false },
			env: { REMOTE_TOKEN: SECRET },
			discovery,
			fetchImpl,
		};

		const first = await runDiscoveryProbe(inputs);
		expect(first.ok).toBe(true);
		expect(first.lines.join("\n")).toContain("2");

		state.failModels = true;
		const second = await runDiscoveryProbe(inputs);
		const text = second.lines.join("\n");
		expect(second.ok).toBe(false);
		expect(text).toContain("cached fallback");
		expect(text).toContain("unreachable (ECONNREFUSED)");
		expect(text).not.toContain(SECRET);
	});
});

const GEMINI_SECRET = "gemini-secret-token-value";

function fakeProxy(
	port: number,
	baseUrl: string,
	mtls: boolean,
	stats: { requests?: number; failures?: number; lastFailure?: string } = {},
): TlsProxyHandle {
	const merged = { requests: 0, failures: 0, ...stats };
	return {
		baseUrl,
		port,
		remoteBaseUrl: baseUrl,
		caFile: "/configured/ca.pem",
		certFile: mtls ? "/configured/client.pem" : undefined,
		keyFile: mtls ? "/configured/client.key" : undefined,
		mtls,
		stats: () => merged,
		close: () => {},
	};
}

describe("gemini status", () => {
	test("reports the Gemini provider next to OpenAI, redacting tokens and cert paths", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			discovery: true,
			tls: {
				caFile: "/configured/ca.pem",
				certFile: "/configured/client.pem",
				keyFile: "/configured/client.key",
			},
			gemini: {
				enabled: true,
				baseUrl: "https://gateway.example/v1beta",
				tokenEnv: "GEMINI_TOKEN",
			},
		});
		const fetchImpl = (async (input: string | URL | Request) => {
			const url = String(input);
			if (url.endsWith("/healthz")) return new Response("ok", { status: 200 });
			if (url.endsWith("/v1/models")) return Response.json({ data: [{ id: "openai-alpha" }] });
			if (url.endsWith("/v1beta/models")) {
				return Response.json({
					models: [
						{
							name: "models/gemini-live",
							displayName: "Gemini Live",
							inputTokenLimit: 100_000,
							outputTokenLimit: 4_096,
							supportedGenerationMethods: ["generateContent"],
						},
					],
				});
			}
			return new Response("not found", { status: 404 });
		}) as unknown as typeof fetch;

		const openaiProxy = fakeProxy(6011, "http://127.0.0.1:6011/v1", true, { requests: 2, failures: 0 });
		const geminiProxy = fakeProxy(6012, "http://127.0.0.1:6012/v1beta", true, { requests: 1, failures: 0 });
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: openaiProxy.baseUrl,
			proxy: openaiProxy,
			bridge: { configured: false, enabled: false },
			gemini: {
				present: true,
				enabled: true,
				provider: config.gemini.config!.provider,
				baseUrl: config.gemini.config!.baseUrl,
				effectiveBaseUrl: geminiProxy.baseUrl,
				tokenEnv: "GEMINI_TOKEN",
				models: [],
				tls: config.tls,
				proxy: geminiProxy,
				discovery: new ModelDiscovery({ fetchImpl, flavor: "gemini" }),
			},
			env: { REMOTE_TOKEN: SECRET, GEMINI_TOKEN: GEMINI_SECRET },
			discovery: new ModelDiscovery({ fetchImpl }),
			fetchImpl,
		});

		const text = report.lines.join("\n");
		expect(report.ok).toBe(true);
		expect(text).toContain("provider: remote-models");
		expect(text).toContain("gemini: enabled (remote-gemini)");
		expect(text).toContain("gemini-baseUrl: https://gateway.example/v1beta");
		expect(text).toContain("GEMINI_TOKEN is set (value redacted)");
		expect(text).toContain("gemini-models: 1 model(s)");
		expect(text).toContain("gemini-live");
		expect(text).toContain("gemini-healthz:");
		expect(text).toContain("HTTP 200");
		expect(text).toContain("tls-proxy: listening on 127.0.0.1:6011");
		expect(text).toContain("gemini-tls: listening on 127.0.0.1:6012");
		expect(text).toContain("client certificate configured (mTLS)");
		expect(text).not.toContain(SECRET);
		expect(text).not.toContain(GEMINI_SECRET);
		expect(text).not.toContain("/configured/");
	});

	test("fails when the Gemini token env is missing and reports its static roster", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			gemini: {
				enabled: true,
				baseUrl: "https://gateway.example/v1beta",
				tokenEnv: "GEMINI_TOKEN",
				models: [{ id: "gemini-static" }],
			},
		});
		const { fetchImpl } = mockGateway({});
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: config.baseUrl,
			bridge: { configured: false, enabled: false },
			gemini: {
				present: true,
				enabled: true,
				provider: config.gemini.config!.provider,
				baseUrl: config.gemini.config!.baseUrl,
				effectiveBaseUrl: config.gemini.config!.baseUrl,
				tokenEnv: "GEMINI_TOKEN",
				models: config.gemini.config!.models,
			},
			env: { REMOTE_TOKEN: SECRET },
			discovery: new ModelDiscovery({ fetchImpl }),
			fetchImpl,
		});
		const text = report.lines.join("\n");
		expect(report.ok).toBe(false);
		expect(text).toContain("FAIL gemini-token: GEMINI_TOKEN is not set");
		expect(text).toContain("gemini-models: 1 static model(s)");
		expect(text).toContain("gemini-static");
	});

	test("reports a malformed gemini section without hiding OpenAI checks", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			gemini: { enabled: true, baseUrl: "ftp://gemini.example", tokenEnv: "GEMINI_TOKEN" },
		});
		expect(config.gemini.error).toBeDefined();
		const { fetchImpl } = mockGateway({});
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: config.baseUrl,
			bridge: { configured: false, enabled: false },
			gemini: { present: true, enabled: true, error: config.gemini.error, models: [] },
			env: { REMOTE_TOKEN: SECRET },
			discovery: new ModelDiscovery({ fetchImpl }),
			fetchImpl,
		});
		const text = report.lines.join("\n");
		expect(report.ok).toBe(false);
		expect(text).toContain("FAIL gemini: gemini:");
		expect(text).toContain("server-healthz");
	});
});

describe("tls status", () => {
	test("surfaces the proxy's mTLS handshake hint from its stats", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			tls: { caFile: "/configured/ca.pem" },
		});
		const proxy = fakeProxy(6013, "http://127.0.0.1:6013/v1", false, {
			requests: 1,
			failures: 1,
			lastFailure: "TLS handshake failed (EPROTO); the gateway may require mTLS (tls.certFile/tls.keyFile unset)",
		});
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			effectiveBaseUrl: proxy.baseUrl,
			proxy,
			bridge: { configured: false, enabled: false },
			env: { REMOTE_TOKEN: SECRET },
			discovery: new ModelDiscovery(),
			fetchImpl: mockGateway({}).fetchImpl,
		});
		const text = report.lines.join("\n");
		expect(text).toContain("no client certificate (gateway mTLS would be rejected)");
		expect(text).toContain("last failure: TLS handshake failed (EPROTO)");
		expect(text).not.toContain("/configured/");
	});

	test("fails clearly when configured TLS files have no running proxy", async () => {
		const config = parseRemoteConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "REMOTE_TOKEN",
			tls: { caFile: "/configured/ca.pem" },
		});
		const report = await runDoctor({
			configPath: "/tmp/remote-models-test/config.json",
			config,
			proxyError: "caFile does not exist or is not readable",
			bridge: { configured: false, enabled: false },
			env: { REMOTE_TOKEN: SECRET },
			discovery: new ModelDiscovery(),
		});
		const text = report.lines.join("\n");
		expect(report.ok).toBe(false);
		expect(text).toContain("FAIL tls-proxy: caFile does not exist or is not readable");
	});
});
