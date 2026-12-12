/**
 * Tool-bridge configuration and startup validation.
 *
 * The tools section is disabled by default; enabling it requires an exact
 * route, a loopback broker URL, at least one edge tools client, and the env
 * name of the broker bridge token. Tokens are resolved at startup and must be
 * at least 16 characters. Tools and model credentials are separate
 * namespaces.
 */

import { describe, expect, test } from "bun:test";
import { ConfigError, parseConfig } from "../src/shared/config";
import { createRemoteServer } from "../src/relay/index";
import {
	assertDistinctToolTokens,
	assertLoopbackUpstream,
	resolveToolsAuth,
	ToolsAuthConfigError,
	UpstreamFrameBuffer,
} from "../src/relay/tools-bridge";
import type {
	ExposedModel,
	ServerConfig,
	ToolsConfig,
	UpstreamAdapter,
	UpstreamStatus,
} from "../src/shared/types";

const MODEL_TOKEN_ENV = "OMP_TEST_TOOLS_MODEL_TOKEN";
const MODEL_TOKEN = "tools-model-token-0123456789";
const TOOL_TOKEN_ENV = "OMP_TEST_TOOLS_CLIENT_TOKEN";
const TOOL_TOKEN = "tools-client-token-0123456789";
const SECOND_TOOL_TOKEN_ENV = "OMP_TEST_TOOLS_CLIENT_TOKEN_B";
const SECOND_TOOL_TOKEN = "tools-client-token-b-0123456789";
const UPSTREAM_TOKEN_ENV = "OMP_TEST_TOOLS_BROKER_TOKEN";
const UPSTREAM_TOKEN = "tools-broker-token-0123456789";

const VALID_TOOLS_YAML = `tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge"
  clients:
    - id: device-a
      tokenEnv: ${TOOL_TOKEN_ENV}
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`;

function loopbackForward(toolsYaml = "", authYaml = ""): string {
	return `version: 1
server:
  listen: "127.0.0.1:8787"
${authYaml}upstreams:
  - id: uk
    type: forward
    wire: pi-native
    baseUrl: "http://127.0.0.1:8788"
    models:
      source: static
      entries:
        - id: gpt-5
${toolsYaml}`;
}

const MTLS_AUTH = `  auth:
    mode: bearer
    clients:
      - id: laptop
        tokenEnv: ${MODEL_TOKEN_ENV}
`;

function exposedModel(id: string): ExposedModel {
	return {
		id,
		upstreamId: id,
		upstream: "uk",
		upstreamType: "serve",
		name: id,
		input: ["text"],
		ownedBy: "uk",
		created: 0,
	};
}

class FakeAdapter implements UpstreamAdapter {
	readonly id = "uk";
	readonly type = "serve" as const;

	async start(): Promise<void> {}
	async stop(): Promise<void> {}

	status(): UpstreamStatus {
		return {
			id: this.id,
			type: this.type,
			state: "ready",
			healthy: true,
			modelCount: 1,
			checkedAt: null,
		};
	}

	async refreshModels(): Promise<ExposedModel[]> {
		return [exposedModel("alpha")];
	}

	async handle(): Promise<Response> {
		return Response.json({ ok: true });
	}
}

function serverConfig(tools: ToolsConfig): ServerConfig {
	return {
		version: 1,
		server: {
			listen: "127.0.0.1:0",
			auth: { mode: "bearer", clients: [{ id: "laptop", tokenEnv: MODEL_TOKEN_ENV }] },
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
			},
		},
		upstreams: [
			{
				id: "uk",
				type: "serve",
				wire: "openai",
				baseUrl: "https://upstream.example.test/v1",
				auth: { type: "none" },
				models: { source: "static", prefix: "", entries: [{ id: "alpha" }] },
				egress: {
					policy: "off",
					failClosed: false,
					probeUrls: [],
					allowed: [],
					intervalMs: 10_000,
					freshnessMs: 15_000,
				},
				lifecycle: { type: "none" },
				ingress: { anthropicMessages: false },
			},
		],
		tools,
	};
}

const ENABLED_TOOLS: ToolsConfig = {
	enabled: true,
	path: "/v1/tools/bridge",
	upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge",
	clients: [{ id: "device-a", tokenEnv: TOOL_TOKEN_ENV }],
	upstreamTokenEnv: UPSTREAM_TOKEN_ENV,
};

const TOOL_ENV = {
	[MODEL_TOKEN_ENV]: MODEL_TOKEN,
	[TOOL_TOKEN_ENV]: TOOL_TOKEN,
	[SECOND_TOOL_TOKEN_ENV]: SECOND_TOOL_TOKEN,
	[UPSTREAM_TOKEN_ENV]: UPSTREAM_TOKEN,
};

describe("parseConfig: tools section", () => {
	test("defaults to disabled and accepts a bare marker", () => {
		expect(parseConfig(loopbackForward()).tools).toEqual({ enabled: false });
		expect(parseConfig(loopbackForward("tools:\n  enabled: false\n")).tools).toEqual({ enabled: false });
	});

	test("accepts a fully specified enabled section", () => {
		const config = parseConfig(loopbackForward(VALID_TOOLS_YAML));
		expect(config.tools).toEqual({
			enabled: true,
			path: "/v1/tools/bridge",
			upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge",
			clients: [{ id: "device-a", tokenEnv: TOOL_TOKEN_ENV }],
			upstreamTokenEnv: UPSTREAM_TOKEN_ENV,
		});
	});

	test("still parses and validates fields for a disabled section", () => {
		const config = parseConfig(
			loopbackForward(`tools:
  enabled: false
  path: /v1/tools/bridge
  upstreamUrl: "wss://localhost:8789/v1/tools/bridge"
  clients:
    - id: device-a
      tokenEnv: ${TOOL_TOKEN_ENV}
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`),
		);
		expect(config.tools.enabled).toBe(false);
		expect(config.tools.path).toBe("/v1/tools/bridge");
	});

	test("requires path, upstreamUrl, clients and upstreamTokenEnv when enabled", () => {
		expect(() =>
			parseConfig(
				loopbackForward(`tools:
  enabled: true
  upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge"
  clients:
    - id: device-a
      tokenEnv: ${TOOL_TOKEN_ENV}
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`),
			),
		).toThrow(/tools\.path/);

		expect(() =>
			parseConfig(
				loopbackForward(`tools:
  enabled: true
  path: /v1/tools/bridge
  clients:
    - id: device-a
      tokenEnv: ${TOOL_TOKEN_ENV}
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`),
			),
		).toThrow(/tools\.upstreamUrl/);

		expect(() =>
			parseConfig(
				loopbackForward(`tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge"
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`),
			),
		).toThrow(/tools\.clients/);

		expect(() =>
			parseConfig(
				loopbackForward(`tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge"
  clients:
    - id: device-a
      tokenEnv: ${TOOL_TOKEN_ENV}
`),
			),
		).toThrow(/tools\.upstreamTokenEnv/);
	});

	test("rejects malformed paths", () => {
		const withPath = (requestPath: string): string =>
			loopbackForward(VALID_TOOLS_YAML.replace("path: /v1/tools/bridge", `path: "${requestPath}"`));
		expect(() => parseConfig(withPath("v1/tools/bridge"))).toThrow(/must start with/);
		expect(() => parseConfig(withPath("/v1/tools/bridge/"))).toThrow(/trailing slash/);
		expect(() => parseConfig(withPath("/v1/tools/bridge?x=1"))).toThrow(/must not contain/);
		expect(() => parseConfig(withPath("/"))).toThrow(/root path/);
		expect(() => parseConfig(withPath("/v1/pi/models"))).toThrow(/shadow a model API route/);
		expect(() => parseConfig(withPath("/v1/pi/stream"))).toThrow(/shadow a model API route/);
		expect(() => parseConfig(withPath("/v1/models"))).not.toThrow();
	});

	test("rejects non-loopback, cleartext-http and credentialed upstream URLs", () => {
		const withUrl = (upstreamUrl: string): string =>
			loopbackForward(VALID_TOOLS_YAML.replace("ws://127.0.0.1:8789/v1/tools/bridge", upstreamUrl));
		expect(() => parseConfig(withUrl("https://127.0.0.1:8789/v1/tools/bridge"))).toThrow(/ws or wss/);
		expect(() => parseConfig(withUrl("ws://broker.example.test:8789/v1/tools/bridge"))).toThrow(/loopback/);
		expect(() => parseConfig(withUrl("ws://user:pass@127.0.0.1:8789/v1/tools/bridge"))).toThrow(
			/must not embed credentials/,
		);
		expect(() => parseConfig(withUrl("ws://127.0.0.1:8789/v1/tools/bridge?x=1"))).toThrow(/query/);
	});

	test("rejects bad client ids, duplicate clients and bad env names", () => {
		const withClients = (clients: string): string =>
			loopbackForward(`tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: "ws://127.0.0.1:8789/v1/tools/bridge"
  clients:
${clients}
  upstreamTokenEnv: ${UPSTREAM_TOKEN_ENV}
`);
		expect(() =>
			parseConfig(
				withClients(`    - id: "bad id"
      tokenEnv: ${TOOL_TOKEN_ENV}`),
			),
		).toThrow(/tools\.clients\[0\]\.id/);
		expect(() =>
			parseConfig(
				withClients(`    - id: a
      tokenEnv: "1BAD"
    - id: b
      tokenEnv: OK_ENV`),
			),
		).toThrow(/environment variable name/);
		expect(() =>
			parseConfig(
				withClients(`    - id: a
      tokenEnv: ${TOOL_TOKEN_ENV}
    - id: a
      tokenEnv: ${SECOND_TOOL_TOKEN_ENV}`),
			),
		).toThrow(/duplicate client id/);
		expect(() =>
			parseConfig(
				withClients(`    - id: a
      tokenEnv: ${TOOL_TOKEN_ENV}
    - id: b
      tokenEnv: ${TOOL_TOKEN_ENV}`),
			),
		).toThrow(/duplicate tokenEnv/);
	});

	test("keeps tools tokens out of the model-token namespace", () => {
		const reusedClient = loopbackForward(
			VALID_TOOLS_YAML.replace(TOOL_TOKEN_ENV, MODEL_TOKEN_ENV),
			MTLS_AUTH,
		);
		expect(() => parseConfig(reusedClient)).toThrow(ConfigError);
		expect(() => parseConfig(reusedClient)).toThrow(/must not reuse the model auth tokenEnv/);

		const reusedUpstream = loopbackForward(
			VALID_TOOLS_YAML.replace(UPSTREAM_TOKEN_ENV, MODEL_TOKEN_ENV),
			MTLS_AUTH,
		);
		expect(() => parseConfig(reusedUpstream)).toThrow(/independent of every edge token/);
	});
});

describe("resolveToolsAuth", () => {
	test("returns undefined while disabled and resolves tokens when enabled", () => {
		expect(resolveToolsAuth({ enabled: false }, {})).toBeUndefined();
		const auth = resolveToolsAuth(ENABLED_TOOLS, TOOL_ENV)!;
		expect(auth.clients).toEqual([{ id: "device-a", token: TOOL_TOKEN }]);
		expect(auth.upstreamToken).toBe(UPSTREAM_TOKEN);
	});

	test("fails closed on missing, empty and short tokens without echoing values", () => {
		const missing = { ...TOOL_ENV } as Record<string, string | undefined>;
		delete missing[TOOL_TOKEN_ENV];
		expect(() => resolveToolsAuth(ENABLED_TOOLS, missing)).toThrow(ToolsAuthConfigError);
		expect(() => resolveToolsAuth(ENABLED_TOOLS, missing)).toThrow(new RegExp(`${TOOL_TOKEN_ENV} is not set`));

		const short = { ...TOOL_ENV, [TOOL_TOKEN_ENV]: "short-token" };
		expect(() => resolveToolsAuth(ENABLED_TOOLS, short)).toThrow(/shorter than 16/);
		expect(() => resolveToolsAuth(ENABLED_TOOLS, short)).not.toThrow(/short-token/);

		const shortUpstream = { ...TOOL_ENV, [UPSTREAM_TOKEN_ENV]: "short-upstream" };
		expect(() => resolveToolsAuth(ENABLED_TOOLS, shortUpstream)).toThrow(/shorter than 16/);
	});

	test("rejects reused token values across namespaces", () => {
		const auth = resolveToolsAuth(ENABLED_TOOLS, TOOL_ENV)!;
		expect(() => assertDistinctToolTokens([{ id: "laptop", token: MODEL_TOKEN }], auth)).not.toThrow();
		expect(() => assertDistinctToolTokens([{ id: "laptop", token: TOOL_TOKEN }], auth)).toThrow(
			/same token value/,
		);
		const reusedUpstream = resolveToolsAuth(
			{ ...ENABLED_TOOLS, upstreamTokenEnv: TOOL_TOKEN_ENV },
			TOOL_ENV,
		)!;
		// Same value in two env names would be rejected when the edge token list
		// contains it; here upstream and client env are literally the same.
		expect(() => assertDistinctToolTokens([], reusedUpstream)).toThrow(/distinct from every edge tools token/);
	});
});

describe("assertLoopbackUpstream", () => {
	test("accepts a loopback literal or name and rejects non-loopback resolution", async () => {
		await expect(assertLoopbackUpstream("ws://127.0.0.1:8789/x", async () => ["127.0.0.1"])).resolves.toBeUndefined();
		await expect(assertLoopbackUpstream("ws://localhost:8789/x", async () => ["::1"])).resolves.toBeUndefined();
		await expect(
			assertLoopbackUpstream("ws://localhost:8789/x", async () => ["10.0.0.5"]),
		).rejects.toThrow(/non-loopback/);
		await expect(
			assertLoopbackUpstream("ws://localhost:8789/x", async () => {
				throw new Error("dns down");
			}),
		).rejects.toThrow(/could not be resolved/);
	});
});

describe("createRemoteServer: tools startup gate", () => {
	test("refuses to start without the tools client token", async () => {
		const env = { ...TOOL_ENV } as Record<string, string | undefined>;
		delete env[TOOL_TOKEN_ENV];
		await expect(createRemoteServer(serverConfig(ENABLED_TOOLS), [new FakeAdapter()], { env })).rejects.toThrow(
			new RegExp(`${TOOL_TOKEN_ENV} is not set`),
		);
	});

	test("refuses to start with a short tools token", async () => {
		const env = { ...TOOL_ENV, [TOOL_TOKEN_ENV]: "too-short" };
		await expect(createRemoteServer(serverConfig(ENABLED_TOOLS), [new FakeAdapter()], { env })).rejects.toThrow(
			/shorter than 16/,
		);
	});

	test("refuses to start without the broker bridge token", async () => {
		const env = { ...TOOL_ENV } as Record<string, string | undefined>;
		delete env[UPSTREAM_TOKEN_ENV];
		await expect(createRemoteServer(serverConfig(ENABLED_TOOLS), [new FakeAdapter()], { env })).rejects.toThrow(
			new RegExp(`${UPSTREAM_TOKEN_ENV} is not set`),
		);
	});

	test("refuses a broker URL that resolves off loopback", async () => {
		await expect(
			createRemoteServer(serverConfig(ENABLED_TOOLS), [new FakeAdapter()], {
				env: TOOL_ENV,
				resolveToolsUpstreamHost: async () => ["10.0.0.5"],
			}),
		).rejects.toThrow(/non-loopback/);
	});

	test("starts with resolved tokens and a loopback broker URL", async () => {
		const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
		const port = probe.port!;
		await probe.stop();
		const config = serverConfig(ENABLED_TOOLS);
		config.server.listen = `127.0.0.1:${port}`;
		const server = await createRemoteServer(config, [new FakeAdapter()], {
			env: TOOL_ENV,
			resolveToolsUpstreamHost: async () => ["127.0.0.1"],
		});
		try {
			expect(server.port).toBeGreaterThan(0);
		} finally {
			await server.stop();
		}
	});
});

describe("UpstreamFrameBuffer", () => {
	test("preserves text/binary frames and enforces the byte cap", () => {
		const buffer = new UpstreamFrameBuffer(8);
		const binary = new Uint8Array([1, 2, 3]);
		expect(buffer.push("hello")).toBe(true);
		expect(buffer.push(binary)).toBe(true);
		expect(buffer.size).toBe(2);
		expect(buffer.byteLength).toBe(8);
		expect(buffer.push("x")).toBe(false);
		expect(buffer.drain()).toEqual(["hello", binary]);
		expect(buffer.size).toBe(0);
		expect(buffer.byteLength).toBe(0);
	});

	test("counts UTF-8 bytes and clears on demand", () => {
		const buffer = new UpstreamFrameBuffer();
		expect(buffer.push("你好")).toBe(true);
		expect(buffer.byteLength).toBe(6);
		buffer.clear();
		expect(buffer.byteLength).toBe(0);
	});
});
