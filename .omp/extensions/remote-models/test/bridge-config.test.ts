/**
 * Bridge config: default-on, permissive policy fields, independent tools
 * token (env or file), TLS transport floor and the reserved guard shape.
 */
import { describe, expect, test } from "bun:test";
import { parseBridgeConfig } from "../src/bridge/config";

const TOOLS = {
	url: "wss://edge.example/v1/tools/bridge",
	tokenEnv: "OMP_TEST_TOOLS_TOKEN",
};

describe("parseBridgeConfig defaults", () => {
	test("is enabled by default and leaves policy fields unrestricted", () => {
		const config = parseBridgeConfig({ ...TOOLS });
		expect(config.enabled).toBe(true);
		expect(config.allowlist).toEqual([]);
		expect(config.cwdRoot).toBeUndefined();
		expect(config.safePath).toBeUndefined();
		expect(config.guard).toBeUndefined();
		// Resource limits stay on.
		expect(config.defaultTimeoutMs).toBe(10_000);
		expect(config.maxTimeoutMs).toBe(30_000);
		expect(config.maxOutputBytes).toBe(256 * 1024);
		expect(config.maxConcurrentJobs).toBe(2);
	});

	test("honors enabled: false", () => {
		expect(parseBridgeConfig({ ...TOOLS, enabled: false }).enabled).toBe(false);
	});

	test("an empty allowlist means permissive rather than 'nothing allowed'", () => {
		expect(parseBridgeConfig({ ...TOOLS, allowlist: [] }).allowlist).toEqual([]);
	});

	test("still validates explicit allowlist entries", () => {
		expect(() => parseBridgeConfig({ ...TOOLS, allowlist: ["bin/echo"] })).toThrow(/absolute/);
		expect(() => parseBridgeConfig({ ...TOOLS, allowlist: [""] })).toThrow(/non-empty/);
		expect(() => parseBridgeConfig({ ...TOOLS, cwdRoot: "relative/dir" })).toThrow(/absolute/);
	});
});

describe("bridge tools token", () => {
	test("accepts a tokenFile as the only source", () => {
		const config = parseBridgeConfig({
			url: TOOLS.url,
			tokenFile: "/tmp/remote-models-test/tools.token",
		});
		expect(config.tokenEnv).toBeUndefined();
		expect(config.tokenFile).toBe("/tmp/remote-models-test/tools.token");
	});

	test("tokenEnv and tokenFile are mutually exclusive", () => {
		expect(() =>
			parseBridgeConfig({ ...TOOLS, tokenFile: "/tmp/remote-models-test/tools.token" }),
		).toThrow(/mutually exclusive/);
	});

	test("requires one token source and rejects a relative tokenFile", () => {
		expect(() => parseBridgeConfig({ url: TOOLS.url })).toThrow(/tokenEnv or tokenFile/);
		expect(() => parseBridgeConfig({ url: TOOLS.url, tokenFile: "tools.token" })).toThrow(/absolute path/);
		expect(() => parseBridgeConfig({ url: TOOLS.url, tokenEnv: "1BAD" })).toThrow(/environment variable name/);
	});
});

describe("bridge guard placeholder", () => {
	test("defaults to an off classifier with fail-closed semantics", () => {
		const guard = parseBridgeConfig({ ...TOOLS, guard: {} }).guard!;
		expect(guard.classifier.mode).toBe("off");
		expect(guard.classifier.timeoutMs).toBe(2_000);
		expect(guard.classifier.failClosed).toBe(true);
		expect(guard.classifier.endpoint).toBeUndefined();
	});

	test("parses monitor and enforce modes without enabling enforcement", () => {
		const guard = parseBridgeConfig({
			...TOOLS,
			guard: {
				classifier: {
					mode: "enforce",
					endpoint: "http://127.0.0.1:11434",
					timeoutMs: 500,
					failClosed: false,
				},
			},
		}).guard!;
		expect(guard.classifier.mode).toBe("enforce");
		expect(guard.classifier.endpoint).toBe("http://127.0.0.1:11434");
		expect(guard.classifier.timeoutMs).toBe(500);
		expect(guard.classifier.failClosed).toBe(false);
		expect(parseBridgeConfig({ ...TOOLS, guard: { classifier: { mode: "monitor" } } }).guard!.classifier.mode).toBe(
			"monitor",
		);
	});

	test("rejects an unknown mode", () => {
		expect(() => parseBridgeConfig({ ...TOOLS, guard: { classifier: { mode: "block" } } })).toThrow(/mode/);
		expect(() => parseBridgeConfig({ ...TOOLS, guard: "on" })).toThrow(/JSON object/);
	});
});

describe("bridge transport floor", () => {
	test("wss is required outside the loopback development escape hatch", () => {
		expect(() =>
			parseBridgeConfig({ ...TOOLS, url: "ws://edge.example/v1/tools/bridge" }),
		).toThrow(/wss/);
		expect(() =>
			parseBridgeConfig({
				...TOOLS,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
			}),
		).not.toThrow();
		expect(() =>
			parseBridgeConfig({
				...TOOLS,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
			}),
		).toThrow(/allowInsecureWs/);
	});

	test("TLS files force wss", () => {
		expect(() =>
			parseBridgeConfig({
				...TOOLS,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
				tls: {
					caFile: "/tmp/remote-models-test/ca.pem",
					certFile: "/tmp/remote-models-test/client.pem",
					keyFile: "/tmp/remote-models-test/client.key",
				},
			}),
		).toThrow(/wss when tls/);
	});
});

describe("bridge TLS certificate pin", () => {
	const PIN = "/tmp/remote-models-test/server.pin";

	test("parses an absolute pinFile into the returned tls object", () => {
		const config = parseBridgeConfig({ ...TOOLS, tls: { pinFile: PIN } });
		expect(config.tls).toEqual({ rejectUnauthorized: true, pinFile: PIN });
	});

	test("inherits the top-level pin when the bridge section omits it", () => {
		const inherited = parseBridgeConfig(
			{ ...TOOLS },
			{
				caFile: "/tmp/remote-models-test/ca.pem",
				certFile: "/tmp/remote-models-test/client.pem",
				keyFile: "/tmp/remote-models-test/client.key",
				pinFile: PIN,
			},
		);
		expect(inherited.tls).toEqual({
			rejectUnauthorized: true,
			caFile: "/tmp/remote-models-test/ca.pem",
			certFile: "/tmp/remote-models-test/client.pem",
			keyFile: "/tmp/remote-models-test/client.key",
			pinFile: PIN,
		});
	});

	test("a bridge tls pin overrides the inherited top-level pin", () => {
		const config = parseBridgeConfig(
			{ ...TOOLS, tls: { pinFile: "/tmp/remote-models-test/bridge.pin" } },
			{ pinFile: PIN },
		);
		expect(config.tls?.pinFile).toBe("/tmp/remote-models-test/bridge.pin");
	});

	test("a pin-only configuration counts as TLS and still requires wss", () => {
		expect(() =>
			parseBridgeConfig({
				...TOOLS,
				url: "ws://127.0.0.1:8789/v1/tools/bridge",
				allowInsecureWs: true,
				tls: { pinFile: PIN },
			}),
		).toThrow(/wss when tls/);
	});

	test("rejects a relative pinFile and keeps certFile/keyFile paired", () => {
		expect(() => parseBridgeConfig({ ...TOOLS, tls: { pinFile: "server.pin" } })).toThrow(/absolute path/);
		expect(() =>
			parseBridgeConfig({ ...TOOLS, tls: { pinFile: PIN, certFile: "/tmp/remote-models-test/client.pem" } }),
		).toThrow(/provided together/);
	});

	test("rejects disabling certificate checks when a pin is configured", () => {
		expect(() =>
			parseBridgeConfig({ ...TOOLS, tls: { pinFile: PIN, rejectUnauthorized: false } }),
		).toThrow(/rejectUnauthorized cannot be false/);
	});
});
