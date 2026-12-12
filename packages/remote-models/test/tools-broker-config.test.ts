import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { CONFIG_ENV_NAMES, loadBrokerConfig, readToken } from "../src/adapters/tools-broker/config";
import { PROTOCOL_VERSION, SERVER_NAME } from "../src/adapters/tools-broker/protocol";

let dir: string;
let counter = 0;

beforeAll(async () => {
	dir = await mkdtemp(path.join(tmpdir(), "omp-remote-tools-"));
});

afterAll(async () => {
	await rm(dir, { recursive: true, force: true });
});

function baseConfig(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		bind: "127.0.0.1:8787",
		tokenEnv: "OMP_REMOTE_TOOLS_TOKEN",
		...overrides,
	};
}

async function writeConfig(raw: unknown): Promise<string> {
	const file = path.join(dir, `broker-${counter++}.json`);
	await writeFile(file, JSON.stringify(raw));
	return file;
}

async function writeRaw(text: string): Promise<string> {
	const file = path.join(dir, `raw-${counter++}.json`);
	await writeFile(file, text);
	return file;
}

describe("tools-broker config: env selection", () => {
	test("prefers OMP_REMOTE_TOOLS_CONFIG and keeps UK_TOOLS_CONFIG as legacy fallback", () => {
		expect([...CONFIG_ENV_NAMES]).toEqual(["OMP_REMOTE_TOOLS_CONFIG", "UK_TOOLS_CONFIG"]);
	});

	test("uses OMP_REMOTE_TOOLS_CONFIG when both names are set", async () => {
		const preferred = await writeConfig(baseConfig({ tokenEnv: "PREFERRED_TOKEN" }));
		const legacy = await writeConfig(baseConfig({ tokenEnv: "LEGACY_TOKEN" }));
		const config = await loadBrokerConfig({
			OMP_REMOTE_TOOLS_CONFIG: `  ${preferred}  `,
			UK_TOOLS_CONFIG: legacy,
		});
		expect(config.tokenEnv).toBe("PREFERRED_TOKEN");
	});

	test("falls back to UK_TOOLS_CONFIG for older deployments", async () => {
		const legacy = await writeConfig(baseConfig({ tokenEnv: "LEGACY_TOKEN" }));
		const config = await loadBrokerConfig({ UK_TOOLS_CONFIG: legacy });
		expect(config.tokenEnv).toBe("LEGACY_TOKEN");
	});

	test("rejects when neither name is set", async () => {
		await expect(loadBrokerConfig({})).rejects.toThrow(/OMP_REMOTE_TOOLS_CONFIG/);
	});

	test("rejects a blank OMP_REMOTE_TOOLS_CONFIG instead of using an empty path", async () => {
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: "   " })).rejects.toThrow(/OMP_REMOTE_TOOLS_CONFIG/);
	});

	test("rejects a path that does not exist", async () => {
		await expect(
			loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: path.join(dir, "does-not-exist.json") }),
		).rejects.toThrow(/does not point to an existing file/);
	});

	test("rejects a config file that is not JSON", async () => {
		const file = await writeRaw("{ not json");
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file })).rejects.toThrow(/not valid JSON/);
	});

	test("rejects a config that is not a JSON object", async () => {
		const file = await writeConfig([baseConfig()]);
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file })).rejects.toThrow(/must be a JSON object/);
	});
});

describe("tools-broker config: fields and defaults", () => {
	test("applies the historical defaults and accepts a loopback literal", async () => {
		const file = await writeConfig(baseConfig());
		const config = await loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file });
		expect(config.bind).toEqual({ hostname: "127.0.0.1", port: 8787 });
		expect(config.tokenEnv).toBe("OMP_REMOTE_TOOLS_TOKEN");
		expect(config.execTokenEnv).toBeUndefined();
		expect(config.heartbeatMs).toBe(20_000);
		expect(config.helloTimeoutMs).toBe(5_000);
		expect(config.jobTimeoutMs).toBe(30_000);
		expect(config.maxOutputBytes).toBe(256 * 1024);
		expect(config.maxConcurrentJobs).toBe(4);
		expect(config.maxBodyBytes).toBe(64 * 1024);
		expect(config.tls).toBeUndefined();
	});

	test("keeps every field name and accepts explicit values plus TLS", async () => {
		const file = await writeConfig(
			baseConfig({
				execTokenEnv: "OMP_REMOTE_TOOLS_EXEC_TOKEN",
				heartbeatMs: 10_000,
				helloTimeoutMs: 1_000,
				jobTimeoutMs: 60_000,
				maxOutputBytes: 1024,
				maxConcurrentJobs: 2,
				maxBodyBytes: 4096,
				tls: {
					certPath: "/etc/omp-remote-tools/tls/fullchain.pem",
					keyPath: "/etc/omp-remote-tools/tls/privkey.pem",
				},
			}),
		);
		const config = await loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file });
		expect(config.execTokenEnv).toBe("OMP_REMOTE_TOOLS_EXEC_TOKEN");
		expect(config.heartbeatMs).toBe(10_000);
		expect(config.helloTimeoutMs).toBe(1_000);
		expect(config.jobTimeoutMs).toBe(60_000);
		expect(config.maxOutputBytes).toBe(1024);
		expect(config.maxConcurrentJobs).toBe(2);
		expect(config.maxBodyBytes).toBe(4096);
		expect(config.tls).toEqual({
			certPath: "/etc/omp-remote-tools/tls/fullchain.pem",
			keyPath: "/etc/omp-remote-tools/tls/privkey.pem",
		});
	});

	test("rejects bind hostnames that are not loopback", async () => {
		const file = await writeConfig(baseConfig({ bind: "0.0.0.0:8787" }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file })).rejects.toThrow(/loopback/);
	});

	test("rejects a bind without a valid port", async () => {
		const missing = await writeConfig(baseConfig({ bind: "127.0.0.1" }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: missing })).rejects.toThrow(/host:port/);
		const zero = await writeConfig(baseConfig({ bind: "127.0.0.1:0" }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: zero })).rejects.toThrow(/bind port/);
	});

	test("requires tokenEnv and execTokenEnv to be environment variable names", async () => {
		const noTokenEnv = await writeConfig({ bind: "127.0.0.1:8787" });
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: noTokenEnv })).rejects.toThrow(/tokenEnv/);

		const badTokenEnv = await writeConfig(baseConfig({ tokenEnv: "not a name" }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: badTokenEnv })).rejects.toThrow(
			/environment variable name/,
		);

		const badExecTokenEnv = await writeConfig(baseConfig({ execTokenEnv: "1BAD" }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: badExecTokenEnv })).rejects.toThrow(/execTokenEnv/);
	});

	test("enforces numeric ranges", async () => {
		const heartbeat = await writeConfig(baseConfig({ heartbeatMs: 999 }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: heartbeat })).rejects.toThrow(/heartbeatMs/);

		const jobs = await writeConfig(baseConfig({ maxConcurrentJobs: 65 }));
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: jobs })).rejects.toThrow(/maxConcurrentJobs/);
	});

	test("requires absolute TLS paths", async () => {
		const file = await writeConfig(
			baseConfig({ tls: { certPath: "certs/fullchain.pem", keyPath: "/etc/tls/privkey.pem" } }),
		);
		await expect(loadBrokerConfig({ OMP_REMOTE_TOOLS_CONFIG: file })).rejects.toThrow(/absolute paths/);
	});
});

describe("tools-broker token policy", () => {
	test("treats a missing or empty token as unset", () => {
		expect(() => readToken({}, "TOKEN_ENV")).toThrow(/is not set/);
		expect(() => readToken({ TOKEN_ENV: "" }, "TOKEN_ENV")).toThrow(/is not set/);
	});

	test("rejects tokens shorter than 16 characters", () => {
		expect(() => readToken({ TOKEN_ENV: "0123456789abcde" }, "TOKEN_ENV")).toThrow(/at least 16/);
	});

	test("returns tokens of 16 or more characters", () => {
		expect(readToken({ TOKEN_ENV: "0123456789abcdef" }, "TOKEN_ENV")).toBe("0123456789abcdef");
	});
});

describe("tools-broker protocol identity", () => {
	test("keeps protocol v1 for existing bridges under the new server name", () => {
		expect(PROTOCOL_VERSION).toBe(1);
		expect(SERVER_NAME).toBe("omp-remote-tools");
	});
});
