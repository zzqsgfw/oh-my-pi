import { describe, expect, test } from "bun:test";
import path from "node:path";
import type { LogEntry } from "../src/relay/log";
import { createRequestHandler } from "../src/relay/routes";
import type { ServerConfig } from "../src/shared/types";

const TOKEN_ENV = "OMP_TEST_CLI_TOKEN";
const TOKEN = "cli-test-token-0123456789";
const REMOTE = "203.0.113.9";

function handlerConfig(requestsPerMinute = 100): ServerConfig {
	return {
		version: 1,
		server: {
			listen: "127.0.0.1:8787",
			auth: { mode: "bearer", clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }] },
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute,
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
		tools: { enabled: false },
	};
}

function makeHandler(config: ServerConfig): { logs: LogEntry[]; handler: ReturnType<typeof createRequestHandler> } {
	const logs: LogEntry[] = [];
	const handler = createRequestHandler({
		config,
		adapters: [],
		version: "test",
		env: { [TOKEN_ENV]: TOKEN },
		logSink: entry => logs.push(entry),
	});
	return { logs, handler };
}

describe("server CLI", () => {
	const entry = path.resolve(import.meta.dir, "../src/relay/index.ts");
	const cwd = path.resolve(import.meta.dir, "..");

	async function run(argv: string[]): Promise<{ code: number; stderr: string }> {
		const proc = Bun.spawn({
			cmd: [process.execPath, entry, ...argv],
			cwd,
			stdout: "pipe",
			stderr: "pipe",
			env: { PATH: process.env.PATH ?? "", OMP_REMOTE_CONFIG: "" },
		});
		const stderr = await new Response(proc.stderr).text();
		return { code: await proc.exited, stderr };
	}

	test("accepts the documented `serve` subcommand before --config", async () => {
		const missing = path.join(import.meta.dir, "does-not-exist.yaml");
		const result = await run(["serve", "--config", missing]);
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("cannot read");
		expect(result.stderr).not.toContain("unknown argument");
	});

	test("rejects an unknown subcommand", async () => {
		const result = await run(["bogus"]);
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("unknown argument: bogus");
	});

	test("prints usage when no config selection is available", async () => {
		const result = await run(["serve"]);
		expect(result.code).toBe(2);
		expect(result.stderr).toContain("usage: omp-relay edge --config");
	});
});

describe("rejection logs", () => {
	test("record the socket peer for auth failures", async () => {
		const { logs, handler } = makeHandler(handlerConfig());
		const response = await handler(new Request("http://gateway.local/v1/pi/models"), REMOTE);
		expect(response.status).toBe(401);
		const rejection = logs.find(entry => entry.event === "auth.rejected");
		expect(rejection).toBeDefined();
		expect(rejection!.reason).toBe("missing_token");
		expect(rejection!.remote).toBe(REMOTE);
		// Token values still never reach the log line.
		expect(JSON.stringify(rejection)).not.toContain(TOKEN);
	});

	test("record the socket peer for rate-limit rejections", async () => {
		const { logs, handler } = makeHandler(handlerConfig(1));
		const first = await handler(
			new Request("http://gateway.local/v1/pi/models", { headers: { authorization: `Bearer ${TOKEN}` } }),
			REMOTE,
		);
		expect(first.status).toBe(200);
		const second = await handler(
			new Request("http://gateway.local/v1/pi/models", { headers: { authorization: `Bearer ${TOKEN}` } }),
			REMOTE,
		);
		expect(second.status).toBe(429);
		const rejection = logs.find(entry => entry.event === "request.rejected");
		expect(rejection).toBeDefined();
		expect(rejection!.reason).toBe("rate_limited");
		expect(rejection!.remote).toBe(REMOTE);
	});
});
