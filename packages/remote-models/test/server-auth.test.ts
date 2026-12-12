import { afterEach, describe, expect, test } from "bun:test";
import type {
	ExposedModel,
	ServerAuthConfig,
	ServerConfig,
	ServerLimits,
	UpstreamAdapter,
	UpstreamStatus,
} from "../src/shared/types";
import { AuthConfigError, MIN_CLIENT_TOKEN_LENGTH, resolveAuthClients } from "../src/relay/auth";
import { createRemoteServer, type ListenHostResolver, VERSION } from "../src/relay/index";
import type { LogEntry, LogSink } from "../src/relay/log";

const TOKEN_ENV = "OMP_TEST_SERVER_TOKEN";
const TOKEN = "test-token-0123456789";

function exposedModel(id: string, upstream = "uk"): ExposedModel {
	return {
		id,
		upstreamId: id,
		upstream,
		upstreamType: "forward",
		name: id,
		input: ["text"],
		ownedBy: upstream,
		created: 0,
	};
}

class FakeAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type = "forward" as const;
	state: UpstreamStatus["state"] = "ready";
	models: ExposedModel[];
	started = false;

	constructor(id: string, models: ExposedModel[]) {
		this.id = id;
		this.models = models;
	}

	async start(): Promise<void> {
		this.started = true;
	}

	async stop(): Promise<void> {
		this.started = false;
	}

	status(): UpstreamStatus {
		return {
			id: this.id,
			type: this.type,
			state: this.state,
			healthy: this.state === "ready",
			modelCount: this.models.length,
			checkedAt: null,
		};
	}

	async refreshModels(): Promise<ExposedModel[]> {
		return [...this.models];
	}

	async handle(): Promise<Response> {
		return new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json" } });
	}
}

function baseConfig(port: number, options: { auth: ServerAuthConfig; limits?: Partial<ServerLimits> }): ServerConfig {
	return {
		version: 1,
		server: {
			listen: `127.0.0.1:${port}`,
			auth: options.auth,
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
				...options.limits,
			},
		},
		upstreams: [
			{
				id: "uk",
				type: "forward",
				wire: "pi-native",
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

const BEARER_AUTH: ServerAuthConfig = {
	mode: "bearer",
	clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }],
};

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

interface StartedTestServer {
	port: number;
	logs: LogEntry[];
	stop(): Promise<void>;
}

const running: StartedTestServer[] = [];

async function startServer(config: ServerConfig, adapters: FakeAdapter[]): Promise<StartedTestServer> {
	const logs: LogEntry[] = [];
	const sink: LogSink = entry => {
		logs.push(entry);
	};
	const server = await createRemoteServer(config, adapters, {
		env: { [TOKEN_ENV]: TOKEN },
		logSink: sink,
	});
	const started: StartedTestServer = { port: server.port, logs, stop: () => server.stop() };
	running.push(started);
	return started;
}

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

describe("server auth", () => {
	test("/healthz is public and minimal", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer(baseConfig(port, { auth: BEARER_AUTH }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/healthz`);
		expect(response.status).toBe(200);
		const body = (await response.json()) as any;
		expect(body).toEqual({
			ok: true,
			role: "remote-models",
			version: VERSION,
			ready: true,
			upstreams: [{ id: "uk", type: "forward", ready: true, models: 1 }],
		});
		const text = JSON.stringify(body);
		expect(text).not.toContain("upstream.example.test");
		expect(text.toLowerCase()).not.toContain("token");
		expect(text.toLowerCase()).not.toContain("authorization");
	});

	test("/healthz reports non-ready upstreams by state", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		adapter.state = "degraded";
		const server = await startServer(baseConfig(port, { auth: BEARER_AUTH }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/healthz`);
		expect(response.status).toBe(200);
		const body = (await response.json()) as any;
		expect(body.ready).toBe(false);
		expect(body.upstreams[0]).toEqual({ id: "uk", type: "forward", ready: false, reason: "degraded", models: 1 });
	});

	test("/v1/pi/models rejects a missing bearer token with 401 and logs metadata", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer(baseConfig(port, { auth: BEARER_AUTH }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/v1/pi/models`);
		expect(response.status).toBe(401);
		expect(response.headers.get("www-authenticate")).toBe("Bearer");

		const rejection = server.logs.find(entry => entry.event === "auth.rejected");
		expect(rejection).toBeDefined();
		expect(rejection!.status).toBe(401);
		expect(rejection!.reason).toBe("missing_token");
		expect(typeof rejection!.ts).toBe("string");
		expect(typeof rejection!.durationMs).toBe("number");
		// The socket peer is logged so deployment fail2ban rules can ban it.
		expect(typeof rejection!.remote).toBe("string");
	});

	test("/v1/pi/models rejects a wrong token with 401", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer(baseConfig(port, { auth: BEARER_AUTH }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/v1/pi/models`, {
			headers: { Authorization: "Bearer not-the-token" },
		});
		expect(response.status).toBe(401);
		expect(server.logs.find(entry => entry.event === "auth.rejected")?.reason).toBe("invalid_token");
		// The rejected credential must never appear in logs.
		for (const entry of server.logs) expect(JSON.stringify(entry)).not.toContain("not-the-token");
	});

	test("/v1/pi/models accepts a valid bearer token", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer(baseConfig(port, { auth: BEARER_AUTH }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/v1/pi/models`, {
			headers: { Authorization: `Bearer ${TOKEN}` },
		});
		expect(response.status).toBe(200);
		const body = (await response.json()) as any;
		expect(body.models).toHaveLength(1);
		// The fallback id is deliberately not provider-prefixed: prepending the
		// upstream provider would produce an id the edge does not route.
		expect(body.models[0]).toEqual({
			id: "alpha",
			name: "alpha",
			input: ["text"],
		});

		// Neither the client token nor any upstream URL is logged.
		const text = JSON.stringify(server.logs);
		expect(text).not.toContain(TOKEN);
		expect(text).not.toContain("upstream.example.test");
	});

	test("loopback server with auth.mode none allows requests without a token", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer(baseConfig(port, { auth: { mode: "none", clients: [] } }), [adapter]);

		const response = await fetch(`http://127.0.0.1:${server.port}/v1/pi/models`);
		expect(response.status).toBe(200);
	});

	test("startup fails closed when a client token env variable is unset", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const config = baseConfig(port, { auth: BEARER_AUTH });

		await expect(createRemoteServer(config, [adapter], { env: {}, logSink: () => undefined })).rejects.toBeInstanceOf(
			AuthConfigError,
		);
		expect(adapter.started).toBe(false);
	});
});

describe("client token strength", () => {
	test("rejects tokens shorter than the minimum without echoing the value", () => {
		const auth: ServerAuthConfig = { mode: "bearer", clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }] };
		const short = "s".repeat(MIN_CLIENT_TOKEN_LENGTH - 1);
		try {
			resolveAuthClients(auth, { [TOKEN_ENV]: short });
			throw new Error("expected resolveAuthClients to reject a short token");
		} catch (error) {
			expect(error).toBeInstanceOf(AuthConfigError);
			const message = (error as Error).message;
			expect(message).toContain('"laptop"');
			expect(message).toContain(TOKEN_ENV);
			expect(message).toContain(`shorter than ${MIN_CLIENT_TOKEN_LENGTH}`);
			expect(message).not.toContain(short);
		}

		const exact = "t".repeat(MIN_CLIENT_TOKEN_LENGTH);
		const resolved = resolveAuthClients(auth, { [TOKEN_ENV]: exact });
		expect(resolved[0]!.token).toBe(exact);
	});

	test("startup fails closed on a short token and never starts adapters", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const config = baseConfig(port, { auth: BEARER_AUTH });
		const short = "short-token";
		await expect(
			createRemoteServer(config, [adapter], { env: { [TOKEN_ENV]: short }, logSink: () => undefined }),
		).rejects.toThrow(/shorter than 16/);
		expect(adapter.started).toBe(false);
	});
});

describe("listen hostname resolution", () => {
	function loopbackConfig(port: number): ServerConfig {
		const config = baseConfig(port, { auth: BEARER_AUTH });
		config.server.listen = `localhost:${port}`;
		return config;
	}

	test("refuses to bind a loopback name that resolves to a non-loopback address", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const resolver: ListenHostResolver = async hostname => {
			expect(hostname).toBe("localhost");
			return ["203.0.113.1"];
		};
		await expect(
			createRemoteServer(loopbackConfig(port), [adapter], {
				env: { [TOKEN_ENV]: TOKEN },
				logSink: () => undefined,
				resolveListenHost: resolver,
			}),
		).rejects.toThrow(/non-loopback address/);
		expect(adapter.started).toBe(false);
	});

	test("refuses to bind when resolution fails or returns nothing", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const config = loopbackConfig(port);

		await expect(
			createRemoteServer(config, [adapter], {
				env: { [TOKEN_ENV]: TOKEN },
				logSink: () => undefined,
				resolveListenHost: async () => {
					throw new Error("dns failure");
				},
			}),
		).rejects.toThrow(/could not be resolved/);

		await expect(
			createRemoteServer(config, [adapter], {
				env: { [TOKEN_ENV]: TOKEN },
				logSink: () => undefined,
				resolveListenHost: async () => [],
			}),
		).rejects.toThrow(/did not resolve/);
		expect(adapter.started).toBe(false);
	});

	test("binds when the resolver returns loopback addresses", async () => {
		const port = await freePort();
		const adapter = new FakeAdapter("uk", [exposedModel("alpha")]);
		const config = baseConfig(port, { auth: BEARER_AUTH });
		// 127.0.0.1 is in the loopback literal set, so the resolver is consulted.
		const server = await createRemoteServer(config, [adapter], {
			env: { [TOKEN_ENV]: TOKEN },
			logSink: () => undefined,
			resolveListenHost: async () => ["127.0.0.1", "::1"],
		});
		try {
			expect(adapter.started).toBe(true);
			const response = await fetch(`http://127.0.0.1:${server.port}/healthz`);
			expect(response.status).toBe(200);
		} finally {
			await server.stop();
		}
	});
});
