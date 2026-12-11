import { afterEach, describe, expect, test } from "bun:test";
import type {
	ExposedModel,
	RequestContext,
	ServerAuthConfig,
	ServerConfig,
	ServerLimits,
	UpstreamAdapter,
	UpstreamStatus,
} from "../src/shared/types";
import { createRemoteServer } from "../src/server/index";
import type { LogEntry, LogSink } from "../src/server/log";

const TOKEN_ENV = "OMP_TEST_ROUTES_TOKEN";
const TOKEN = "routes-token-987654321";
const AUTH_HEADERS = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };

function exposedModel(id: string, upstream = "uk", extra: Partial<ExposedModel> = {}): ExposedModel {
	return {
		id,
		upstreamId: id,
		upstream,
		upstreamType: "serve",
		name: id,
		input: ["text"],
		ownedBy: upstream,
		created: 0,
		...extra,
	};
}

type Handler = (req: Request, ctx: RequestContext) => Promise<Response> | Response;

class FakeAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type = "serve" as const;
	state: UpstreamStatus["state"] = "ready";
	models: ExposedModel[];
	handler: Handler;
	handleCalls = 0;

	constructor(id: string, models: ExposedModel[], handler?: Handler) {
		this.id = id;
		this.models = models;
		this.handler = handler ?? (() => Response.json({ ok: true }));
	}

	async start(): Promise<void> {}
	async stop(): Promise<void> {}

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

	async handle(req: Request, ctx: RequestContext): Promise<Response> {
		this.handleCalls++;
		return await this.handler(req, ctx);
	}
}

interface TestServerOptions {
	adapters: FakeAdapter[];
	auth?: ServerAuthConfig;
	limits?: Partial<ServerLimits>;
}

interface StartedTestServer {
	port: number;
	logs: LogEntry[];
	baseUrl: string;
	stop(): Promise<void>;
}

function makeConfig(port: number, options: TestServerOptions): ServerConfig {
	const auth: ServerAuthConfig = options.auth ?? {
		mode: "bearer",
		clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }],
	};
	return {
		version: 1,
		server: {
			listen: `127.0.0.1:${port}`,
			auth,
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
				...options.limits,
			},
		},
		upstreams: options.adapters.map(adapter => ({
			id: adapter.id,
			type: "serve" as const,
			wire: "openai" as const,
			baseUrl: "https://upstream.example.test/v1",
			auth: { type: "none" as const },
			models: {
				source: "static" as const,
				prefix: "",
				entries: adapter.models.map(model => ({ id: model.upstreamId })),
			},
			egress: {
				policy: "off" as const,
				failClosed: false,
				probeUrls: [],
				allowed: [],
				intervalMs: 10_000,
				freshnessMs: 15_000,
			},
			lifecycle: { type: "none" as const },
			ingress: { anthropicMessages: false },
		})),
		tools: { enabled: false },
	};
}

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

const running: StartedTestServer[] = [];

async function startServer(options: TestServerOptions): Promise<StartedTestServer> {
	const port = await freePort();
	const logs: LogEntry[] = [];
	const sink: LogSink = entry => {
		logs.push(entry);
	};
	const server = await createRemoteServer(makeConfig(port, options), options.adapters, {
		env: { [TOKEN_ENV]: TOKEN },
		logSink: sink,
	});
	const started: StartedTestServer = {
		port: server.port,
		logs,
		baseUrl: `http://127.0.0.1:${server.port}`,
		stop: () => server.stop(),
	};
	running.push(started);
	return started;
}

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
	return Promise.race([
		promise,
		new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`timeout waiting for ${label}`)), ms)),
	]);
}

async function waitFor(condition: () => boolean, label: string, ms = 2_000): Promise<void> {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timeout waiting for ${label}`);
		await Bun.sleep(5);
	}
}

function chatRequest(server: StartedTestServer, body: unknown, signal?: AbortSignal): Promise<Response> {
	return fetch(`${server.baseUrl}/v1/chat/completions`, {
		method: "POST",
		headers: AUTH_HEADERS,
		body: JSON.stringify(body),
		signal,
	});
}

describe("/v1/models aggregation", () => {
	test("lists models from ready upstreams only, with omp metadata", async () => {
		const uk = new FakeAdapter("uk", [
			exposedModel("alpha", "uk", { contextWindow: 128_000, maxTokens: 8_192 }),
			exposedModel("beta", "uk"),
		]);
		const vllm = new FakeAdapter("vllm", [exposedModel("gamma", "vllm")]);
		vllm.state = "degraded";
		const server = await startServer({ adapters: [uk, vllm] });

		const response = await fetch(`${server.baseUrl}/v1/models`, { headers: AUTH_HEADERS });
		expect(response.status).toBe(200);
		const body = (await response.json()) as any;
		expect(body.object).toBe("list");
		expect(body.data.map((entry: { id: string }) => entry.id)).toEqual(["alpha", "beta"]);
		expect(body.data[0]).toMatchObject({
			object: "model",
			owned_by: "uk",
			omp: { contextWindow: 128_000, maxTokens: 8_192, upstream: "uk", upstreamType: "serve" },
		});

		const health = (await (await fetch(`${server.baseUrl}/healthz`)).json()) as any;
		expect(health.upstreams).toEqual([
			{ id: "uk", type: "serve", ready: true, models: 2 },
			{ id: "vllm", type: "serve", ready: false, reason: "degraded", models: 1 },
		]);
	});

	test("filters the catalog and rejects chat for models outside the client allow-list", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha"), exposedModel("beta")]);
		const server = await startServer({
			adapters: [uk],
			auth: { mode: "bearer", clients: [{ id: "laptop", tokenEnv: TOKEN_ENV, allowModels: ["alpha"] }] },
		});

		const list = (await (await fetch(`${server.baseUrl}/v1/models`, { headers: AUTH_HEADERS })).json()) as any;
		expect(list.data.map((entry: { id: string }) => entry.id)).toEqual(["alpha"]);

		const response = await chatRequest(server, { model: "beta" });
		expect(response.status).toBe(403);
	});
});

describe("/v1/chat/completions routing", () => {
	test("streams SSE chunks as they arrive and strips hop-by-hop headers", async () => {
		const encoder = new TextEncoder();
		let openSecond!: () => void;
		const secondGate = new Promise<void>(resolve => {
			openSecond = resolve;
		});
		const uk = new FakeAdapter("uk", [exposedModel("alpha")], () => {
			const stream = new ReadableStream<Uint8Array>({
				async start(controller) {
					controller.enqueue(encoder.encode("data: first\n\n"));
					await secondGate;
					controller.enqueue(encoder.encode("data: second\n\n"));
					controller.close();
				},
			});
			return new Response(stream, {
				headers: {
					"Content-Type": "text/event-stream",
					connection: "keep-alive",
					"keep-alive": "timeout=5",
					"x-upstream": "yes",
				},
			});
		});
		const server = await startServer({ adapters: [uk] });

		const response = await chatRequest(server, { model: "alpha", stream: true });
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toBe("text/event-stream");
		expect(response.headers.get("connection")).toBeNull();
		expect(response.headers.get("keep-alive")).toBeNull();
		expect(response.headers.get("x-upstream")).toBe("yes");

		const reader = response.body!.getReader();
		const decoder = new TextDecoder();
		// Resolving before secondGate is released proves the proxy does not buffer.
		const first = await withTimeout(reader.read(), 2_000, "first SSE chunk");
		expect(decoder.decode(first.value)).toBe("data: first\n\n");
		openSecond();
		let remainder = "";
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			remainder += decoder.decode(value, { stream: true });
		}
		expect(remainder).toBe("data: second\n\n");
	});

	test("routes by exact exposed model and keeps client credentials away from adapters", async () => {
		let seenAuthorization: string | null | undefined;
		let seenModelId: string | undefined;
		let seenClientId: string | undefined;
		let seenBodyModel: unknown;
		const uk = new FakeAdapter(
			"uk",
			[exposedModel("alpha", "uk", { upstreamId: "upstream-alpha" })],
			async (req, ctx) => {
				seenAuthorization = req.headers.get("authorization");
				seenModelId = ctx.model.id;
				seenClientId = ctx.clientId;
				seenBodyModel = ((await req.json()) as any).model;
				return Response.json({ id: "chatcmpl-1", choices: [] });
			},
		);
		const server = await startServer({ adapters: [uk] });

		const response = await chatRequest(server, { model: "alpha", messages: [] });
		expect(response.status).toBe(200);
		expect(((await response.json()) as any).id).toBe("chatcmpl-1");
		expect(seenAuthorization).toBeNull();
		expect(seenModelId).toBe("alpha");
		expect(seenClientId).toBe("laptop");
		expect(seenBodyModel).toBe("alpha");
	});

	test("strips client API-key credential headers before the adapter", async () => {
		let seen: Record<string, string | null> = {};
		const uk = new FakeAdapter("uk", [exposedModel("alpha")], req => {
			seen = {
				authorization: req.headers.get("authorization"),
				goog: req.headers.get("x-goog-api-key"),
				xApiKey: req.headers.get("x-api-key"),
				apiKey: req.headers.get("api-key"),
				anthropic: req.headers.get("anthropic-api-key"),
			};
			return Response.json({ ok: true });
		});
		const server = await startServer({ adapters: [uk] });

		const response = await fetch(`${server.baseUrl}/v1/chat/completions`, {
			method: "POST",
			headers: {
				...AUTH_HEADERS,
				"x-goog-api-key": "client-google-key",
				"x-api-key": "client-x-key",
				"api-key": "client-generic-key",
				"anthropic-api-key": "client-anthropic-key",
			},
			body: JSON.stringify({ model: "alpha", messages: [] }),
		});
		expect(response.status).toBe(200);
		expect(seen).toEqual({
			authorization: null,
			goog: null,
			xApiKey: null,
			apiKey: null,
			anthropic: null,
		});
	});

	test("returns 404 for an unknown model", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer({ adapters: [uk] });

		const response = await chatRequest(server, { model: "nope" });
		expect(response.status).toBe(404);
		const log = server.logs.find(entry => entry.event === "chat.completions" && entry.status === 404);
		expect(log?.reason).toBe("unknown_model");
		expect(uk.handleCalls).toBe(0);
	});

	test("returns 503 for a configured model whose upstream is not ready", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		uk.state = "degraded";
		const server = await startServer({ adapters: [uk] });

		const response = await chatRequest(server, { model: "alpha" });
		expect(response.status).toBe(503);
		expect(server.logs.find(entry => entry.reason === "upstream_unready")?.status).toBe(503);
		expect(uk.handleCalls).toBe(0);
	});

	test("rejects malformed JSON with 400", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer({ adapters: [uk] });

		const response = await fetch(`${server.baseUrl}/v1/chat/completions`, {
			method: "POST",
			headers: AUTH_HEADERS,
			body: "{not json",
		});
		expect(response.status).toBe(400);
	});
});

describe("limits", () => {
	test("enforces maxBodyBytes with 413", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer({ adapters: [uk], limits: { maxBodyBytes: 1_024 } });

		const body = JSON.stringify({ model: "alpha", padding: "x".repeat(4_096) });
		const response = await chatRequest(server, { model: "alpha", padding: "x".repeat(4_096) });
		expect(body.length).toBeGreaterThan(1_024);
		expect(response.status).toBe(413);
		expect(server.logs.find(entry => entry.reason === "body_too_large")?.status).toBe(413);
		expect(uk.handleCalls).toBe(0);
	});

	test("enforces requestsPerMinute with 429", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer({ adapters: [uk], limits: { requestsPerMinute: 2 } });

		for (let index = 0; index < 2; index++) {
			const ok = await chatRequest(server, { model: "alpha" });
			expect(ok.status).toBe(200);
			await ok.text();
		}
		const limited = await chatRequest(server, { model: "alpha" });
		expect(limited.status).toBe(429);
		expect(server.logs.find(entry => entry.reason === "rate_limited")?.status).toBe(429);
	});

	test("enforces maxConcurrentStreams and releases the slot when a stream ends", async () => {
		const encoder = new TextEncoder();
		let release!: () => void;
		const gate = new Promise<void>(resolve => {
			release = resolve;
		});
		const uk = new FakeAdapter(
			"uk",
			[exposedModel("alpha")],
			() =>
				new Response(
					new ReadableStream<Uint8Array>({
						async start(controller) {
							// First chunk flushes response headers so the client sees
							// the lease held while the stream itself stays open.
							controller.enqueue(encoder.encode('{"start":true}'));
							await gate;
							controller.enqueue(encoder.encode('{"ok":true}'));
							controller.close();
						},
					}),
					{ headers: { "Content-Type": "application/json" } },
				),
		);
		const server = await startServer({ adapters: [uk], limits: { maxConcurrentStreams: 1 } });

		const first = await chatRequest(server, { model: "alpha" });
		expect(first.status).toBe(200);
		await waitFor(() => uk.handleCalls === 1, "first stream to start");

		const second = await chatRequest(server, { model: "alpha" });
		expect(second.status).toBe(429);
		expect(((await second.json()) as any).error.message).toContain("concurrent");

		release();
		expect(await first.text()).toBe('{"start":true}{"ok":true}');

		const third = await chatRequest(server, { model: "alpha" });
		expect(third.status).toBe(200);
		await third.text();
	});
});

describe("client disconnect", () => {
	test("propagates an aborted client request to the adapter context", async () => {
		const encoder = new TextEncoder();
		let sawAbort!: () => void;
		const aborted = new Promise<void>(resolve => {
			sawAbort = resolve;
		});
		const uk = new FakeAdapter("uk", [exposedModel("alpha")], (_req, ctx) => {
			ctx.signal.addEventListener("abort", () => sawAbort(), { once: true });
			return new Response(
				new ReadableStream<Uint8Array>({
					start(controller) {
						controller.enqueue(encoder.encode("data: x\n\n"));
					},
				}),
				{ headers: { "Content-Type": "text/event-stream" } },
			);
		});
		const server = await startServer({ adapters: [uk] });

		const controller = new AbortController();
		const response = await chatRequest(server, { model: "alpha", stream: true }, controller.signal);
		const reader = response.body!.getReader();
		await withTimeout(reader.read(), 2_000, "preamble chunk");
		controller.abort();
		await withTimeout(aborted, 3_000, "adapter abort signal");
	});
});

describe("route surface", () => {
	test("answers 404 for /v1/messages and unknown paths, 401 before 404 under /v1", async () => {
		const uk = new FakeAdapter("uk", [exposedModel("alpha")]);
		const server = await startServer({ adapters: [uk] });

		const messages = await fetch(`${server.baseUrl}/v1/messages`, {
			method: "POST",
			headers: AUTH_HEADERS,
			body: "{}",
		});
		expect(messages.status).toBe(404);

		const unauthenticated = await fetch(`${server.baseUrl}/v1/messages`, { method: "POST", body: "{}" });
		expect(unauthenticated.status).toBe(401);

		const unknown = await fetch(`${server.baseUrl}/nope`);
		expect(unknown.status).toBe(404);

		const wrongMethod = await fetch(`${server.baseUrl}/v1/models`, { method: "POST", headers: AUTH_HEADERS });
		expect(wrongMethod.status).toBe(405);
		expect(wrongMethod.headers.get("allow")).toBe("GET, HEAD");
	});
});
