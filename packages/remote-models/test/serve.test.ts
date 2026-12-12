import { afterEach, describe, expect, test } from "bun:test";
import type {
	EgressCheck,
	EgressGate,
	ExposedModel,
	HealthConfig,
	ModelsConfig,
	RequestContext,
	UpstreamAdapter,
	UpstreamAuth,
	UpstreamConfig,
	UpstreamEgressConfig,
} from "../src/shared/types";
import { SERVED_ROUTE, createServeAdapter, type ServeAdapterOptions } from "../src/adapters/upstreams/serve";

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                   */
/* ------------------------------------------------------------------------- */

const CLOSED_EGRESS: UpstreamEgressConfig = {
	policy: "off",
	failClosed: false,
	probeUrls: [],
	allowed: [],
	intervalMs: 60_000,
	freshnessMs: 15_000,
};

interface CapturedRequest {
	method: string;
	pathname: string;
	search: string;
	headers: Headers;
	body: unknown;
}

interface UpstreamFixture {
	baseUrl: string;
	requests: CapturedRequest[];
	stop(): void;
}

const fixtures: UpstreamFixture[] = [];
const adapters: UpstreamAdapter[] = [];

afterEach(async () => {
	for (const adapter of adapters.splice(0)) await adapter.stop();
	for (const fixture of fixtures.splice(0)) fixture.stop();
});

type UpstreamHandler = (req: Request, captured: CapturedRequest) => Response | Promise<Response>;

function startUpstream(handler: UpstreamHandler): UpstreamFixture {
	const requests: CapturedRequest[] = [];
	const server = Bun.serve({
		port: 0,
		async fetch(req) {
			const url = new URL(req.url);
			const captured: CapturedRequest = {
				method: req.method,
				pathname: url.pathname,
				search: url.search,
				headers: new Headers(req.headers),
				body: undefined,
			};
			if (req.method === "POST") {
				captured.body = await req.json().catch(() => undefined);
			}
			requests.push(captured);
			return handler(req, captured);
		},
	});
	const fixture: UpstreamFixture = {
		baseUrl: `http://127.0.0.1:${server.port}`,
		requests,
		stop: () => {
			void server.stop(true);
		},
	};
	fixtures.push(fixture);
	return fixture;
}

interface ServeConfigOverrides {
	id?: string;
	auth?: UpstreamAuth;
	models?: ModelsConfig;
	health?: HealthConfig;
	egress?: UpstreamEgressConfig;
}

function serveConfig(baseUrl: string, overrides: ServeConfigOverrides = {}): UpstreamConfig {
	const config: UpstreamConfig = {
		id: overrides.id ?? "vllm",
		type: "serve",
		wire: "openai",
		baseUrl,
		auth: overrides.auth ?? { type: "none" },
		models: overrides.models ?? { source: "static", prefix: "", entries: [{ id: "m1" }] },
		egress: { ...(overrides.egress ?? CLOSED_EGRESS) },
		lifecycle: { type: "none" },
		ingress: { anthropicMessages: false },
	};
	if (overrides.health !== undefined) config.health = overrides.health;
	return config;
}

function startAdapter(config: UpstreamConfig, options?: ServeAdapterOptions): UpstreamAdapter {
	const adapter = createServeAdapter(config, options);
	adapters.push(adapter);
	return adapter;
}

function contextFor(model: ExposedModel, overrides: Partial<RequestContext> = {}): RequestContext {
	return {
		clientId: "client-a",
		route: SERVED_ROUTE,
		model,
		signal: new AbortController().signal,
		startedAt: Date.now(),
		...overrides,
	};
}

function chatRequest(body: unknown, headers: Record<string, string> = {}): Request {
	return new Request("http://remote-models.test/v1/chat/completions", {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify(body),
	});
}

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json" },
	});
}

interface FakeEgressGate extends EgressGate {
	ensureCalls: number;
	stopped: boolean;
}

function fakeEgressGate(verdict: () => Promise<EgressCheck>): FakeEgressGate {
	const gate: FakeEgressGate = {
		ensureCalls: 0,
		stopped: false,
		async ensure(): Promise<EgressCheck> {
			gate.ensureCalls += 1;
			return verdict();
		},
		status(): unknown {
			return { fake: true };
		},
		stop(): void {
			gate.stopped = true;
		},
	};
	return gate;
}

/* ------------------------------------------------------------------------- */
/* Model catalog                                                              */
/* ------------------------------------------------------------------------- */

describe("serve adapter: model catalog", () => {
	test("static models are exposed with the prefix and never discovered", async () => {
		const upstream = startUpstream(() => json({ data: [] }));
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, {
				models: {
					source: "static",
					prefix: "litellm/",
					entries: [
						{ id: "gpt-4o-mini", name: "GPT-4o mini", contextWindow: 128_000, input: ["text", "image"] },
						{ id: "text-embedding-3-small" },
					],
				},
			}),
		);
		await adapter.start();

		const models = await adapter.refreshModels();
		expect(models.map(model => model.id)).toEqual(["litellm/gpt-4o-mini", "litellm/text-embedding-3-small"]);
		expect(models[0]).toMatchObject({
			id: "litellm/gpt-4o-mini",
			upstreamId: "gpt-4o-mini",
			upstream: "vllm",
			upstreamType: "serve",
			name: "GPT-4o mini",
			input: ["text", "image"],
			contextWindow: 128_000,
			ownedBy: "vllm",
		});
		expect(models[1]!.input).toEqual(["text"]);

		const status = adapter.status();
		expect(status.state).toBe("ready");
		expect(status.healthy).toBe(true);
		expect(status.modelCount).toBe(2);
		expect(status.checkedAt).not.toBeNull();
		expect(upstream.requests).toHaveLength(0);
	});

	test("discover fetches /v1/models through a /v1 base URL, prefixes ids and injects bearer auth", async () => {
		const tokenEnv = "OMP_REMOTE_TEST_DISCOVER_TOKEN";
		process.env[tokenEnv] = "test-token-not-real";
		try {
			const upstream = startUpstream(() =>
				json({
					object: "list",
					data: [
						{ id: "meta-llama/Llama-3-8B", created: 1_700_000_000, owned_by: "meta" },
						{ id: "qwen2.5-7b" },
						{ id: "qwen2.5-7b" },
					],
				}),
			);
			const adapter = startAdapter(
				serveConfig(`${upstream.baseUrl}/v1`, {
					id: "litellm",
					auth: { type: "bearer", tokenEnv },
					models: { source: "discover", prefix: "vllm/", discoveryPath: "/v1/models" },
				}),
			);
			await adapter.start();

			const models = await adapter.refreshModels();
			expect(models.map(model => model.id)).toEqual(["vllm/meta-llama/Llama-3-8B", "vllm/qwen2.5-7b"]);
			expect(models[0]).toMatchObject({
				upstreamId: "meta-llama/Llama-3-8B",
				upstream: "litellm",
				ownedBy: "meta",
				created: 1_700_000_000,
			});
			expect(models[1]!.ownedBy).toBe("litellm");

			const discovery = upstream.requests.find(request => request.pathname === "/v1/models");
			expect(discovery).toBeDefined();
			expect(discovery!.headers.get("authorization")).toBe("Bearer test-token-not-real");
			expect(adapter.status().modelCount).toBe(2);
		} finally {
			delete process.env[tokenEnv];
		}
	});

	test("discovery HTTP 500 at start does not crash; later success populates the catalog", async () => {
		let failing = true;
		const upstream = startUpstream(() =>
			failing ? json({ error: "boom" }, 500) : json({ data: [{ id: "alpha" }] }),
		);
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, {
				models: { source: "discover", prefix: "vllm/", discoveryPath: "/v1/models" },
			}),
		);

		await adapter.start();
		const degraded = adapter.status();
		expect(degraded.state).toBe("ready");
		expect(degraded.modelCount).toBe(0);
		expect(degraded.lastError).toBeDefined();
		expect(await adapter.refreshModels()).toEqual([]);

		failing = false;
		const models = await adapter.refreshModels();
		expect(models.map(model => model.id)).toEqual(["vllm/alpha"]);
		expect(adapter.status().lastError).toBeUndefined();
	});

	test("a later discovery failure keeps the previously discovered catalog", async () => {
		let failing = false;
		const upstream = startUpstream(() =>
			failing ? json({ error: "boom" }, 500) : json({ data: [{ id: "alpha" }, { id: "beta" }] }),
		);
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, {
				models: { source: "discover", prefix: "vllm/", discoveryPath: "/v1/models" },
			}),
		);
		await adapter.start();
		expect((await adapter.refreshModels()).map(model => model.id)).toEqual(["vllm/alpha", "vllm/beta"]);

		failing = true;
		const cached = await adapter.refreshModels();
		expect(cached.map(model => model.id)).toEqual(["vllm/alpha", "vllm/beta"]);
		const status = adapter.status();
		expect(status.state).toBe("ready");
		expect(status.modelCount).toBe(2);
		expect(status.lastError).toBeDefined();
	});
});

/* ------------------------------------------------------------------------- */
/* Health                                                                     */
/* ------------------------------------------------------------------------- */

describe("serve adapter: health", () => {
	test("failing health marks the adapter degraded but models stay listable", async () => {
		const upstream = startUpstream(req =>
			new URL(req.url).pathname === "/health/liveliness"
				? json({ status: "down" }, 503)
				: json({ error: "not found" }, 404),
		);
		const adapter = startAdapter(
			serveConfig(`${upstream.baseUrl}/v1`, {
				models: { source: "static", prefix: "", entries: [{ id: "m1" }, { id: "m2" }] },
				health: { path: "/health/liveliness", intervalMs: 60_000, timeoutMs: 1_000 },
			}),
		);
		await adapter.start();

		const status = adapter.status();
		expect(status.healthy).toBe(false);
		expect(status.state).toBe("degraded");
		expect(status.lastError).toContain("503");
		expect(status.modelCount).toBe(2);
		expect((await adapter.refreshModels()).map(model => model.id)).toEqual(["m1", "m2"]);

		const healthRequest = upstream.requests.find(request => request.pathname === "/health/liveliness");
		expect(healthRequest).toBeDefined();
		expect(healthRequest!.method).toBe("GET");
	});

	test("healthy endpoint marks the adapter ready", async () => {
		const upstream = startUpstream(req =>
			new URL(req.url).pathname === "/healthz" ? json({ ok: true }) : json({ error: "not found" }, 404),
		);
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, { health: { path: "/healthz", intervalMs: 60_000, timeoutMs: 1_000 } }),
		);
		await adapter.start();

		const status = adapter.status();
		expect(status.healthy).toBe(true);
		expect(status.state).toBe("ready");
		expect(status.lastError).toBeUndefined();
	});

	test("health check timeouts count as failures", async () => {
		const upstream = startUpstream(async () => {
			await Bun.sleep(300);
			return json({ ok: true });
		});
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, { health: { path: "/healthz", intervalMs: 60_000, timeoutMs: 100 } }),
		);
		await adapter.start();

		const status = adapter.status();
		expect(status.healthy).toBe(false);
		expect(status.state).toBe("degraded");
		expect(status.lastError).toBeDefined();
	});
});

/* ------------------------------------------------------------------------- */
/* Handling                                                                   */
/* ------------------------------------------------------------------------- */

describe("serve adapter: handle", () => {
	test("proxies /v1/chat/completions, rewrites model, injects bearer auth and streams SSE", async () => {
		const tokenEnv = "OMP_REMOTE_TEST_BEARER_TOKEN";
		process.env[tokenEnv] = "test-token-not-real";
		try {
			let release!: () => void;
			const released = new Promise<void>(resolve => {
				release = resolve;
			});
			const encoder = new TextEncoder();
			const upstream = startUpstream(() => {
				const stream = new ReadableStream<Uint8Array>({
					async start(controller) {
						controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"hel"}}]}\n\n'));
						await released;
						controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'));
						controller.enqueue(encoder.encode("data: [DONE]\n\n"));
						controller.close();
					},
				});
				return new Response(stream, { headers: { "content-type": "text/event-stream" } });
			});
			const adapter = startAdapter(
				serveConfig(`${upstream.baseUrl}/v1`, {
					auth: { type: "bearer", tokenEnv },
					models: { source: "static", prefix: "chat/", entries: [{ id: "chat-1" }] },
				}),
			);
			await adapter.start();
			const [model] = await adapter.refreshModels();

			const request = chatRequest(
				{ model: "chat/chat-1", stream: true, messages: [{ role: "user", content: "hello" }] },
				{ authorization: "Bearer client-token-not-real" },
			);
			const response = await adapter.handle(request, contextFor(model!));
			expect(response.status).toBe(200);
			expect(response.headers.get("content-type")).toContain("text/event-stream");

			// The first SSE frame must arrive before the upstream stream is released:
			// this proves the response body is passed through unbuffered.
			const reader = response.body!.getReader();
			const first = await reader.read();
			expect(new TextDecoder().decode(first.value)).toContain("hel");
			release();

			let rest = "";
			for (;;) {
				const chunk = await reader.read();
				if (chunk.done) break;
				rest += new TextDecoder().decode(chunk.value);
			}
			expect(rest).toContain("lo");
			expect(rest).toContain("data: [DONE]");

			const captured = upstream.requests.find(request => request.pathname === "/v1/chat/completions");
			expect(captured).toBeDefined();
			expect(captured!.method).toBe("POST");
			expect(captured!.body).toMatchObject({
				model: "chat-1",
				stream: true,
				messages: [{ role: "user", content: "hello" }],
			});
			expect(captured!.headers.get("authorization")).toBe("Bearer test-token-not-real");
			expect(captured!.headers.get("content-type")).toBe("application/json");
		} finally {
			delete process.env[tokenEnv];
		}
	});

	test("auth none strips a client-supplied Authorization header", async () => {
		const upstream = startUpstream(() => json({ id: "chatcmpl-test", choices: [] }));
		const adapter = startAdapter(
			serveConfig(`${upstream.baseUrl}/v1`, {
				auth: { type: "none" },
				models: { source: "static", prefix: "", entries: [{ id: "chat-1" }] },
			}),
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(
			chatRequest({ model: "chat-1" }, { authorization: "Bearer client-token-not-real" }),
			contextFor(model!),
		);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ id: "chatcmpl-test", choices: [] });

		const captured = upstream.requests.find(request => request.pathname === "/v1/chat/completions");
		expect(captured).toBeDefined();
		expect(captured!.headers.get("authorization")).toBeNull();
	});

	test("drops client credential headers before injecting upstream auth", async () => {
		const tokenEnv = "OMP_REMOTE_TEST_INJECT_TOKEN";
		process.env[tokenEnv] = "server-injected-key";
		try {
			const upstream = startUpstream(() => json({ ok: true }));
			const adapter = startAdapter(
				serveConfig(`${upstream.baseUrl}/v1`, {
					auth: { type: "inject", tokenEnv, header: "x-api-key" },
					models: { source: "static", prefix: "", entries: [{ id: "chat-1" }] },
				}),
			);
			await adapter.start();
			const [model] = await adapter.refreshModels();

			const response = await adapter.handle(
				chatRequest(
					{ model: "chat-1" },
					{
						authorization: "Bearer client-token-not-real",
						"x-goog-api-key": "client-google-key",
						"x-api-key": "client-key",
						"api-key": "client-generic-key",
						"anthropic-api-key": "client-anthropic-key",
					},
				),
				contextFor(model!),
			);
			expect(response.status).toBe(200);

			const captured = upstream.requests.find(request => request.pathname === "/v1/chat/completions");
			expect(captured).toBeDefined();
			expect(captured!.headers.get("authorization")).toBeNull();
			expect(captured!.headers.get("x-goog-api-key")).toBeNull();
			expect(captured!.headers.get("api-key")).toBeNull();
			expect(captured!.headers.get("anthropic-api-key")).toBeNull();
			// The server-configured credential still wins over anything the client sent.
			expect(captured!.headers.get("x-api-key")).toBe("server-injected-key");
		} finally {
			delete process.env[tokenEnv];
		}
	});

	test("returns an upstream 3xx unchanged and never follows the redirect", async () => {
		let secondHits = 0;
		const second = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch() {
				secondHits += 1;
				return json({ second: true });
			},
		});
		const location = `http://127.0.0.1:${second.port}/v1/chat/completions`;
		const first = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch() {
				return new Response(null, { status: 302, headers: { location } });
			},
		});
		try {
			const adapter = startAdapter(
				serveConfig(`http://127.0.0.1:${first.port}`, {
					models: { source: "static", prefix: "", entries: [{ id: "chat-1" }] },
				}),
			);
			await adapter.start();
			const [model] = await adapter.refreshModels();
			const response = await adapter.handle(chatRequest({ model: "chat-1" }), contextFor(model!));
			expect(response.status).toBe(302);
			expect(response.headers.get("location")).toBe(location);
			expect(secondHits).toBe(0);
		} finally {
			void first.stop(true);
			void second.stop(true);
		}
	});

	test("does not leak the missing upstream credential env name to the client", async () => {
		const tokenEnv = "OMP_REMOTE_TEST_ABSENT_TOKEN";
		delete process.env[tokenEnv];
		const upstream = startUpstream(() => json({ ok: true }));
		const adapter = startAdapter(
			serveConfig(`${upstream.baseUrl}/v1`, {
				auth: { type: "bearer", tokenEnv },
				models: { source: "static", prefix: "", entries: [{ id: "chat-1" }] },
			}),
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(chatRequest({ model: "chat-1" }), contextFor(model!));
		expect(response.status).toBe(500);
		const text = await response.text();
		expect(text).toContain("upstream credential unavailable");
		expect(text).not.toContain(tokenEnv);
		expect(text).not.toContain("environment variable");
		expect(upstream.requests).toHaveLength(0);
	});

	test("rejects routes other than /v1/chat/completions without contacting the upstream", async () => {
		const upstream = startUpstream(() => json({}));
		const adapter = startAdapter(serveConfig(upstream.baseUrl));
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!, { route: "/v1/models" }));
		expect(response.status).toBe(404);
		expect(upstream.requests).toHaveLength(0);
	});

	test("invalid JSON bodies are rejected with 400", async () => {
		const upstream = startUpstream(() => json({}));
		const adapter = startAdapter(serveConfig(upstream.baseUrl));
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const request = new Request("http://remote-models.test/v1/chat/completions", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: "{not json",
		});
		const response = await adapter.handle(request, contextFor(model!));
		expect(response.status).toBe(400);
		expect(upstream.requests).toHaveLength(0);
	});

	test("aborting the request context aborts the upstream response stream", async () => {
		let upstreamAborted!: () => void;
		const abortSeen = new Promise<void>(resolve => {
			upstreamAborted = resolve;
		});
		const encoder = new TextEncoder();
		const upstream = startUpstream(req => {
			const stream = new ReadableStream<Uint8Array>({
				start(controller) {
					req.signal.addEventListener(
						"abort",
						() => {
							upstreamAborted();
							try {
								controller.close();
							} catch {
								/* stream already errored */
							}
						},
						{ once: true },
					);
					controller.enqueue(encoder.encode('data: {"choices":[]}\n\n'));
				},
			});
			return new Response(stream, { headers: { "content-type": "text/event-stream" } });
		});
		const adapter = startAdapter(serveConfig(upstream.baseUrl));
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const controller = new AbortController();
		const response = await adapter.handle(
			chatRequest({ model: "m1", stream: true }),
			contextFor(model!, { signal: controller.signal }),
		);
		expect(response.status).toBe(200);
		const reader = response.body!.getReader();
		await reader.read();
		controller.abort();

		const outcome = await Promise.race([
			abortSeen.then(() => "aborted" as const),
			Bun.sleep(1_000).then(() => "timeout" as const),
		]);
		expect(outcome).toBe("aborted");
	});
});

/* ------------------------------------------------------------------------- */
/* Egress                                                                     */
/* ------------------------------------------------------------------------- */

describe("serve adapter: egress", () => {
	test("enforce refuses the request when the gate denies it", async () => {
		const upstream = startUpstream(() => json({ ok: true }));
		const gate = fakeEgressGate(async () => ({ ok: false, reason: "egress IP not allowed" }));
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, { egress: { ...CLOSED_EGRESS, policy: "enforce", failClosed: true } }),
			{ egressGate: gate },
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!));
		expect(response.status).toBe(503);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("egress_refused");
		expect(gate.ensureCalls).toBe(1);
		expect(upstream.requests).toHaveLength(0);
		expect(adapter.status().egress).toEqual({ fake: true });
	});

	test("monitor logs denials but still forwards", async () => {
		const upstream = startUpstream(() => json({ ok: true }));
		const gate = fakeEgressGate(async () => ({ ok: false, reason: "egress IP not allowed" }));
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, { egress: { ...CLOSED_EGRESS, policy: "monitor", failClosed: false } }),
			{ egressGate: gate },
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!));
		expect(response.status).toBe(200);
		expect(gate.ensureCalls).toBe(1);
		expect(upstream.requests.filter(request => request.pathname === "/v1/chat/completions")).toHaveLength(1);
	});

	test("enforce honours failClosed when the gate is unavailable (null injection)", async () => {
		const upstream = startUpstream(() => json({ ok: true }));

		const closed = startAdapter(
			serveConfig(upstream.baseUrl, {
				id: "closed",
				egress: { ...CLOSED_EGRESS, policy: "enforce", failClosed: true },
			}),
			{ egressGate: null },
		);
		await closed.start();
		const closedModels = await closed.refreshModels();
		expect((await closed.handle(chatRequest({ model: "m1" }), contextFor(closedModels[0]!))).status).toBe(503);

		const open = startAdapter(
			serveConfig(upstream.baseUrl, {
				id: "open",
				egress: { ...CLOSED_EGRESS, policy: "enforce", failClosed: false },
			}),
			{ egressGate: null },
		);
		await open.start();
		const openModels = await open.refreshModels();
		expect((await open.handle(chatRequest({ model: "m1" }), contextFor(openModels[0]!))).status).toBe(200);
	});

	test("a throwing gate is treated as unavailable and follows failClosed", async () => {
		const upstream = startUpstream(() => json({ ok: true }));
		const gate = fakeEgressGate(async () => {
			throw new Error("probe exploded");
		});
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, { egress: { ...CLOSED_EGRESS, policy: "enforce", failClosed: false } }),
			{ egressGate: gate },
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		expect((await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!))).status).toBe(200);
	});

	test("builds and starts the real ../egress gate for enforce policy", async () => {
		const upstream = startUpstream(req => {
			const path = new URL(req.url).pathname;
			if (path === "/ip-echo") return new Response("127.0.0.1");
			return json({ ok: true });
		});
		const adapter = startAdapter(
			serveConfig(upstream.baseUrl, {
				egress: {
					policy: "enforce",
					failClosed: true,
					probeUrls: [`${upstream.baseUrl}/ip-echo`],
					allowed: ["127.0.0.1"],
					intervalMs: 250,
					freshnessMs: 60_000,
				},
			}),
		);
		await adapter.start();
		const [model] = await adapter.refreshModels();

		const response = await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!));
		expect(response.status).toBe(200);
		expect(upstream.requests.some(request => request.pathname === "/ip-echo")).toBe(true);

		const egressStatus = adapter.status().egress as { policy: string; allowed: boolean; ip: string | null };
		expect(egressStatus.policy).toBe("enforce");
		expect(egressStatus.allowed).toBe(true);
		expect(egressStatus.ip).toBe("127.0.0.1");
	});

	test("policy off never consults an injected gate", async () => {
		const upstream = startUpstream(() => json({ ok: true }));
		const gate = fakeEgressGate(async () => ({ ok: false }));
		const adapter = startAdapter(serveConfig(upstream.baseUrl), { egressGate: gate });
		await adapter.start();
		const [model] = await adapter.refreshModels();

		expect((await adapter.handle(chatRequest({ model: "m1" }), contextFor(model!))).status).toBe(200);
		expect(gate.ensureCalls).toBe(0);
		expect(adapter.status().egress).toBeUndefined();
	});
});
