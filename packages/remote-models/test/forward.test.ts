import { describe, expect, test } from "bun:test";
import type { Clock, EgressProbe, EgressProbeRequest, EgressProbeResult } from "@oh-my-pi/omp-gate/shared/types";
import { staticExposedModels } from "../src/shared/models";
import type {
	DiscoverModelsConfig,
	ExposedModel,
	RequestContext,
	StaticModelsConfig,
	UpstreamConfig,
} from "../src/shared/types";
import { CHAT_COMPLETIONS_PATH, createForwardAdapter } from "../src/upstreams/forward";

class FakeClock implements Clock {
	private current: number;
	private sleepers: Array<{ at: number; resolve: () => void }> = [];

	constructor(startIso = "2026-12-10T00:00:00.000Z") {
		this.current = Date.parse(startIso);
	}

	now(): number {
		return this.current;
	}

	isoNow(): string {
		return new Date(this.current).toISOString();
	}

	sleep(ms: number): Promise<void> {
		return new Promise<void>(resolve => {
			this.sleepers.push({ at: this.current + ms, resolve });
		});
	}

	async advance(ms: number): Promise<void> {
		this.current += ms;
		const due = this.sleepers.filter(sleeper => sleeper.at <= this.current);
		this.sleepers = this.sleepers.filter(sleeper => sleeper.at > this.current);
		for (const sleeper of due) sleeper.resolve();
		for (let i = 0; i < 8; i++) await Promise.resolve();
	}
}

class FakeProbe implements EgressProbe {
	readonly calls: EgressProbeRequest[] = [];
	private readonly queue: EgressProbeResult[] = [];

	enqueue(result: EgressProbeResult): this {
		this.queue.push(result);
		return this;
	}

	async probe(request: EgressProbeRequest): Promise<EgressProbeResult> {
		this.calls.push(request);
		const result = this.queue.shift();
		if (!result) throw new Error("FakeProbe has no queued result");
		return result;
	}
}

function probeOk(ip: string): EgressProbeResult {
	return {
		ok: true,
		ip,
		url: "https://probe.example.test/cdn-cgi/trace",
		at: "2026-12-10T00:00:00.000Z",
		error: null,
	};
}

interface FetchCall {
	url: string;
	init: RequestInit;
}

type FetchHandler = (url: string, init: RequestInit) => Response | Promise<Response>;

function makeFetch(handler: FetchHandler): { calls: FetchCall[]; fetch: typeof fetch } {
	const calls: FetchCall[] = [];
	const fetchImpl = (async (input: string | URL | Request, init: RequestInit = {}) => {
		const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
		calls.push({ url, init });
		return handler(url, init);
	}) as typeof fetch;
	return { calls, fetch: fetchImpl };
}

const STATIC_MODELS: StaticModelsConfig = {
	source: "static",
	prefix: "gw/",
	entries: [{ id: "gpt-5" }, { id: "gpt-5-mini", contextWindow: 128_000 }],
};

function makeConfig(overrides: Partial<UpstreamConfig> = {}): UpstreamConfig {
	return {
		id: "gw",
		type: "forward",
		baseUrl: "https://upstream.example.test/v1",
		auth: { type: "none" },
		models: STATIC_MODELS,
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
		...overrides,
		wire: overrides.wire ?? "openai",
	};
}

function makeCtx(model: ExposedModel, signal?: AbortSignal): RequestContext {
	return {
		clientId: "client-1",
		route: CHAT_COMPLETIONS_PATH,
		model,
		signal: signal ?? new AbortController().signal,
		startedAt: 0,
	};
}

function chatRequest(body: unknown, headers: Record<string, string> = {}, path = CHAT_COMPLETIONS_PATH): Request {
	return new Request(`http://gateway.local${path}`, {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify(body),
	});
}

function sseResponse(chunks: string[]): Response {
	const encoder = new TextEncoder();
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
			controller.close();
		},
	});
	return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
}

describe("forward adapter: models", () => {
	test("exposes prefixed static models without touching the network", async () => {
		const clock = new FakeClock();
		const { calls, fetch } = makeFetch(() => {
			throw new Error("fetch must not be called for static models");
		});
		const config = makeConfig();
		const adapter = createForwardAdapter(config, { clock, fetch });

		const models = await adapter.refreshModels();
		expect(models.map(model => model.id)).toEqual(["gw/gpt-5", "gw/gpt-5-mini"]);
		expect(models[0]!.upstreamId).toBe("gpt-5");
		expect(models[1]!.contextWindow).toBe(128_000);
		expect(calls).toHaveLength(0);

		await adapter.start();
		const status = adapter.status();
		expect(status).toMatchObject({ id: "gw", type: "forward", state: "ready", healthy: true, modelCount: 2 });
		await adapter.stop();
		expect(adapter.status().state).toBe("stopped");
	});

	test("discovers OpenAI models with prefix and injected bearer auth", async () => {
		process.env.OMP_TEST_DISCOVERY_TOKEN = "discovery-secret";
		try {
			const clock = new FakeClock();
			const body = {
				object: "list",
				data: [
					{ id: "qwen3-32b", object: "model", created: 1_700_000_000, owned_by: "lab" },
					{ id: "llama-3" },
					{ not_a_model: true },
				],
			};
			const { calls, fetch } = makeFetch(
				() => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } }),
			);
			const config = makeConfig({
				models: { source: "discover", prefix: "dsc/", discoveryPath: "/v1/models" } satisfies DiscoverModelsConfig,
				auth: { type: "bearer", tokenEnv: "OMP_TEST_DISCOVERY_TOKEN" },
			});
			const adapter = createForwardAdapter(config, { clock, fetch });

			const models = await adapter.refreshModels();
			expect(models.map(model => model.id)).toEqual(["dsc/qwen3-32b", "dsc/llama-3"]);
			expect(models[0]!.upstreamId).toBe("qwen3-32b");
			expect(models[0]!.ownedBy).toBe("lab");
			expect(models[0]!.created).toBe(1_700_000_000);
			expect(calls[0]!.url).toBe("https://upstream.example.test/v1/models");
			expect(calls[0]!.init.method).toBe("GET");
			expect(new Headers(calls[0]!.init.headers).get("authorization")).toBe("Bearer discovery-secret");
			await adapter.stop();
		} finally {
			delete process.env.OMP_TEST_DISCOVERY_TOKEN;
		}
	});

	test("static entries remain the fallback and discovery failures never crash", async () => {
		const clock = new FakeClock();
		const failing = makeFetch(() => Promise.reject(new Error("connect ECONNREFUSED")));
		const discoverConfig = makeConfig({
			models: { source: "discover", prefix: "", discoveryPath: "/v1/models" } satisfies DiscoverModelsConfig,
		});
		const adapter = createForwardAdapter(discoverConfig, { clock, fetch: failing.fetch });
		await adapter.start();
		expect(adapter.status()).toMatchObject({
			state: "degraded",
			healthy: false,
			modelCount: 0,
			lastError: "upstream_unreachable",
		});
		const statusJson = JSON.stringify(adapter.status());
		expect(statusJson).not.toContain("upstream.example.test");
		expect(statusJson).not.toContain("probe.example.test");
		await adapter.stop();

		// Static configs are their own fallback: no discovery request at all.
		const noFetch = makeFetch(() => {
			throw new Error("unexpected fetch");
		});
		const staticAdapter = createForwardAdapter(makeConfig(), { clock, fetch: noFetch.fetch });
		await staticAdapter.start();
		expect(staticAdapter.status()).toMatchObject({ state: "ready", modelCount: 2 });
		await staticAdapter.stop();
	});

	test("keeps the last good catalog when a later discovery fails", async () => {
		const clock = new FakeClock();
		let fail = false;
		const { fetch } = makeFetch(() => {
			if (fail) return Promise.reject(new Error("network down"));
			return new Response(JSON.stringify({ data: [{ id: "model-a" }] }), {
				status: 200,
				headers: { "content-type": "application/json" },
			});
		});
		const config = makeConfig({
			models: { source: "discover", prefix: "x/", discoveryPath: "/v1/models" } satisfies DiscoverModelsConfig,
		});
		const adapter = createForwardAdapter(config, { clock, fetch });
		await adapter.refreshModels();
		fail = true;
		const models = await adapter.refreshModels();
		expect(models.map(model => model.id)).toEqual(["x/model-a"]);
		await adapter.stop();
	});
});

describe("forward adapter: handle", () => {
	test("injects auth, replaces the model id, preserves SSE and query", async () => {
		process.env.OMP_TEST_INJECT_KEY = "inject-secret";
		try {
			const clock = new FakeClock();
			const sseChunks = ['data: {"choices":[{"delta":{"content":"hi"}}]}\n\n', "data: [DONE]\n\n"];
			const { calls, fetch } = makeFetch(() => sseResponse(sseChunks));
			const config = makeConfig({ auth: { type: "inject", tokenEnv: "OMP_TEST_INJECT_KEY", header: "x-api-key" } });
			const adapter = createForwardAdapter(config, { clock, fetch });
			await adapter.start();
			const model = staticExposedModels(config)[0]!;

			const request = new Request("http://gateway.local/v1/chat/completions?trace=1", {
				method: "POST",
				headers: {
					"content-type": "application/json",
					authorization: "Bearer client-token",
					"x-goog-api-key": "client-google-key",
					"x-api-key": "client-key",
					"api-key": "client-generic-key",
					"anthropic-api-key": "client-anthropic-key",
					"x-keep": "yes",
				},
				body: JSON.stringify({ model: "gw/renamed", messages: [{ role: "user", content: "hello" }], stream: true }),
			});
			const response = await adapter.handle(request, makeCtx(model));
			expect(response.status).toBe(200);
			expect(response.headers.get("content-type")).toContain("text/event-stream");
			expect(await response.text()).toBe(sseChunks.join(""));

			expect(calls).toHaveLength(1);
			const call = calls[0]!;
			expect(call.url).toBe("https://upstream.example.test/v1/chat/completions?trace=1");
			expect(call.init.method).toBe("POST");
			const sent = new Headers(call.init.headers);
			expect(sent.get("authorization")).toBeNull();
			expect(sent.get("x-api-key")).toBe("inject-secret");
			expect(sent.get("x-goog-api-key")).toBeNull();
			expect(sent.get("api-key")).toBeNull();
			expect(sent.get("anthropic-api-key")).toBeNull();
			expect(sent.get("x-keep")).toBe("yes");
			const payload = JSON.parse(String(call.init.body)) as { model: string };
			expect(payload.model).toBe("gpt-5");
			await adapter.stop();
		} finally {
			delete process.env.OMP_TEST_INJECT_KEY;
		}
	});

	test("auth mode none removes every client credential header", async () => {
		const clock = new FakeClock();
		const { calls, fetch } = makeFetch(
			() => new Response("{}", { status: 200, headers: { "content-type": "application/json" } }),
		);
		const config = makeConfig();
		const adapter = createForwardAdapter(config, { clock, fetch });
		const model = staticExposedModels(config)[0]!;
		const response = await adapter.handle(
			chatRequest(
				{ model: "gw/gpt-5" },
				{
					authorization: "Bearer client-token",
					"x-goog-api-key": "client-google-key",
					"x-api-key": "client-key",
					"api-key": "client-generic-key",
					"anthropic-api-key": "client-anthropic-key",
				},
			),
			makeCtx(model),
		);
		expect(response.status).toBe(200);
		const sent = new Headers(calls[0]!.init.headers);
		for (const name of ["authorization", "x-goog-api-key", "x-api-key", "api-key", "anthropic-api-key"]) {
			expect(sent.get(name)).toBeNull();
		}
		await adapter.stop();
	});

	test("returns an upstream 3xx unchanged and never follows the redirect", async () => {
		let secondHits = 0;
		const second = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch() {
				secondHits += 1;
				return new Response("second hop");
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
			const clock = new FakeClock();
			const config = makeConfig({ baseUrl: `http://127.0.0.1:${first.port}` });
			const adapter = createForwardAdapter(config, { clock });
			await adapter.start();
			const model = staticExposedModels(config)[0]!;
			const response = await adapter.handle(chatRequest({ model: "gw/gpt-5" }), makeCtx(model));
			expect(response.status).toBe(302);
			expect(response.headers.get("location")).toBe(location);
			expect(secondHits).toBe(0);
			await adapter.stop();
		} finally {
			void first.stop(true);
			void second.stop(true);
		}
	});

	test("rejects unsupported routes and methods without calling upstream", async () => {
		const clock = new FakeClock();
		const { calls, fetch } = makeFetch(() => new Response("{}", { status: 200 }));
		const config = makeConfig();
		const adapter = createForwardAdapter(config, { clock, fetch });
		const model = staticExposedModels(config)[0]!;

		const wrongPath = await adapter.handle(chatRequest({}, {}, "/v1/models"), makeCtx(model));
		expect(wrongPath.status).toBe(404);
		const wrongMethod = await adapter.handle(
			new Request("http://gateway.local/v1/chat/completions", { method: "GET" }),
			makeCtx(model),
		);
		expect(wrongMethod.status).toBe(405);
		expect(calls).toHaveLength(0);
		await adapter.stop();
	});

	test("propagates client abort to the upstream request", async () => {
		const clock = new FakeClock();
		let upstreamSignal: AbortSignal | null = null;
		const { fetch } = makeFetch(
			(_url, init) =>
				new Promise<Response>((_resolve, reject) => {
					upstreamSignal = init.signal ?? null;
					init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), {
						once: true,
					});
				}),
		);
		const config = makeConfig();
		const adapter = createForwardAdapter(config, { clock, fetch });
		const model = staticExposedModels(config)[0]!;
		const client = new AbortController();
		const pending = adapter.handle(chatRequest({ model: "gw/gpt-5" }), makeCtx(model, client.signal));
		for (let i = 0; i < 32 && upstreamSignal === null; i++) await Promise.resolve();
		expect(upstreamSignal).not.toBeNull();
		client.abort();
		const response = await pending;
		expect(response.status).toBe(499);
		expect((upstreamSignal as AbortSignal | null)?.aborted).toBe(true);
		await adapter.stop();
	});
});

describe("forward adapter: egress", () => {
	test("drift aborts active streams and refuses new requests with 503", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const encoder = new TextEncoder();
		let fetchCalls = 0;
		const { calls, fetch } = makeFetch((_url, init) => {
			fetchCalls += 1;
			const stream = new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(encoder.encode('data: {"choices":[]}\n\n'));
					init.signal?.addEventListener(
						"abort",
						() => {
							try {
								controller.error(new DOMException("aborted", "AbortError"));
							} catch {
								// stream already closed
							}
						},
						{ once: true },
					);
				},
			});
			return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
		});
		const config = makeConfig({
			egress: {
				policy: "enforce",
				failClosed: true,
				probeUrls: ["https://probe.example.test/cdn-cgi/trace"],
				allowed: ["203.0.113.0/24"],
				intervalMs: 3_600_000,
				freshnessMs: 15_000,
			},
		});
		const adapter = createForwardAdapter(config, { clock, fetch, egressProbe: probe });
		await adapter.start();
		expect(adapter.status()).toMatchObject({ state: "ready", healthy: true });

		const model = staticExposedModels(config)[0]!;
		const live = await adapter.handle(chatRequest({ model: "gw/gpt-5", stream: true }), makeCtx(model));
		expect(live.status).toBe(200);
		const reader = live.body!.getReader();
		const firstChunk = await reader.read();
		expect(firstChunk.done).toBe(false);
		expect(fetchCalls).toBe(1);

		await clock.advance(15_001);
		probe.enqueue(probeOk("198.51.100.9"));
		const refused = await adapter.handle(chatRequest({ model: "gw/gpt-5" }), makeCtx(model));
		expect(refused.status).toBe(503);
		expect(refused.headers.get("x-omp-gate-reason")).toBe("egress_ip_drift");
		const errorBody = (await refused.json()) as { error: { code: string } };
		expect(errorBody.error.code).toBe("egress_ip_drift");
		expect(calls).toHaveLength(1);

		await expect(reader.read()).rejects.toBeDefined();
		const status = adapter.status();
		expect(status).toMatchObject({ state: "degraded", healthy: false, lastError: "egress_ip_drift" });
		expect(status.egress).toMatchObject({ policy: "enforce", state: "drift" });
		const statusJson = JSON.stringify(status);
		expect(statusJson).not.toContain("upstream.example.test");
		expect(statusJson).not.toContain("probe.example.test");
		expect(statusJson).not.toContain("secret");
		await adapter.stop();
	});

	test("failClosed probe failure refuses with egress_probe_failed", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe();
		const { calls, fetch } = makeFetch(() => new Response("{}", { status: 200 }));
		const config = makeConfig({
			egress: {
				policy: "enforce",
				failClosed: true,
				probeUrls: ["https://probe.example.test/cdn-cgi/trace"],
				allowed: ["203.0.113.0/24"],
				intervalMs: 3_600_000,
				freshnessMs: 15_000,
			},
		});
		const adapter = createForwardAdapter(config, { clock, fetch, egressProbe: probe });
		// No queued probe result: FakeProbe throws, which the watcher maps to probe_failed.
		await adapter.start();
		const model = staticExposedModels(config)[0]!;
		const refused = await adapter.handle(chatRequest({ model: "gw/gpt-5" }), makeCtx(model));
		expect(refused.status).toBe(503);
		const errorBody = (await refused.json()) as { error: { code: string } };
		expect(errorBody.error.code).toBe("egress_probe_failed");
		expect(calls).toHaveLength(0);
		expect(adapter.status()).toMatchObject({ state: "degraded", lastError: "egress_probe_failed" });
		await adapter.stop();
	});
});
