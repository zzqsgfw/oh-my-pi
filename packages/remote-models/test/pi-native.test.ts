import { afterEach, describe, expect, test } from "bun:test";
import type { Clock, EgressProbe } from "@oh-my-pi/omp-gate/shared/types";
import { parseConfig } from "../src/shared/config";
import type { DiscoverModelsConfig, ExposedModel, RequestContext, UpstreamConfig } from "../src/shared/types";
import { PI_NATIVE_MODELS_PATH, PI_NATIVE_STREAM_PATH } from "../src/shared/models";
import { createForwardAdapter } from "../src/adapters/upstreams/forward";

class FakeClock implements Clock {
	now(): number {
		return 1_700_000_000_000;
	}
	isoNow(): string {
		return new Date(this.now()).toISOString();
	}
	sleep(): Promise<void> {
		return new Promise(() => {});
	}
}

const DISCOVER: DiscoverModelsConfig = {
	source: "discover",
	prefix: "",
	discoveryPath: PI_NATIVE_MODELS_PATH,
};

function makeConfig(overrides: Partial<UpstreamConfig> = {}): UpstreamConfig {
	return {
		id: "gateway",
		type: "forward",
		wire: "pi-native",
		baseUrl: "https://gateway.example.test",
		auth: { type: "bearer", tokenEnv: "OMP_TEST_PI_NATIVE_TOKEN" },
		models: DISCOVER,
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
	};
}

function makeCtx(model: ExposedModel, signal?: AbortSignal): RequestContext {
	return {
		clientId: "client-1",
		route: PI_NATIVE_STREAM_PATH,
		model,
		signal: signal ?? new AbortController().signal,
		startedAt: 0,
	};
}

type FetchHandler = (url: string, init: RequestInit) => Response | Promise<Response>;

function makeFetch(handler: FetchHandler): { calls: Array<{ url: string; init: RequestInit }>; fetch: typeof fetch } {
	const calls: Array<{ url: string; init: RequestInit }> = [];
	const fetchImpl = (async (input: string | URL | Request, init: RequestInit = {}) => {
		const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
		calls.push({ url, init });
		return handler(url, init);
	}) as typeof fetch;
	return { calls, fetch: fetchImpl };
}

function piSpec(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		id: "gpt-6",
		provider: "openai-codex",
		name: "GPT-6",
		input: ["text", "image"],
		contextWindow: 500_000,
		maxTokens: 128_000,
		cost: { input: 1, output: 2, cacheRead: 0.1, cacheWrite: 0.2 },
		thinking: { efforts: ["low", "high"] },
		...overrides,
	};
}

afterEach(() => {
	delete process.env.OMP_TEST_PI_NATIVE_TOKEN;
});

describe("parseConfig: pi-native upstream", () => {
	test("accepts forward pi-native and defaults discovery to /v1/pi/models", () => {
		const config = parseConfig(`
version: 1
server:
  listen: 127.0.0.1:8443
upstreams:
  - id: gateway
    type: forward
    wire: pi-native
    baseUrl: http://127.0.0.1:8787
    auth:
      type: bearer
      tokenEnv: OMP_GATEWAY_TOKEN
    models:
      source: discover
`);
		expect(config.upstreams[0]!.wire).toBe("pi-native");
		if (config.upstreams[0]!.models.source !== "discover") throw new Error("expected discover");
		expect(config.upstreams[0]!.models.discoveryPath).toBe(PI_NATIVE_MODELS_PATH);
	});

	test("rejects pi-native on serve and duplicate pi-native upstreams", () => {
		const serve = `
version: 1
server:
  listen: 127.0.0.1:8443
upstreams:
  - id: gateway
    type: serve
    wire: pi-native
    baseUrl: http://127.0.0.1:8787
    models:
      source: discover
`;
		expect(() => parseConfig(serve)).toThrow(/must be "openai"/);

		const duplicate = `
version: 1
server:
  listen: 127.0.0.1:8443
upstreams:
  - id: one
    type: forward
    wire: pi-native
    baseUrl: http://127.0.0.1:8787
    models:
      source: discover
  - id: two
    type: forward
    wire: pi-native
    baseUrl: http://127.0.0.1:8788
    models:
      source: discover
`;
		expect(() => parseConfig(duplicate)).toThrow(/at most one upstream may use wire "pi-native"/);
	});
});

describe("forward adapter: pi-native catalog", () => {
	test("discovers /v1/pi/models, qualifies provider ids and preserves specs", async () => {
		process.env.OMP_TEST_PI_NATIVE_TOKEN = "pi-secret";
		const { calls, fetch } = makeFetch(
			() =>
				new Response(JSON.stringify({ models: [piSpec()] }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
		);
		const adapter = createForwardAdapter(makeConfig(), { clock: new FakeClock(), fetch });
		await adapter.start();
		try {
			const models = await adapter.refreshModels();
			expect(calls[0]!.url).toBe("https://gateway.example.test/v1/pi/models");
			expect(new Headers(calls[0]!.init.headers).get("authorization")).toBe("Bearer pi-secret");
			expect(models).toHaveLength(1);
			expect(models[0]).toMatchObject({
				id: "openai-codex/gpt-6",
				upstreamId: "openai-codex/gpt-6",
				name: "GPT-6",
				input: ["text", "image"],
				contextWindow: 500_000,
				maxTokens: 128_000,
			});
			expect(models[0]!.piNative).toMatchObject({
				id: "openai-codex/gpt-6",
				provider: "openai-codex",
				thinking: { efforts: ["low", "high"] },
			});
			expect(adapter.status()).toMatchObject({ state: "ready", modelCount: 1 });
		} finally {
			await adapter.stop();
		}
	});

	test("stays ready with an empty catalog after login has not happened yet", async () => {
		process.env.OMP_TEST_PI_NATIVE_TOKEN = "pi-secret";
		const { fetch } = makeFetch(
			() => new Response(JSON.stringify({ models: [] }), { status: 200, headers: { "content-type": "application/json" } }),
		);
		const adapter = createForwardAdapter(makeConfig(), { clock: new FakeClock(), fetch });
		await adapter.start();
		try {
			expect(await adapter.refreshModels()).toEqual([]);
			expect(adapter.status()).toMatchObject({ state: "ready", healthy: true, modelCount: 0 });
		} finally {
			await adapter.stop();
		}
	});
});

describe("forward adapter: pi-native stream", () => {
	test("rewrites modelId to the resolved gateway id and streams SSE", async () => {
		process.env.OMP_TEST_PI_NATIVE_TOKEN = "pi-secret";
		const encoder = new TextEncoder();
		const { calls, fetch } = makeFetch(() => {
			const stream = new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(encoder.encode("event: delta\ndata: {}\n\n"));
					controller.close();
				},
			});
			return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
		});
		const adapter = createForwardAdapter(makeConfig(), { clock: new FakeClock(), fetch });
		const model: ExposedModel = {
			id: "openai-codex/gpt-6",
			upstreamId: "openai-codex/gpt-6",
			upstream: "gateway",
			upstreamType: "forward",
			name: "GPT-6",
			input: ["text"],
			ownedBy: "gateway",
			created: 0,
		};
		const request = new Request(`http://edge.local${PI_NATIVE_STREAM_PATH}`, {
			method: "POST",
			headers: { "content-type": "application/json", authorization: "Bearer client-token" },
			body: JSON.stringify({ modelId: "client-supplied", context: { messages: [] }, options: {}, stream: true }),
		});
		const response = await adapter.handle(request, makeCtx(model));
		expect(response.status).toBe(200);
		expect(await response.text()).toContain("event: delta");
		expect(calls[0]!.url).toBe("https://gateway.example.test/v1/pi/stream");
		const headers = new Headers(calls[0]!.init.headers);
		expect(headers.get("authorization")).toBe("Bearer pi-secret");
		const body = JSON.parse(String(calls[0]!.init.body));
		expect(body.modelId).toBe("openai-codex/gpt-6");
		expect(body.context).toEqual({ messages: [] });
	});

	test("rejects the OpenAI chat route without calling upstream", async () => {
		process.env.OMP_TEST_PI_NATIVE_TOKEN = "pi-secret";
		const { calls, fetch } = makeFetch(() => new Response("unexpected"));
		const adapter = createForwardAdapter(makeConfig(), { clock: new FakeClock(), fetch });
		const model: ExposedModel = {
			id: "openai-codex/gpt-6",
			upstreamId: "openai-codex/gpt-6",
			upstream: "gateway",
			upstreamType: "forward",
			name: "GPT-6",
			input: ["text"],
			ownedBy: "gateway",
			created: 0,
		};
		const response = await adapter.handle(
			new Request("http://edge.local/v1/chat/completions", {
				method: "POST",
				body: JSON.stringify({ model: "x" }),
			}),
			makeCtx(model),
		);
		expect(response.status).toBe(404);
		expect(calls).toHaveLength(0);
	});
});
