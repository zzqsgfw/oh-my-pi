import { describe, expect, test } from "bun:test";
import {
	DEFAULT_CONTEXT_WINDOW,
	DEFAULT_MAX_TOKENS,
	ModelDiscovery,
	parsePiNativeModelList,
	piNativeModelsUrlFor,
	resolveDiscoveryKey,
	zeroCost,
} from "../src/discovery";

describe("resolveDiscoveryKey", () => {
	test("prefers an explicit resolved key", () => {
		expect(resolveDiscoveryKey("explicit-token", "REMOTE_TOKEN", { REMOTE_TOKEN: "env-token" })).toBe(
			"explicit-token",
		);
	});

	test("treats the env-var name passthrough as missing", () => {
		expect(resolveDiscoveryKey("REMOTE_TOKEN", "REMOTE_TOKEN", { REMOTE_TOKEN: "env-token" })).toBe("env-token");
		expect(resolveDiscoveryKey("REMOTE_TOKEN", "REMOTE_TOKEN", {})).toBeUndefined();
	});

	test("falls back to the environment", () => {
		expect(resolveDiscoveryKey(undefined, "REMOTE_TOKEN", { REMOTE_TOKEN: "env-token" })).toBe("env-token");
		expect(resolveDiscoveryKey(undefined, "REMOTE_TOKEN", {})).toBeUndefined();
	});
});

describe("piNativeModelsUrlFor", () => {
	test("appends /v1/pi/models after the relay base path", () => {
		expect(piNativeModelsUrlFor("https://relay.example")).toBe("https://relay.example/v1/pi/models");
		expect(piNativeModelsUrlFor("https://relay.example/")).toBe("https://relay.example/v1/pi/models");
		expect(piNativeModelsUrlFor("https://relay.example/gw")).toBe("https://relay.example/gw/v1/pi/models");
		expect(piNativeModelsUrlFor("https://relay.example/gw/")).toBe("https://relay.example/gw/v1/pi/models");
	});
});

describe("parsePiNativeModelList", () => {
	test("qualifies ids with the gateway provider and dedupes", () => {
		const models = parsePiNativeModelList({
			models: [
				{ id: "gpt-6", provider: "openai-codex" },
				{ id: "gpt-6", provider: "openai-codex" },
				{ id: "openai-codex/already", provider: "openai-codex" },
				{ id: "plain" },
				{ provider: "no-id" },
			],
		});
		expect(models?.map(model => model.id)).toEqual(["openai-codex/gpt-6", "openai-codex/already", "plain"]);
	});

	test("reads metadata, thinking and api kind", () => {
		const models = parsePiNativeModelList({
			models: [
				{
					id: "gpt-6",
					provider: "openai-codex",
					name: "GPT-6",
					input: ["text", "image"],
					contextWindow: 500_000,
					maxTokens: 128_000,
					api: "openai-codex-responses",
					thinking: { efforts: ["low", "high"] },
					cost: { input: 1, output: 2, cacheRead: 0.1, cacheWrite: 0.2 },
				},
			],
		});
		expect(models?.[0]).toMatchObject({
			id: "openai-codex/gpt-6",
			name: "GPT-6",
			contextWindow: 500_000,
			maxTokens: 128_000,
			thinking: { efforts: ["low", "high"] },
			input: ["text", "image"],
			cost: { input: 1, output: 2, cacheRead: 0.1, cacheWrite: 0.2 },
		});
	});

	test("uses conservative defaults and caps maxTokens at the context window", () => {
		const plain = parsePiNativeModelList({ models: [{ id: "plain" }] })?.[0];
		expect(plain).toEqual({
			id: "plain",
			name: "plain",
			input: ["text"],
			cost: zeroCost(),
			contextWindow: DEFAULT_CONTEXT_WINDOW,
			maxTokens: DEFAULT_MAX_TOKENS,
		});
		const small = parsePiNativeModelList({ models: [{ id: "small", contextWindow: 8_000 }] })?.[0];
		expect(small?.contextWindow).toBe(8_000);
		expect(small?.maxTokens).toBe(8_000);
	});

	test("returns undefined for a non-list shape and accepts an empty roster", () => {
		expect(parsePiNativeModelList(undefined)).toBeUndefined();
		expect(parsePiNativeModelList({})).toBeUndefined();
		expect(parsePiNativeModelList({ models: "nope" })).toBeUndefined();
		expect(parsePiNativeModelList([])).toBeUndefined();
		expect(parsePiNativeModelList({ models: [] })).toEqual([]);
	});
});

describe("ModelDiscovery", () => {
	test("fetches /v1/pi/models with bearer auth and caches for the TTL", async () => {
		let clock = 1_000;
		const calls: Array<{ url: string; headers: Record<string, string> }> = [];
		const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> });
			return new Response(
				JSON.stringify({ models: [{ id: "gpt-6", provider: "openai-codex" }, { id: "plain" }] }),
				{ status: 200, headers: { "content-type": "application/json" } },
			);
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, now: () => clock });

		const first = await discovery.fetch({ baseUrl: "https://relay.example", apiKey: "test-token" });
		expect(first.error).toBeUndefined();
		expect(first.fromCache).toBe(false);
		expect(first.models.map(model => model.id)).toEqual(["openai-codex/gpt-6", "plain"]);
		expect(calls).toHaveLength(1);
		expect(calls[0]!.url).toBe("https://relay.example/v1/pi/models");
		expect(calls[0]!.headers.authorization).toBe("Bearer test-token");

		const cached = await discovery.fetch({ baseUrl: "https://relay.example", apiKey: "other-token" });
		expect(cached.fromCache).toBe(true);
		expect(calls).toHaveLength(1);

		clock += 10 * 60_000;
		const refreshed = await discovery.fetch({ baseUrl: "https://relay.example", apiKey: "test-token" });
		expect(refreshed.fromCache).toBe(false);
		expect(calls).toHaveLength(2);
	});

	test("omits authorization when no token is available", async () => {
		let seen: Record<string, string> | undefined;
		const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
			seen = (init?.headers ?? {}) as Record<string, string>;
			return new Response(JSON.stringify({ models: [] }), { status: 200 });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });
		await discovery.fetch({ baseUrl: "https://relay.example" });
		expect(seen?.authorization).toBeUndefined();
	});

	test("returns cached models on a transport failure and never throws", async () => {
		let mode: "ok" | "down" = "ok";
		const fetchImpl = (async () => {
			if (mode === "ok") {
				return new Response(JSON.stringify({ models: [{ id: "cached-model" }] }), { status: 200 });
			}
			const error = new TypeError("fetch failed");
			(error as { cause?: unknown }).cause = { code: "ECONNREFUSED" };
			throw error;
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });

		const ok = await discovery.fetch({ baseUrl: "https://relay.example", apiKey: "test-token" });
		expect(ok.models.map(model => model.id)).toEqual(["cached-model"]);

		mode = "down";
		const failed = await discovery.fetch({
			baseUrl: "https://relay.example",
			apiKey: "test-token",
			force: true,
		});
		expect(failed.error).toBe("unreachable (ECONNREFUSED)");
		expect(failed.fromCache).toBe(true);
		expect(failed.models.map(model => model.id)).toEqual(["cached-model"]);
		expect(JSON.stringify(failed)).not.toContain("test-token");
	});

	test("returns an empty list without a cache on HTTP errors and bad bodies", async () => {
		const failing = (async () => new Response("nope", { status: 503 })) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl: failing });
		const http = await discovery.fetch({ baseUrl: "https://relay.example" });
		expect(http.error).toBe("HTTP 503");
		expect(http.models).toEqual([]);

		const badBody = (async () => new Response("{oops", { status: 200 })) as unknown as typeof fetch;
		const discoveryBad = new ModelDiscovery({ fetchImpl: badBody });
		const invalid = await discoveryBad.fetch({ baseUrl: "https://relay.example" });
		expect(invalid.error).toBe("response is not JSON");
		expect(invalid.models).toEqual([]);

		const wrongShape = (async () => new Response(JSON.stringify({ data: [] }), { status: 200 })) as unknown as typeof fetch;
		const discoveryWrong = new ModelDiscovery({ fetchImpl: wrongShape });
		const shape = await discoveryWrong.fetch({ baseUrl: "https://relay.example" });
		expect(shape.error).toBe("response has no model list");
		expect(shape.models).toEqual([]);
	});

	test("shares an in-flight request between callers", async () => {
		let calls = 0;
		let resolveFetch: (() => void) | undefined;
		const gate = new Promise<void>(resolve => {
			resolveFetch = resolve;
		});
		const fetchImpl = (async () => {
			calls++;
			await gate;
			return new Response(JSON.stringify({ models: [{ id: "shared" }] }), { status: 200 });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });

		const a = discovery.fetch({ baseUrl: "https://relay.example" });
		const b = discovery.fetch({ baseUrl: "https://relay.example" });
		resolveFetch?.();
		const [first, second] = await Promise.all([a, b]);
		expect(calls).toBe(1);
		expect(first.models.map(model => model.id)).toEqual(["shared"]);
		expect(second.models.map(model => model.id)).toEqual(["shared"]);
	});
});
