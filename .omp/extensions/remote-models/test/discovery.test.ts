import { describe, expect, test } from "bun:test";
import {
	DEFAULT_CONTEXT_WINDOW,
	DEFAULT_MAX_TOKENS,
	ModelDiscovery,
	fetchGeminiModelCatalog,
	geminiModelsUrlFor,
	modelsUrlFor,
	normalizeGeminiModelEntry,
	normalizeModelEntry,
	parseGeminiModelList,
	parseModelList,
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

describe("modelsUrlFor", () => {
	test("appends /v1/models when the base has no /v1", () => {
		expect(modelsUrlFor("https://gateway.example")).toBe("https://gateway.example/v1/models");
		expect(modelsUrlFor("https://gateway.example/openai")).toBe("https://gateway.example/openai/v1/models");
	});

	test("does not duplicate an existing /v1", () => {
		expect(modelsUrlFor("https://gateway.example/v1")).toBe("https://gateway.example/v1/models");
		expect(modelsUrlFor("https://gateway.example/v1/")).toBe("https://gateway.example/v1/models");
		expect(modelsUrlFor("https://gateway.example/api/v1")).toBe("https://gateway.example/api/v1/models");
	});
});

describe("normalizeModelEntry", () => {
	test("uses conservative defaults without metadata", () => {
		const model = normalizeModelEntry({ id: "plain-model", object: "model" });
		expect(model).toEqual({
			id: "plain-model",
			name: "plain-model",
			input: ["text"],
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			contextWindow: DEFAULT_CONTEXT_WINDOW,
			maxTokens: DEFAULT_MAX_TOKENS,
		});
	});

	test("reads top-level omp metadata", () => {
		const model = normalizeModelEntry({
			id: "rich-model",
			name: "Rich Model",
			contextWindow: 200_000,
			maxTokens: 64_000,
			reasoning: true,
			input: ["text", "image"],
			cost: { input: 3, output: 15, cacheRead: 0.3, cacheWrite: 3.75 },
		});
		expect(model).toEqual({
			id: "rich-model",
			name: "Rich Model",
			reasoning: true,
			input: ["text", "image"],
			cost: { input: 3, output: 15, cacheRead: 0.3, cacheWrite: 3.75 },
			contextWindow: 200_000,
			maxTokens: 64_000,
		});
	});

	test("reads metadata nested under omp, with snake_case tolerance", () => {
		const model = normalizeModelEntry({
			id: "nested-model",
			omp: {
				contextWindow: 100_000,
				max_tokens: 8_000,
				supports_reasoning: false,
				input: ["text"],
				cost: { input: 1, output: 2, cache_read: 0.1, cache_write: 0.2 },
			},
		});
		expect(model).toEqual({
			id: "nested-model",
			name: "nested-model",
			reasoning: false,
			input: ["text"],
			cost: { input: 1, output: 2, cacheRead: 0.1, cacheWrite: 0.2 },
			contextWindow: 100_000,
			maxTokens: 8_000,
		});
	});

	test("caps the default maxTokens at a smaller context window", () => {
		const model = normalizeModelEntry({ id: "small", contextWindow: 8_000 });
		expect(model?.contextWindow).toBe(8_000);
		expect(model?.maxTokens).toBe(8_000);
	});

	test("rejects entries without a usable id", () => {
		expect(normalizeModelEntry({})).toBeUndefined();
		expect(normalizeModelEntry({ id: "   " })).toBeUndefined();
		expect(normalizeModelEntry("model")).toBeUndefined();
	});
});

describe("parseModelList", () => {
	test("parses an OpenAI list and drops duplicates and invalid rows", () => {
		const models = parseModelList({
			object: "list",
			data: [{ id: "a" }, { id: "a" }, { id: "b", contextWindow: 64_000 }, { object: "model" }],
		});
		expect(models?.map(model => model.id)).toEqual(["a", "b"]);
		expect(models?.[1]!.contextWindow).toBe(64_000);
	});

	test("returns undefined for a non-list shape", () => {
		expect(parseModelList(undefined)).toBeUndefined();
		expect(parseModelList({})).toBeUndefined();
		expect(parseModelList({ data: "nope" })).toBeUndefined();
		expect(parseModelList([])).toBeUndefined();
	});

	test("accepts an empty roster", () => {
		expect(parseModelList({ data: [] })).toEqual([]);
	});
});

describe("ModelDiscovery", () => {
	test("fetches, parses, sends the bearer token and caches for the TTL", async () => {
		let clock = 1_000;
		const calls: Array<{ url: string; headers: Record<string, string> }> = [];
		const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> });
			return new Response(JSON.stringify({ data: [{ id: "one" }, { id: "two" }] }), {
				status: 200,
				headers: { "content-type": "application/json" },
			});
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, now: () => clock });

		const first = await discovery.fetch({ baseUrl: "https://gateway.example/v1", apiKey: "test-token" });
		expect(first.error).toBeUndefined();
		expect(first.fromCache).toBe(false);
		expect(first.models.map(model => model.id)).toEqual(["one", "two"]);
		expect(calls).toHaveLength(1);
		expect(calls[0]!.url).toBe("https://gateway.example/v1/models");
		expect(calls[0]!.headers.authorization).toBe("Bearer test-token");

		const cached = await discovery.fetch({ baseUrl: "https://gateway.example/v1", apiKey: "other-token" });
		expect(cached.fromCache).toBe(true);
		expect(calls).toHaveLength(1);

		clock += 10 * 60_000;
		const refreshed = await discovery.fetch({ baseUrl: "https://gateway.example/v1", apiKey: "test-token" });
		expect(refreshed.fromCache).toBe(false);
		expect(calls).toHaveLength(2);
	});

	test("omits authorization when no token is available", async () => {
		let seen: Record<string, string> | undefined;
		const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
			seen = (init?.headers ?? {}) as Record<string, string>;
			return new Response(JSON.stringify({ data: [] }), { status: 200 });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });
		await discovery.fetch({ baseUrl: "https://gateway.example/v1" });
		expect(seen?.authorization).toBeUndefined();
	});

	test("returns cached models on a transport failure and never throws", async () => {
		let mode: "ok" | "down" = "ok";
		const fetchImpl = (async () => {
			if (mode === "ok") {
				return new Response(JSON.stringify({ data: [{ id: "cached-model" }] }), { status: 200 });
			}
			const error = new TypeError("fetch failed");
			(error as { cause?: unknown }).cause = { code: "ECONNREFUSED" };
			throw error;
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });

		const ok = await discovery.fetch({ baseUrl: "https://gateway.example/v1", apiKey: "test-token" });
		expect(ok.models.map(model => model.id)).toEqual(["cached-model"]);

		mode = "down";
		const failed = await discovery.fetch({
			baseUrl: "https://gateway.example/v1",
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
		const http = await discovery.fetch({ baseUrl: "https://gateway.example/v1" });
		expect(http.error).toBe("HTTP 503");
		expect(http.models).toEqual([]);

		const badBody = (async () => new Response("{oops", { status: 200 })) as unknown as typeof fetch;
		const discoveryBad = new ModelDiscovery({ fetchImpl: badBody });
		const invalid = await discoveryBad.fetch({ baseUrl: "https://gateway.example/v1" });
		expect(invalid.error).toBe("response is not JSON");
		expect(invalid.models).toEqual([]);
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
			return new Response(JSON.stringify({ data: [{ id: "shared" }] }), { status: 200 });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });

		const a = discovery.fetch({ baseUrl: "https://gateway.example/v1" });
		const b = discovery.fetch({ baseUrl: "https://gateway.example/v1" });
		resolveFetch?.();
		const [first, second] = await Promise.all([a, b]);
		expect(calls).toBe(1);
		expect(first.models.map(model => model.id)).toEqual(["shared"]);
		expect(second.models.map(model => model.id)).toEqual(["shared"]);
	});
});

describe("geminiModelsUrlFor", () => {
	test("appends /models to a /v1beta base", () => {
		expect(geminiModelsUrlFor("https://gemini.example/v1beta")).toBe("https://gemini.example/v1beta/models");
		expect(geminiModelsUrlFor("https://gemini.example/v1beta/")).toBe("https://gemini.example/v1beta/models");
		expect(geminiModelsUrlFor("https://gemini.example/gw/v1beta")).toBe("https://gemini.example/gw/v1beta/models");
	});

	test("adds the /v1beta segment when missing", () => {
		expect(geminiModelsUrlFor("https://gemini.example")).toBe("https://gemini.example/v1beta/models");
		expect(geminiModelsUrlFor("https://gemini.example/gw")).toBe("https://gemini.example/gw/v1beta/models");
	});
});

describe("normalizeGeminiModelEntry", () => {
	test("strips the models/ prefix and maps Gemini token limits", () => {
		const model = normalizeGeminiModelEntry({
			name: "models/gemini-test",
			displayName: "Gemini Test",
			description: "not copied",
			inputTokenLimit: 1_000_000,
			outputTokenLimit: 8_192,
			supportedGenerationMethods: ["generateContent", "countTokens"],
		});
		expect(model).toEqual({
			id: "gemini-test",
			name: "Gemini Test",
			input: ["text"],
			cost: zeroCost(),
			contextWindow: 1_000_000,
			maxTokens: 8_192,
		});
		expect(JSON.stringify(model)).not.toContain("not copied");
	});

	test("caps the default maxTokens at a smaller context window", () => {
		const model = normalizeGeminiModelEntry({ name: "models/gemini-small", inputTokenLimit: 4_000 });
		expect(model?.contextWindow).toBe(4_000);
		expect(model?.maxTokens).toBe(4_000);
	});

	test("drops embedding-only entries", () => {
		expect(
			normalizeGeminiModelEntry({ name: "models/embed", supportedGenerationMethods: ["embedContent"] }),
		).toBeUndefined();
	});

	test("accepts omp metadata and rejects entries without an id", () => {
		const model = normalizeGeminiModelEntry({
			name: "models/gemini-reasoner",
			omp: { reasoning: true, input: ["text", "image"], maxTokens: 2_048, name: "Reasoner" },
		});
		expect(model).toEqual({
			id: "gemini-reasoner",
			name: "Reasoner",
			reasoning: true,
			input: ["text", "image"],
			cost: zeroCost(),
			contextWindow: DEFAULT_CONTEXT_WINDOW,
			maxTokens: 2_048,
		});
		expect(normalizeGeminiModelEntry({})).toBeUndefined();
		expect(normalizeGeminiModelEntry({ name: "models/" })).toBeUndefined();
		expect(normalizeGeminiModelEntry("gemini")).toBeUndefined();
	});
});

describe("parseGeminiModelList", () => {
	test("parses the models envelope and drops duplicates and invalid rows", () => {
		const models = parseGeminiModelList({
			models: [
				{ name: "models/gemini-a", supportedGenerationMethods: ["generateContent"] },
				{ name: "models/gemini-a", supportedGenerationMethods: ["generateContent"] },
				{ name: "models/gemini-b", inputTokenLimit: 64_000 },
				{ name: "models/embed", supportedGenerationMethods: ["embedContent"] },
				{ object: "model" },
			],
		});
		expect(models?.map(model => model.id)).toEqual(["gemini-a", "gemini-b"]);
		expect(models?.[1]!.contextWindow).toBe(64_000);
	});

	test("returns undefined for a non-Gemini shape", () => {
		expect(parseGeminiModelList(undefined)).toBeUndefined();
		expect(parseGeminiModelList({})).toBeUndefined();
		expect(parseGeminiModelList({ data: [] })).toBeUndefined();
		expect(parseGeminiModelList({ models: "nope" })).toBeUndefined();
	});

	test("accepts an empty roster", () => {
		expect(parseGeminiModelList({ models: [] })).toEqual([]);
	});
});

describe("ModelDiscovery (gemini flavor)", () => {
	test("fetches /v1beta/models with x-goog-api-key and caches the roster", async () => {
		const calls: Array<{ url: string; headers: Record<string, string> }> = [];
		const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> });
			return new Response(
				JSON.stringify({
					models: [
						{ name: "models/gemini-one", supportedGenerationMethods: ["generateContent"] },
						{ name: "models/gemini-two", supportedGenerationMethods: ["streamGenerateContent"] },
					],
				}),
				{ status: 200, headers: { "content-type": "application/json" } },
			);
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, flavor: "gemini" });

		const first = await discovery.fetch({
			baseUrl: "https://gemini.example/v1beta",
			apiKey: "test-key",
			cacheKey: "gemini-cache",
		});
		expect(first.error).toBeUndefined();
		expect(first.models.map(model => model.id)).toEqual(["gemini-one", "gemini-two"]);
		expect(calls).toHaveLength(1);
		expect(calls[0]!.url).toBe("https://gemini.example/v1beta/models");
		expect(calls[0]!.headers["x-goog-api-key"]).toBe("test-key");
		expect(calls[0]!.headers.authorization).toBeUndefined();

		const cached = await discovery.fetch({
			baseUrl: "https://gemini.example/v1beta",
			apiKey: "other-key",
			cacheKey: "gemini-cache",
		});
		expect(cached.fromCache).toBe(true);
		expect(calls).toHaveLength(1);
	});

	test("returns cached models on failure and an empty list without a cache", async () => {
		let mode: "ok" | "down" = "ok";
		const fetchImpl = (async () => {
			if (mode === "ok") {
				return new Response(JSON.stringify({ models: [{ name: "models/cached-gemini" }] }), { status: 200 });
			}
			const error = new TypeError("fetch failed");
			(error as { cause?: unknown }).cause = { code: "ECONNREFUSED" };
			throw error;
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, flavor: "gemini" });

		const ok = await discovery.fetch({ baseUrl: "https://gemini.example/v1beta", cacheKey: "k" });
		expect(ok.models.map(model => model.id)).toEqual(["cached-gemini"]);

		mode = "down";
		const failed = await discovery.fetch({ baseUrl: "https://gemini.example/v1beta", cacheKey: "k", force: true });
		expect(failed.error).toBe("unreachable (ECONNREFUSED)");
		expect(failed.fromCache).toBe(true);
		expect(failed.models.map(model => model.id)).toEqual(["cached-gemini"]);

		const fresh = new ModelDiscovery({ fetchImpl, flavor: "gemini" });
		const empty = await fresh.fetch({ baseUrl: "https://gemini.example/v1beta", cacheKey: "fresh" });
		expect(empty.error).toBe("unreachable (ECONNREFUSED)");
		expect(empty.models).toEqual([]);
	});
});

describe("fetchGeminiModelCatalog", () => {
	const staticModels = (ids: string[]) =>
		ids.map(id => ({
			id,
			name: id,
			input: ["text"] as ("text" | "image")[],
			cost: zeroCost(),
			contextWindow: 1_000,
			maxTokens: 100,
		}));

	test("falls back to the static roster when discovery fails without a cache", async () => {
		const fetchImpl = (async () => {
			throw new TypeError("fetch failed");
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, flavor: "gemini" });
		const fallback = staticModels(["gemini-static"]);
		const models = await fetchGeminiModelCatalog({
			discovery,
			baseUrl: "https://gemini.example/v1beta",
			cacheKey: "k",
			fallback,
		});
		expect(models).toEqual(fallback);
	});

	test("prefers discovered models over the static fallback", async () => {
		const fetchImpl = (async () =>
			new Response(JSON.stringify({ models: [{ name: "models/gemini-live" }] }), {
				status: 200,
			})) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, flavor: "gemini" });
		const models = await fetchGeminiModelCatalog({
			discovery,
			baseUrl: "https://gemini.example/v1beta",
			cacheKey: "k",
			fallback: staticModels(["gemini-static"]),
		});
		expect(models.map(model => model.id)).toEqual(["gemini-live"]);
	});

	test("returns cached models after a later failure", async () => {
		let mode: "ok" | "down" = "ok";
		const fetchImpl = (async () => {
			if (mode === "ok") {
				return new Response(JSON.stringify({ models: [{ name: "models/gemini-cached" }] }), { status: 200 });
			}
			throw new TypeError("fetch failed");
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl, flavor: "gemini" });
		const first = await fetchGeminiModelCatalog({
			discovery,
			baseUrl: "https://gemini.example/v1beta",
			cacheKey: "k",
			fallback: staticModels(["gemini-static"]),
		});
		expect(first.map(model => model.id)).toEqual(["gemini-cached"]);

		mode = "down";
		const second = await fetchGeminiModelCatalog({
			discovery,
			baseUrl: "https://gemini.example/v1beta",
			cacheKey: "k",
			fallback: staticModels(["gemini-static"]),
			force: true,
		});
		expect(second.map(model => model.id)).toEqual(["gemini-cached"]);
	});
});

describe("pi-native discovery", () => {
	test("builds /v1/pi/models without duplicating /v1", () => {
		const { piNativeModelsUrlFor } = require("../src/discovery") as typeof import("../src/discovery");
		expect(piNativeModelsUrlFor("https://relay.example")).toBe("https://relay.example/v1/pi/models");
		expect(piNativeModelsUrlFor("https://relay.example/v1")).toBe("https://relay.example/v1/pi/models");
	});

	test("parses gateway specs into provider-qualified models and preserves thinking/api", () => {
		const { parsePiNativeModelList } = require("../src/discovery") as typeof import("../src/discovery");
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
				{ id: "gpt-6", provider: "openai-codex" },
				{ id: "openai-codex/already", provider: "openai-codex" },
			],
		});
		expect(models?.map(model => model.id)).toEqual(["openai-codex/gpt-6", "openai-codex/already"]);
		expect(models?.[0]).toMatchObject({
			name: "GPT-6",
			contextWindow: 500_000,
			maxTokens: 128_000,
			thinking: { efforts: ["low", "high"] },
		});
		expect(models?.[0]?.input).toEqual(["text", "image"]);
	});

	test("fetches the pi-native envelope with bearer auth", async () => {
		const { ModelDiscovery } = require("../src/discovery") as typeof import("../src/discovery");
		const calls: Array<{ url: string; headers: Record<string, string> }> = [];
		const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> });
			return Response.json({ models: [{ id: "gpt-6", provider: "openai-codex" }] });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ flavor: "pi-native", fetchImpl });
		const result = await discovery.fetch({ baseUrl: "https://relay.example", apiKey: "edge-token" });
		expect(result.error).toBeUndefined();
		expect(result.models.map(model => model.id)).toEqual(["openai-codex/gpt-6"]);
		expect(calls[0]!.url).toBe("https://relay.example/v1/pi/models");
		expect(calls[0]!.headers.authorization).toBe("Bearer edge-token");
	});
});
