/**
 * Gemini passthrough adapter tests: route matching, query whitelist, upstream
 * credential injection/stripping, byte-exact body forwarding, SSE streaming,
 * static fallback, and per-request egress gating.
 *
 * `fetch` is injected; no network traffic is generated.
 */

import { describe, expect, test } from "bun:test";
import type { Clock, EgressProbe, EgressProbeRequest, EgressProbeResult } from "@oh-my-pi/omp-gate/shared/types";
import { matchGeminiRoute, validateGeminiQuery } from "../src/shared/models";
import type { ExposedModel, RequestContext, UpstreamConfig, UpstreamEgressConfig } from "../src/shared/types";
import { createAdapter } from "../src/upstreams/registry";
import { createGeminiAdapter, joinGeminiUrl } from "../src/upstreams/gemini";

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

function geminiConfig(overrides: Partial<UpstreamConfig> = {}): UpstreamConfig {
	return {
		id: "gemini",
		type: "forward",
		wire: "gemini",
		baseUrl: "https://generativelanguage.example.test/v1beta",
		auth: { type: "none" },
		models: {
			source: "static",
			prefix: "",
			entries: [{ id: "gemini-2.5-pro", name: "Gemini 2.5 Pro", contextWindow: 1_048_576, maxTokens: 65_536 }],
		},
		egress: { ...CLOSED_EGRESS },
		lifecycle: { type: "none" },
		ingress: { anthropicMessages: false },
		...overrides,
	};
}

function geminiCtx(modelId = "gemini-2.5-pro", options: { maxBodyBytes?: number; signal?: AbortSignal } = {}): RequestContext {
	const model: ExposedModel = {
		id: modelId,
		upstreamId: modelId,
		upstream: "gemini",
		upstreamType: "forward",
		name: modelId,
		input: ["text"],
		ownedBy: "gemini",
		created: 0,
	};
	const ctx: RequestContext = {
		clientId: "client-1",
		route: "/v1beta/models",
		model,
		signal: options.signal ?? new AbortController().signal,
		startedAt: 0,
	};
	if (options.maxBodyBytes !== undefined) ctx.maxBodyBytes = options.maxBodyBytes;
	return ctx;
}

function generateRequest(body: string, path = "/v1beta/models/gemini-2.5-pro:generateContent"): Request {
	return new Request(`https://edge.example.test${path}`, {
		method: "POST",
		headers: { "content-type": "application/json", authorization: "Bearer client-edge-token" },
		body,
	});
}

/* ------------------------------------------------------------------------- */
/* Route helpers                                                              */
/* ------------------------------------------------------------------------- */

describe("matchGeminiRoute", () => {
	test("accepts exactly the four passthrough routes", () => {
		expect(matchGeminiRoute("/v1beta/models")).toEqual({ kind: "listModels" });
		expect(matchGeminiRoute("/v1beta/models/gemini-2.5-pro")).toEqual({
			kind: "getModel",
			model: "gemini-2.5-pro",
		});
		expect(matchGeminiRoute("/v1beta/models/gemini-2.5-pro:generateContent")).toEqual({
			kind: "generateContent",
			model: "gemini-2.5-pro",
		});
		expect(matchGeminiRoute("/v1beta/models/gemini-2.5-pro:streamGenerateContent")).toEqual({
			kind: "streamGenerateContent",
			model: "gemini-2.5-pro",
		});
	});

	test("rejects slashes, colons, traversal, and unknown actions after decoding", () => {
		for (const pathname of [
			"/v1beta/models/a/b",
			"/v1beta/models/a%2Fb",
			"/v1beta/models/..",
			"/v1beta/models/%2e%2e",
			"/v1beta/models/.%2e",
			"/v1beta/models/gemini%3A2.5-pro",
			"/v1beta/models/gemini-2.5-pro:generateContentExtra",
			"/v1beta/models/gemini-2.5-pro:",
			"/v1beta/models/",
			"/v1beta/model",
			"/v1beta/models/%",
		]) {
			expect(matchGeminiRoute(pathname)).toBeNull();
		}
	});

	test("allows dots inside model ids but not a bare dot or double dot", () => {
		expect(matchGeminiRoute("/v1beta/models/gemini-2.5-pro")).not.toBeNull();
		expect(matchGeminiRoute("/v1beta/models/gemini..pro")).toBeNull();
		expect(matchGeminiRoute("/v1beta/models/.")).toBeNull();
	});
});

describe("validateGeminiQuery", () => {
	test("permits only alt=sse", () => {
		expect(validateGeminiQuery("")).toEqual({ ok: true, search: "" });
		expect(validateGeminiQuery("?")).toEqual({ ok: true, search: "" });
		expect(validateGeminiQuery("?alt=sse")).toEqual({ ok: true, search: "?alt=sse" });
	});

	test("rejects key and every other parameter", () => {
		for (const query of ["?key=abc", "?alt=json", "?alt=sse&key=abc", "?alt=sse&alt=sse", "?x=1", "?alt=sse%26key=x"]) {
			expect(validateGeminiQuery(query)).toEqual({ ok: false, reason: "forbidden_query" });
		}
	});
});

describe("registry selection", () => {
	test("picks the Gemini adapter for wire gemini and keeps forward for openai", () => {
		const gemini = createAdapter(geminiConfig());
		expect(gemini.id).toBe("gemini");
		expect(gemini.type).toBe("forward");

		const openai = createAdapter(geminiConfig({ wire: "openai" }));
		expect(openai.id).toBe("gemini");
		expect(openai.type).toBe("forward");
	});
});

describe("joinGeminiUrl", () => {
	test("does not duplicate a /v1beta base path", () => {
		expect(joinGeminiUrl("https://generativelanguage.example.test", "/v1beta/models", "")).toBe(
			"https://generativelanguage.example.test/v1beta/models",
		);
		expect(joinGeminiUrl("https://generativelanguage.example.test/v1beta", "/v1beta/models", "")).toBe(
			"https://generativelanguage.example.test/v1beta/models",
		);
		expect(joinGeminiUrl("https://gateway.example.test/api", "/v1beta/models", "?alt=sse")).toBe(
			"https://gateway.example.test/api/v1beta/models?alt=sse",
		);
	});
});

/* ------------------------------------------------------------------------- */
/* Adapter: proxy behavior                                                    */
/* ------------------------------------------------------------------------- */

describe("Gemini adapter: passthrough", () => {
	test("forwards the request body byte-for-byte without JSON handling", async () => {
		const body = JSON.stringify({
			contents: [{ role: "user", parts: [{ text: "hello" }] }],
			tools: [{ functionDeclarations: [{ name: "lookup", parameters: { type: "object" } }] }],
			generationConfig: { thinkingConfig: { includeThoughts: true } },
		});
		let sentBody = "";
		const { calls, fetch } = makeFetch(async (_url, init) => {
			sentBody = await new Response(init.body as ReadableStream<Uint8Array>).text();
			return Response.json({ candidates: [{ content: { parts: [{ text: "hi", thoughtSignature: "sig-1" }] } }] });
		});
		const config = geminiConfig();
		const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
		await adapter.start();

		const response = await adapter.handle(generateRequest(body), geminiCtx());
		expect(response.status).toBe(200);
		expect(sentBody).toBe(body);

		const payload = (await response.json()) as any;
		expect(payload.candidates[0].content.parts[0].thoughtSignature).toBe("sig-1");
		expect(calls[0]!.url).toBe(
			"https://generativelanguage.example.test/v1beta/models/gemini-2.5-pro:generateContent",
		);
		await adapter.stop();
	});

	test("strips client credentials and injects the upstream key", async () => {
		process.env.OMP_TEST_GEMINI_KEY = "real-gemini-key";
		try {
			const { calls, fetch } = makeFetch(() => Response.json({ ok: true }));
			const config = geminiConfig({
				auth: { type: "inject", tokenEnv: "OMP_TEST_GEMINI_KEY", header: "x-goog-api-key" },
			});
			const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
			await adapter.start();

			const request = new Request(
				"https://edge.example.test/v1beta/models/gemini-2.5-pro:generateContent?alt=sse",
				{
					method: "POST",
					headers: {
						"content-type": "application/json",
						authorization: "Bearer client-edge-token",
						"x-goog-api-key": "client-gemini-key",
						"x-api-key": "client-other-key",
						cookie: "session=secret",
						"x-keep": "yes",
					},
					body: "{}",
				},
			);
			const response = await adapter.handle(request, geminiCtx());
			expect(response.status).toBe(200);

			const sent = new Headers(calls[0]!.init.headers);
			expect(sent.get("authorization")).toBeNull();
			expect(sent.get("x-api-key")).toBeNull();
			expect(sent.get("cookie")).toBeNull();
			expect(sent.get("x-goog-api-key")).toBe("real-gemini-key");
			expect(sent.get("x-keep")).toBe("yes");
			expect(calls[0]!.url).toContain("?alt=sse");
			await adapter.stop();
		} finally {
			delete process.env.OMP_TEST_GEMINI_KEY;
		}
	});

	test("streams SSE responses without buffering", async () => {
		const encoder = new TextEncoder();
		let release!: () => void;
		const gate = new Promise<void>(resolve => {
			release = resolve;
		});
		const { fetch } = makeFetch(() => {
			const stream = new ReadableStream<Uint8Array>({
				async start(controller) {
					controller.enqueue(encoder.encode('data: {"candidates":[{"content":{"parts":[{"text":"hel"}]}}]}\r\n\r\n'));
					await gate;
					controller.enqueue(encoder.encode('data: {"candidates":[{"content":{"parts":[{"text":"lo"}]}}]}\r\n\r\n'));
					controller.close();
				},
			});
			return new Response(stream, { headers: { "content-type": "text/event-stream" } });
		});
		const config = geminiConfig();
		const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
		await adapter.start();

		const response = await adapter.handle(
			generateRequest("{}", "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"),
			geminiCtx("gemini-2.5-pro"),
		);
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toContain("text/event-stream");

		const reader = response.body!.getReader();
		const decoder = new TextDecoder();
		const first = await Promise.race([reader.read(), Bun.sleep(2_000).then(() => null)]);
		expect(first).not.toBeNull();
		expect(decoder.decode(first!.value)).toContain('"hel"');
		release();
		let remainder = "";
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			remainder += decoder.decode(value, { stream: true });
		}
		expect(remainder).toContain('"lo"');
		await adapter.stop();
	});

	test("rejects oversized bodies with 413", async () => {
		// Consume the forwarded stream like a real fetch would so the cap trips.
		const { calls, fetch } = makeFetch(async (_url, init) => {
			await new Response(init.body as ReadableStream<Uint8Array>).arrayBuffer();
			return Response.json({ ok: true });
		});
		const config = geminiConfig();
		const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
		await adapter.start();

		const response = await adapter.handle(
			generateRequest("x".repeat(2_048)),
			geminiCtx("gemini-2.5-pro", { maxBodyBytes: 256 }),
		);
		expect(response.status).toBe(413);
		expect(calls).toHaveLength(1);
		await adapter.stop();
	});

	test("falls back to static metadata for list/model reads when the upstream is unreachable", async () => {
		const { fetch } = makeFetch(() => Promise.reject(new Error("connect ECONNREFUSED")));
		const config = geminiConfig();
		const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
		await adapter.start();

		const list = await adapter.handle(
			new Request("https://edge.example.test/v1beta/models", { headers: { authorization: "Bearer t" } }),
			geminiCtx("list"),
		);
		expect(list.status).toBe(200);
		const payload = (await list.json()) as any;
		expect(payload.models).toEqual([
			{
				name: "models/gemini-2.5-pro",
				displayName: "Gemini 2.5 Pro",
				supportedGenerationMethods: ["generateContent", "streamGenerateContent"],
				inputTokenLimit: 1_048_576,
				outputTokenLimit: 65_536,
			},
		]);

		const single = await adapter.handle(
			new Request("https://edge.example.test/v1beta/models/gemini-2.5-pro", { headers: { authorization: "Bearer t" } }),
			geminiCtx(),
		);
		expect(single.status).toBe(200);
		expect(((await single.json()) as any).name).toBe("models/gemini-2.5-pro");

		// Generation requests never fall back.
		const generate = await adapter.handle(generateRequest("{}"), geminiCtx());
		expect(generate.status).toBe(502);
		await adapter.stop();
	});

	test("propagates client abort to the upstream request", async () => {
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
		const config = geminiConfig();
		const adapter = createGeminiAdapter(config, { clock: new FakeClock(), fetch });
		await adapter.start();

		const client = new AbortController();
		const pending = adapter.handle(
			generateRequest("{}"),
			geminiCtx("gemini-2.5-pro", { signal: client.signal }),
		);
		for (let i = 0; i < 32 && upstreamSignal === null; i++) await Promise.resolve();
		expect(upstreamSignal).not.toBeNull();
		client.abort();
		const response = await pending;
		expect(response.status).toBe(499);
		await adapter.stop();
	});
});

/* ------------------------------------------------------------------------- */
/* Adapter: egress                                                            */
/* ------------------------------------------------------------------------- */

describe("Gemini adapter: egress", () => {
	test("enforce gates every request and refuses on drift with 503", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe().enqueue(probeOk("203.0.113.7"));
		const { calls, fetch } = makeFetch(() => Response.json({ ok: true }));
		const config = geminiConfig({
			egress: {
				policy: "enforce",
				failClosed: true,
				probeUrls: ["https://probe.example.test/cdn-cgi/trace"],
				allowed: ["203.0.113.0/24"],
				intervalMs: 3_600_000,
				freshnessMs: 15_000,
			},
		});
		const adapter = createGeminiAdapter(config, { clock, fetch, egressProbe: probe });
		await adapter.start();
		expect(adapter.status()).toMatchObject({ state: "ready", healthy: true });

		const ok = await adapter.handle(generateRequest("{}"), geminiCtx());
		expect(ok.status).toBe(200);
		expect(calls).toHaveLength(1);

		await clock.advance(15_001);
		probe.enqueue(probeOk("198.51.100.9"));
		const refused = await adapter.handle(generateRequest("{}"), geminiCtx());
		expect(refused.status).toBe(503);
		expect(refused.headers.get("x-omp-gate-reason")).toBe("egress_ip_drift");
		expect(calls).toHaveLength(1);
		expect(adapter.status()).toMatchObject({ state: "degraded", lastError: "egress_ip_drift" });
		await adapter.stop();
	});

	test("monitor and off policies never block", async () => {
		const clock = new FakeClock();
		const probe = new FakeProbe();
		const { calls, fetch } = makeFetch(() => Response.json({ ok: true }));

		for (const policy of ["monitor", "off"] as const) {
			const config = geminiConfig({
				egress: {
					policy,
					failClosed: policy === "monitor",
					probeUrls: ["https://probe.example.test/cdn-cgi/trace"],
					allowed: ["203.0.113.0/24"],
					intervalMs: 3_600_000,
					freshnessMs: 15_000,
				},
			});
			const adapter = createGeminiAdapter(config, { clock, fetch, egressProbe: probe });
			await adapter.start();
			const response = await adapter.handle(generateRequest("{}"), geminiCtx());
			expect(response.status).toBe(200);
			await adapter.stop();
		}
		expect(calls).toHaveLength(2);
	});
});
