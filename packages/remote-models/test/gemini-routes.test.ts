/**
 * Server-level Gemini passthrough tests: the `/v1beta/*` route surface, edge
 * auth via bearer or `x-goog-api-key`, the query whitelist, and the guarantee
 * that Gemini upstreams never leak into the OpenAI `/v1` catalog.
 *
 * Adapters are fakes; no upstream network traffic is generated.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { createRemoteServer } from "../src/server/index";
import type { LogEntry, LogSink } from "../src/server/log";
import type {
	ExposedModel,
	RequestContext,
	ServerAuthConfig,
	ServerConfig,
	ServerLimits,
	UpstreamAdapter,
	UpstreamStatus,
	UpstreamWire,
} from "../src/shared/types";

const TOKEN_ENV = "OMP_TEST_GEMINI_TOKEN";
const TOKEN = "gemini-route-token-0123456789";
const AUTH_HEADERS = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };

function exposedModel(id: string, upstream: string, wire: UpstreamWire): ExposedModel {
	return {
		id,
		upstreamId: id,
		upstream,
		upstreamType: wire === "gemini" ? "forward" : "serve",
		name: id,
		input: ["text"],
		ownedBy: upstream,
		created: 0,
	};
}

type Handler = (req: Request, ctx: RequestContext) => Promise<Response> | Response;

class FakeAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type: "serve" | "forward";
	readonly wire: UpstreamWire;
	state: UpstreamStatus["state"] = "ready";
	models: ExposedModel[];
	handler: Handler;
	handleCalls = 0;
	seenUrls: string[] = [];

	constructor(id: string, wire: UpstreamWire, models: ExposedModel[], handler?: Handler) {
		this.id = id;
		this.wire = wire;
		this.type = wire === "gemini" ? "forward" : "serve";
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
		this.seenUrls.push(req.url);
		return await this.handler(req, ctx);
	}
}

interface StartedTestServer {
	port: number;
	logs: LogEntry[];
	baseUrl: string;
	stop(): Promise<void>;
}

function makeConfig(
	port: number,
	adapters: FakeAdapter[],
	options: { auth?: ServerAuthConfig; limits?: Partial<ServerLimits> } = {},
): ServerConfig {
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
		upstreams: adapters.map(adapter => ({
			id: adapter.id,
			type: adapter.type,
			wire: adapter.wire,
			baseUrl: "https://upstream.example.test",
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

async function startServer(options: {
	adapters: FakeAdapter[];
	auth?: ServerAuthConfig;
	limits?: Partial<ServerLimits>;
}): Promise<StartedTestServer> {
	const port = await freePort();
	const logs: LogEntry[] = [];
	const sink: LogSink = entry => {
		logs.push(entry);
	};
	const server = await createRemoteServer(makeConfig(port, options.adapters, options), options.adapters, {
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

function openaiAdapter(): FakeAdapter {
	return new FakeAdapter("uk", "openai", [exposedModel("alpha", "uk", "openai")]);
}

function geminiAdapter(handler?: Handler): FakeAdapter {
	return new FakeAdapter("gemini", "gemini", [exposedModel("gemini-2.5-pro", "gemini", "gemini")], handler);
}

describe("Gemini routes on the server", () => {
	test("keeps Gemini models out of /v1/models and OpenAI chat routing", async () => {
		const uk = openaiAdapter();
		const gemini = geminiAdapter();
		const server = await startServer({ adapters: [uk, gemini] });

		const list = (await (await fetch(`${server.baseUrl}/v1/models`, { headers: AUTH_HEADERS })).json()) as any;
		expect(list.data.map((entry: { id: string }) => entry.id)).toEqual(["alpha"]);

		const chat = await fetch(`${server.baseUrl}/v1/chat/completions`, {
			method: "POST",
			headers: AUTH_HEADERS,
			body: JSON.stringify({ model: "gemini-2.5-pro" }),
		});
		expect(chat.status).toBe(404);
		expect(gemini.handleCalls).toBe(0);
	});

	test("returns 404 under /v1beta when no Gemini upstream is configured", async () => {
		const server = await startServer({ adapters: [openaiAdapter()] });
		const response = await fetch(`${server.baseUrl}/v1beta/models`, { headers: AUTH_HEADERS });
		expect(response.status).toBe(404);
	});

	test("requires an edge token and accepts Authorization or x-goog-api-key", async () => {
		const gemini = geminiAdapter();
		const server = await startServer({ adapters: [openaiAdapter(), gemini] });

		const missing = await fetch(`${server.baseUrl}/v1beta/models`);
		expect(missing.status).toBe(401);
		expect(missing.headers.get("www-authenticate")).toBe("Bearer");

		const wrong = await fetch(`${server.baseUrl}/v1beta/models`, {
			headers: { "x-goog-api-key": "not-the-token" },
		});
		expect(wrong.status).toBe(401);
		expect(gemini.handleCalls).toBe(0);

		const googKey = await fetch(`${server.baseUrl}/v1beta/models`, { headers: { "x-goog-api-key": TOKEN } });
		expect(googKey.status).toBe(200);

		const bearer = await fetch(`${server.baseUrl}/v1beta/models`, { headers: { Authorization: `Bearer ${TOKEN}` } });
		expect(bearer.status).toBe(200);
		expect(gemini.handleCalls).toBe(2);

		// Neither credential that reached the server may appear in logs.
		const text = JSON.stringify(server.logs);
		expect(text).not.toContain(TOKEN);
		expect(text).not.toContain("not-the-token");
	});

	test("forwards exactly the four allowed routes and rejects everything else", async () => {
		const gemini = geminiAdapter(() => Response.json({ ok: true }));
		const server = await startServer({ adapters: [openaiAdapter(), gemini] });
		const auth = { Authorization: `Bearer ${TOKEN}` };

		const list = await fetch(`${server.baseUrl}/v1beta/models`, { headers: auth });
		expect(list.status).toBe(200);

		const model = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro`, { headers: auth });
		expect(model.status).toBe(200);

		const generate = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:generateContent`, {
			method: "POST",
			headers: auth,
			body: "{}",
		});
		expect(generate.status).toBe(200);

		const stream = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse`, {
			method: "POST",
			headers: auth,
			body: "{}",
		});
		expect(stream.status).toBe(200);
		expect(gemini.handleCalls).toBe(4);

		for (const pathname of [
			"/v1beta/models/a/b",
			"/v1beta/models/..",
			"/v1beta/models/%2e%2e",
			"/v1beta/models/gemini%2F2.5-pro",
			"/v1beta/models/gemini:generateContentExtra",
			"/v1beta/models/gemini%3A2.5-pro",
			"/v1beta/other",
		]) {
			const response = await fetch(`${server.baseUrl}${pathname}`, { headers: auth });
			expect(response.status).toBe(404);
		}
		expect(gemini.handleCalls).toBe(4);

		// Method confusion is a 405 on the matched route, not a proxy attempt.
		const wrongMethod = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro`, {
			method: "POST",
			headers: auth,
			body: "{}",
		});
		expect(wrongMethod.status).toBe(405);
		expect(wrongMethod.headers.get("allow")).toBe("GET");

		const wrongMethodStream = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:generateContent`, {
			method: "GET",
			headers: auth,
		});
		expect(wrongMethodStream.status).toBe(405);
		expect(wrongMethodStream.headers.get("allow")).toBe("POST");
		expect(gemini.handleCalls).toBe(4);
	});

	test("allows only the alt=sse query parameter", async () => {
		const gemini = geminiAdapter();
		const server = await startServer({ adapters: [openaiAdapter(), gemini] });
		const auth = { Authorization: `Bearer ${TOKEN}` };

		for (const query of ["?key=client-secret", "?alt=json", "?alt=sse&key=client-secret", "?alt=sse&alt=sse", "?foo=1"]) {
			const response = await fetch(`${server.baseUrl}/v1beta/models${query}`, { headers: auth });
			expect(response.status).toBe(400);
			expect(((await response.json()) as any).error.message).toContain("alt=sse");
		}
		expect(gemini.handleCalls).toBe(0);

		const ok = await fetch(`${server.baseUrl}/v1beta/models?alt=sse`, { headers: auth });
		expect(ok.status).toBe(200);
		expect(gemini.seenUrls[0]).toContain("?alt=sse");
	});

	test("enforces the client allow-list on Gemini model routes", async () => {
		const gemini = geminiAdapter();
		const server = await startServer({
			adapters: [openaiAdapter(), gemini],
			auth: {
				mode: "bearer",
				clients: [{ id: "laptop", tokenEnv: TOKEN_ENV, allowModels: ["alpha"] }],
			},
		});

		const response = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:generateContent`, {
			method: "POST",
			headers: AUTH_HEADERS,
			body: "{}",
		});
		expect(response.status).toBe(403);
		expect(gemini.handleCalls).toBe(0);
	});

	test("passes the server body limit to the adapter context", async () => {
		let seenLimit: number | undefined;
		const gemini = geminiAdapter((_req, ctx) => {
			seenLimit = ctx.maxBodyBytes;
			return Response.json({ ok: true });
		});
		const server = await startServer({ adapters: [openaiAdapter(), gemini], limits: { maxBodyBytes: 4_242 } });

		const response = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:generateContent`, {
			method: "POST",
			headers: AUTH_HEADERS,
			body: "{}",
		});
		expect(response.status).toBe(200);
		await response.text();
		expect(seenLimit).toBe(4_242);
	});

	test("logs metadata only, never bodies or client credentials", async () => {
		const gemini = geminiAdapter(async req => Response.json({ ok: true }));
		const server = await startServer({ adapters: [openaiAdapter(), gemini] });

		const response = await fetch(`${server.baseUrl}/v1beta/models/gemini-2.5-pro:generateContent`, {
			method: "POST",
			headers: { ...AUTH_HEADERS, "x-goog-api-key": TOKEN },
			body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "TOP-SECRET-PROMPT" }] }] }),
		});
		expect(response.status).toBe(200);
		await response.text();

		const proxyLog = server.logs.find(entry => entry.event === "gemini.proxy" && entry.status === 200);
		expect(proxyLog).toBeDefined();
		expect(proxyLog!.client).toBe("laptop");
		expect(proxyLog!.upstream).toBe("gemini");
		expect(proxyLog!.model).toBe("gemini-2.5-pro");

		const text = JSON.stringify(server.logs);
		expect(text).not.toContain("TOP-SECRET-PROMPT");
		expect(text).not.toContain(TOKEN);
		expect(text).not.toContain("x-goog-api-key");
	});
});
