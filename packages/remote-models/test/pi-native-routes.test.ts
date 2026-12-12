import { afterEach, describe, expect, test } from "bun:test";
import { createRemoteServer } from "../src/relay/index";
import type {
	ExposedModel,
	RequestContext,
	ServerAuthConfig,
	ServerConfig,
	UpstreamAdapter,
	UpstreamConfig,
	UpstreamStatus,
} from "../src/shared/types";

const TOKEN_ENV = "OMP_TEST_PI_ROUTE_TOKEN";
const TOKEN = "pi-route-token-987654321";
const AUTH = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };

function piModel(): ExposedModel {
	return {
		id: "openai-codex/gpt-6",
		upstreamId: "openai-codex/gpt-6",
		upstream: "gateway",
		upstreamType: "forward",
		name: "GPT-6",
		input: ["text"],
		ownedBy: "gateway",
		created: 0,
		piNative: {
			id: "openai-codex/gpt-6",
			provider: "openai-codex",
			name: "GPT-6",
			input: ["text"],
			contextWindow: 500_000,
			maxTokens: 128_000,
			thinking: { efforts: ["low", "high"] },
		},
	};
}

class FakePiAdapter implements UpstreamAdapter {
	readonly id = "gateway";
	readonly type = "forward" as const;
	readonly models = [piModel()];
	seen: Array<{ path: string; model: string; body: unknown }> = [];

	async start(): Promise<void> {}
	async stop(): Promise<void> {}

	status(): UpstreamStatus {
		return {
			id: this.id,
			type: this.type,
			state: "ready",
			healthy: true,
			modelCount: this.models.length,
			checkedAt: null,
		};
	}

	async refreshModels(): Promise<ExposedModel[]> {
		return [...this.models];
	}

	async handle(req: Request, ctx: RequestContext): Promise<Response> {
		const body = await req.json();
		this.seen.push({ path: new URL(req.url).pathname, model: ctx.model.upstreamId, body });
		return new Response("event: delta\ndata: {}\n\n", {
			status: 200,
			headers: { "content-type": "text/event-stream" },
		});
	}
}

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

function config(auth: ServerAuthConfig, port: number): ServerConfig {
	const upstream: UpstreamConfig = {
		id: "gateway",
		type: "forward",
		wire: "pi-native",
		baseUrl: "http://127.0.0.1:8787",
		auth: { type: "none" },
		models: { source: "discover", prefix: "", discoveryPath: "/v1/pi/models" },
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
			},
		},
		upstreams: [upstream],
		tools: { enabled: false },
	};
}

const running: Array<{ stop(): Promise<void> }> = [];

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

async function start(auth: ServerAuthConfig = { mode: "bearer", clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }] }): Promise<{
	baseUrl: string;
	adapter: FakePiAdapter;
}> {
	const adapter = new FakePiAdapter();
	const port = await freePort();
	const server = await createRemoteServer(config(auth, port), [adapter], { env: { [TOKEN_ENV]: TOKEN } });
	running.push(server);
	return { baseUrl: `http://127.0.0.1:${server.port}`, adapter };
}

describe("pi-native routes on the server", () => {
	test("lists gateway specs on /v1/pi/models", async () => {
		const { baseUrl } = await start();
		const pi = await fetch(`${baseUrl}/v1/pi/models`, { headers: AUTH });
		expect(pi.status).toBe(200);
		const piBody = (await pi.json()) as any;
		expect(piBody.models).toHaveLength(1);
		expect(piBody.models[0]).toMatchObject({
			id: "openai-codex/gpt-6",
			provider: "openai-codex",
			contextWindow: 500_000,
			thinking: { efforts: ["low", "high"] },
		});

		// The OpenAI-compatible surface is gone: unknown /v1 paths 404 after auth.
		const removed = await fetch(`${baseUrl}/v1/models`, { headers: AUTH });
		expect(removed.status).toBe(404);
	});

	test("routes /v1/pi/stream to the resolved model and streams SSE", async () => {
		const { baseUrl, adapter } = await start();
		const response = await fetch(`${baseUrl}/v1/pi/stream`, {
			method: "POST",
			headers: AUTH,
			body: JSON.stringify({
				modelId: "openai-codex/gpt-6",
				context: { messages: [] },
				options: {},
				stream: true,
			}),
		});
		expect(response.status).toBe(200);
		expect(await response.text()).toContain("event: delta");
		expect(adapter.seen).toHaveLength(1);
		expect(adapter.seen[0]!.path).toBe("/v1/pi/stream");
		expect(adapter.seen[0]!.model).toBe("openai-codex/gpt-6");
	});

	test("filters /v1/pi/models and rejects a model outside allowModels", async () => {
		const { baseUrl } = await start({
			mode: "bearer",
			clients: [{ id: "laptop", tokenEnv: TOKEN_ENV, allowModels: ["other/model"] }],
		});
		const list = (await (await fetch(`${baseUrl}/v1/pi/models`, { headers: AUTH })).json()) as any;
		expect(list.models).toEqual([]);

		const response = await fetch(`${baseUrl}/v1/pi/stream`, {
			method: "POST",
			headers: AUTH,
			body: JSON.stringify({ modelId: "openai-codex/gpt-6", context: { messages: [] } }),
		});
		expect(response.status).toBe(403);
	});

	test("removed OpenAI routes answer 404 and pi routes require auth", async () => {
		const { baseUrl } = await start();
		const chat = await fetch(`${baseUrl}/v1/chat/completions`, {
			method: "POST",
			headers: AUTH,
			body: JSON.stringify({ model: "openai-codex/gpt-6" }),
		});
		expect(chat.status).toBe(404);

		const unauthenticated = await fetch(`${baseUrl}/v1/pi/models`);
		expect(unauthenticated.status).toBe(401);
	});
});
