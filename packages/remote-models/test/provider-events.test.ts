/**
 * Provider metadata channel tests: v1 schema enforcement, bounded fan-out,
 * SSE framing/keepalive, public bearer auth + client filtering, and the
 * loopback-only ingest endpoint with its own token.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { type RemoteServer, createRemoteServer } from "../src/relay/index";
import {
	DEFAULT_PROVIDER_EVENTS_PORT,
	INTERNAL_PROVIDER_EVENTS_PATH,
	PROVIDER_EVENTS_PATH,
	PROVIDER_EVENTS_PORT_ENV,
	PROVIDER_EVENTS_TOKEN_ENV,
	ProviderEventHub,
	createProviderEventStream,
	resolveProviderEventIngestEnv,
} from "../src/relay/provider-events";
import type { ServerConfig } from "../src/shared/types";

const TOKEN_ENV = "OMP_TEST_PROVIDER_EVENTS_MODEL_TOKEN";
const TOKEN = "provider-events-model-token-123";
const INGEST_TOKEN = "provider-events-ingest-token-456";
const AUTH_HEADERS = { Authorization: `Bearer ${TOKEN}` };

function requestEvent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		v: 1,
		event: "request.end",
		eventId: "evt-1",
		clientRequestId: "client-req-1",
		relayRequestId: "relay-req-1",
		provider: "anthropic",
		model: "claude-test",
		clientId: "laptop",
		status: 200,
		durationMs: 42,
		...overrides,
	};
}

function usageSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		v: 1,
		event: "usage.snapshot",
		provider: "anthropic",
		fetchedAt: 1_700_000_000_000,
		account: { email: "user@example.test" },
		limits: [
			{
				id: "5h",
				label: "5-hour",
				usedFraction: 0.25,
				status: "ok",
				window: { id: "5h", label: "5-hour", resetsAt: 1_700_000_100_000 },
			},
		],
		...overrides,
	};
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`timeout waiting for ${label}`)), ms);
		promise.then(
			value => {
				clearTimeout(timer);
				resolve(value);
			},
			error => {
				clearTimeout(timer);
				reject(error);
			},
		);
	});
}

async function waitFor(condition: () => boolean, label: string, ms = 2_000): Promise<void> {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timeout waiting for ${label}`);
		await Bun.sleep(5);
	}
}

/** Structural reader type: Bun's Response body and the DOM lib disagree on reader generics. */
interface ByteReader {
	read(): Promise<{ done: boolean; value?: any }>;
}

async function readUntil(
	reader: ByteReader,
	predicate: (text: string) => boolean,
	label: string,
	ms = 2_000,
): Promise<string> {
	const decoder = new TextDecoder();
	let text = "";
	while (!predicate(text)) {
		const { done, value } = await withTimeout(reader.read(), ms, label);
		if (done) break;
		text += decoder.decode(value as Uint8Array, { stream: true });
	}
	return text;
}

function dataFrames(text: string): any[] {
	return text
		.split("\n\n")
		.filter(block => block.startsWith("data: "))
		.map(block => JSON.parse(block.slice("data: ".length)));
}

describe("ProviderEventHub schema", () => {
	test("accepts v1 request and usage metadata and normalizes it", () => {
		const hub = new ProviderEventHub();
		const request = hub.ingest(requestEvent());
		expect(request.ok).toBe(true);
		if (request.ok && request.event.event !== "usage.snapshot") {
			expect(request.event.event).toBe("request.end");
			expect(request.event.eventId).toBe("evt-1");
			expect(request.event.clientId).toBe("laptop");
			expect(request.event.status).toBe(200);
		}
		const snapshot = hub.ingest(usageSnapshot());
		expect(snapshot.ok).toBe(true);
		if (snapshot.ok && snapshot.event.event === "usage.snapshot") {
			expect(snapshot.event.provider).toBe("anthropic");
			expect(snapshot.event.limits).toHaveLength(1);
		}
	});

	test("accepts signed credential-id sentinels but keeps counters unsigned", () => {
		const hub = new ProviderEventHub();
		const signed = hub.ingest({ ...requestEvent(), account: { email: "user@example.test", credentialId: -2 } });
		expect(signed.ok).toBe(true);
		if (signed.ok && signed.event.event !== "usage.snapshot") {
			expect(signed.event.account?.credentialId).toBe(-2);
		}
		expect(hub.ingest({ ...requestEvent(), ttftMs: -1 })).toMatchObject({ ok: false, reason: "invalid_field" });
		expect(hub.ingest({ ...requestEvent(), requestBytes: -1 })).toMatchObject({
			ok: false,
			reason: "invalid_field",
		});
	});

	test("rejects non-objects, non-v1 payloads, unknown events and malformed fields", () => {
		const hub = new ProviderEventHub();
		for (const payload of [null, [], "event", 42]) {
			expect(hub.ingest(payload)).toMatchObject({ ok: false, reason: "malformed" });
		}
		expect(hub.ingest({ ...requestEvent(), v: 2 })).toMatchObject({ ok: false, reason: "invalid_field" });
		expect(hub.ingest({ ...requestEvent(), event: "request.delta" })).toMatchObject({
			ok: false,
			reason: "unknown_event",
		});
		expect(hub.ingest({ ...requestEvent(), eventId: 7 })).toMatchObject({
			ok: false,
			reason: "invalid_field",
		});
		expect(hub.ingest(requestEvent({ v: undefined }))).toMatchObject({ ok: false, reason: "invalid_field" });
		expect(hub.ingest({ ...requestEvent(), extra: "nope" })).toMatchObject({
			ok: false,
			reason: "unknown_field",
		});
	});

	test("explicitly rejects prompt/response/content/messages/tool/credential fields", () => {
		const hub = new ProviderEventHub();
		const forbiddenKeys = [
			"prompt",
			"response",
			"content",
			"messages",
			"toolArgs",
			"tool_args",
			"toolResult",
			"tool_result",
			"Authorization",
			"refreshToken",
			"DPoP",
		];
		for (const key of forbiddenKeys) {
			expect(hub.ingest({ ...requestEvent(), [key]: "secret-value" })).toMatchObject({
				ok: false,
				reason: "forbidden_field",
			});
		}
		expect(hub.ingest({ ...requestEvent(), account: { email: "a@b.test", refreshToken: "secret" } })).toMatchObject({
			ok: false,
			reason: "forbidden_field",
		});
		expect(hub.ingest({ ...usageSnapshot(), limits: [{ id: "x", label: "x", content: "body" }] })).toMatchObject({
			ok: false,
			reason: "forbidden_field",
		});
	});

	test("rejects body-shaped payloads without echoing them", () => {
		const hub = new ProviderEventHub();
		const result = hub.ingest({
			...requestEvent(),
			prompt: "top secret prompt",
			response: "top secret response",
			content: [{ type: "text", text: "secret" }],
			messages: [{ role: "user", content: "secret" }],
			toolArgs: { path: "/etc/passwd" },
			toolResult: "secret",
			Authorization: "Bearer secret",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.reason).toBe("forbidden_field");
			expect(JSON.stringify(result)).not.toContain("secret");
		}
	});
});

describe("ProviderEventHub fan-out", () => {
	test("filters by client id, does not replay, and unsubscribes", () => {
		const hub = new ProviderEventHub();
		const laptop: string[] = [];
		const desktop: string[] = [];
		const all: string[] = [];
		const unsubscribeLaptop = hub.subscribe("laptop", event => {
			if (event.event !== "usage.snapshot") laptop.push(event.eventId);
		});
		hub.subscribe("desktop", event => {
			if (event.event !== "usage.snapshot") desktop.push(event.eventId);
		});
		hub.subscribe(undefined, event => {
			if (event.event !== "usage.snapshot") all.push(event.eventId);
		});

		expect(hub.ingest(requestEvent({ eventId: "before" })).ok).toBe(true);
		// A subscriber added later must not receive "before" (no replay).
		const late: string[] = [];
		hub.subscribe("laptop", event => {
			if (event.event !== "usage.snapshot") late.push(event.eventId);
		});
		expect(hub.ingest(requestEvent({ eventId: "laptop-1", clientId: "laptop" })).ok).toBe(true);
		expect(hub.ingest(requestEvent({ eventId: "desktop-1", clientId: "desktop" })).ok).toBe(true);
		expect(hub.ingest(requestEvent({ eventId: "laptop-2", clientId: "laptop" })).ok).toBe(true);

		expect(laptop).toEqual(["before", "laptop-1", "laptop-2"]);
		expect(desktop).toEqual(["desktop-1"]);
		expect(all).toEqual(["before", "laptop-1", "desktop-1", "laptop-2"]);
		expect(late).toEqual(["laptop-1", "laptop-2"]);

		unsubscribeLaptop();
		expect(hub.ingest(requestEvent({ eventId: "laptop-3", clientId: "laptop" })).ok).toBe(true);
		expect(laptop).toEqual(["before", "laptop-1", "laptop-2"]);
		expect(late).toEqual(["laptop-1", "laptop-2", "laptop-3"]);
	});

	test("rejects invalid events without fan-out and does not replay history", () => {
		const hub = new ProviderEventHub();
		const received: string[] = [];
		hub.subscribe("laptop", event => {
			if (event.event !== "usage.snapshot") received.push(event.eventId);
		});
		hub.ingest({ ...requestEvent(), prompt: "secret" });
		hub.ingest(requestEvent({ eventId: "valid", clientId: "laptop" }));
		expect(received).toEqual(["valid"]);
	});

	test("bounds each queue, drops the oldest event, and counts drops", () => {
		const drops: number[] = [];
		const hub = new ProviderEventHub({ queueLimit: 2, onDrop: info => drops.push(info.dropped) });
		let blocked = true;
		const received: string[] = [];
		const subscription = hub.subscribe(undefined, event => {
			if (blocked) return false;
			if (event.event !== "usage.snapshot") received.push(event.eventId);
			return true;
		});

		for (let index = 1; index <= 3; index++) {
			expect(hub.ingest(requestEvent({ eventId: `e${index}` })).ok).toBe(true);
		}
		expect(subscription.pending).toBe(2);
		expect(subscription.dropped).toBe(1);
		expect(hub.stats()).toMatchObject({ subscribers: 1, dropped: 1 });
		expect(drops).toEqual([1]);

		blocked = false;
		subscription.drain();
		expect(received).toEqual(["e2", "e3"]);
		expect(subscription.pending).toBe(0);
	});
});

describe("createProviderEventStream", () => {
	test("emits JSON data frames and filters by authenticated client id", async () => {
		const hub = new ProviderEventHub();
		const controller = new AbortController();
		const response = createProviderEventStream({
			hub,
			clientId: "laptop",
			signal: controller.signal,
			keepaliveMs: 60_000,
		});
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toContain("text/event-stream");
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(hub.subscriberCount()).toBe(1);

		const reader = response.body!.getReader();
		hub.ingest(requestEvent({ eventId: "other-event", clientId: "desktop" }));
		hub.ingest(requestEvent({ eventId: "mine", clientId: "laptop" }));
		const text = await readUntil(reader, value => value.includes('"eventId":"mine"'), "SSE data frame");
		const frames = dataFrames(text);
		expect(frames).toHaveLength(1);
		expect(frames[0].eventId).toBe("mine");
		expect(text).toContain("data: {");

		controller.abort();
		await waitFor(() => hub.subscriberCount() === 0, "SSE unsubscribe on abort");
		await reader.cancel().catch(() => undefined);
	});

	test("stamps the authenticated client id on request events that lack one", async () => {
		const hub = new ProviderEventHub();
		const controller = new AbortController();
		const response = createProviderEventStream({
			hub,
			clientId: "laptop",
			signal: controller.signal,
			keepaliveMs: 60_000,
		});
		const reader = response.body!.getReader();
		const { clientId: _omitted, ...unlabelled } = requestEvent({ eventId: "unlabelled" });
		hub.ingest(unlabelled);
		hub.ingest(usageSnapshot({ fetchedAt: 1 }));
		const text = await readUntil(reader, value => value.includes('"event":"usage.snapshot"'), "SSE frames");
		const frames = dataFrames(text);
		const requestFrame = frames.find(frame => frame.eventId === "unlabelled");
		expect(requestFrame?.clientId).toBe("laptop");
		const usageFrame = frames.find(frame => frame.event === "usage.snapshot");
		expect(usageFrame).not.toHaveProperty("clientId");

		controller.abort();
		await waitFor(() => hub.subscriberCount() === 0, "SSE unsubscribe after client stamping");
		await reader.cancel().catch(() => undefined);
	});

	test("sends a keepalive comment on the configured interval", async () => {
		const hub = new ProviderEventHub();
		const controller = new AbortController();
		const response = createProviderEventStream({
			hub,
			clientId: "laptop",
			signal: controller.signal,
			keepaliveMs: 15,
		});
		const reader = response.body!.getReader();
		const text = await readUntil(reader, value => value.includes(": keepalive\n\n"), "SSE keepalive");
		expect(text).toContain(": keepalive\n\n");
		controller.abort();
		await waitFor(() => hub.subscriberCount() === 0, "SSE unsubscribe after keepalive");
		await reader.cancel().catch(() => undefined);
	});
});

/* ------------------------------------------------------------------------- */
/* Edge server integration                                                    */
/* ------------------------------------------------------------------------- */

function makeConfig(port: number): ServerConfig {
	return {
		version: 1,
		server: {
			listen: `127.0.0.1:${port}`,
			auth: { mode: "bearer", clients: [{ id: "laptop", tokenEnv: TOKEN_ENV }] },
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
			},
		},
		upstreams: [],
		tools: { enabled: false },
	};
}

async function freePort(exclude?: number): Promise<number> {
	for (;;) {
		const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
		const port = probe.port;
		await probe.stop();
		if (port === undefined) throw new Error("probe server did not bind a port");
		if (port !== exclude) return port;
	}
}

const running: RemoteServer[] = [];

async function startServer(env: Record<string, string | undefined>, ingestPort?: number): Promise<RemoteServer> {
	const port = await freePort(ingestPort);
	const server = await createRemoteServer(makeConfig(port), [], {
		env,
		logSink: () => undefined,
		providerEventKeepaliveMs: 20,
	});
	running.push(server);
	return server;
}

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

describe("GET /v1/provider-events", () => {
	test("requires the model bearer token and streams metadata for the authenticated client", async () => {
		const server = await startServer({ [TOKEN_ENV]: TOKEN });
		const baseUrl = `http://127.0.0.1:${server.port}`;

		const unauthenticated = await fetch(`${baseUrl}${PROVIDER_EVENTS_PATH}`);
		expect(unauthenticated.status).toBe(401);

		const wrongToken = await fetch(`${baseUrl}${PROVIDER_EVENTS_PATH}`, {
			headers: { Authorization: "Bearer wrong-token" },
		});
		expect(wrongToken.status).toBe(401);

		const controller = new AbortController();
		const response = await fetch(`${baseUrl}${PROVIDER_EVENTS_PATH}`, {
			headers: AUTH_HEADERS,
			signal: controller.signal,
		});
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toContain("text/event-stream");
		const reader = response.body!.getReader();

		expect(server.providerEvents.ingest(requestEvent({ eventId: "elsewhere", clientId: "desktop" })).ok).toBe(true);
		expect(server.providerEvents.ingest(requestEvent({ eventId: "mine", clientId: "laptop" })).ok).toBe(true);
		const text = await readUntil(reader, value => value.includes('"eventId":"mine"'), "public SSE frame");
		const frames = dataFrames(text);
		expect(frames.map(frame => frame.eventId)).toEqual(["mine"]);

		// The existing surface keeps working while the SSE stream is open.
		const health = await fetch(`${baseUrl}/healthz`);
		expect(health.status).toBe(200);

		controller.abort();
		await waitFor(() => server.providerEvents.subscriberCount() === 0, "public SSE unsubscribe");
		await reader.cancel().catch(() => undefined);
	});

	test("server.stop aborts open SSE streams instead of waiting on them", async () => {
		const server = await startServer({ [TOKEN_ENV]: TOKEN });
		const response = await fetch(`http://127.0.0.1:${server.port}${PROVIDER_EVENTS_PATH}`, {
			headers: AUTH_HEADERS,
		});
		expect(response.status).toBe(200);
		await waitFor(() => server.providerEvents.subscriberCount() === 1, "SSE subscription");

		const outcome = await Promise.race([
			server.stop().then(() => "stopped" as const),
			new Promise<"timeout">(resolve => setTimeout(() => resolve("timeout"), 2_000)),
		]);
		expect(outcome).toBe("stopped");
		const index = running.indexOf(server);
		if (index >= 0) running.splice(index, 1);
		await response.body?.cancel().catch(() => undefined);
	});
});

describe("POST /internal/provider-events", () => {
	test("is disabled without OMP_PROVIDER_EVENTS_TOKEN", async () => {
		const server = await startServer({ [TOKEN_ENV]: TOKEN });
		expect(server.providerEventsIngest).toBeUndefined();
	});

	test("binds loopback only, requires its own token, and ingests metadata", async () => {
		const ingestPort = await freePort();
		const server = await startServer(
			{
				[TOKEN_ENV]: TOKEN,
				[PROVIDER_EVENTS_TOKEN_ENV]: INGEST_TOKEN,
				[PROVIDER_EVENTS_PORT_ENV]: String(ingestPort),
			},
			ingestPort,
		);
		const ingest = server.providerEventsIngest;
		expect(ingest).toBeDefined();
		expect(ingest!.hostname).toBe("127.0.0.1");
		const url = `http://127.0.0.1:${ingest!.port}${INTERNAL_PROVIDER_EVENTS_PATH}`;

		const received: string[] = [];
		server.providerEvents.subscribe(undefined, event => {
			if (event.event !== "usage.snapshot") received.push(event.eventId);
		});

		const missing = await fetch(url, { method: "POST", body: JSON.stringify(requestEvent()) });
		expect(missing.status).toBe(401);
		const wrong = await fetch(url, {
			method: "POST",
			headers: { Authorization: "Bearer wrong-token" },
			body: JSON.stringify(requestEvent()),
		});
		expect(wrong.status).toBe(401);

		const accepted = await fetch(url, {
			method: "POST",
			headers: { Authorization: `Bearer ${INGEST_TOKEN}`, "Content-Type": "application/json" },
			body: JSON.stringify(requestEvent({ eventId: "internal-1" })),
		});
		expect(accepted.status).toBe(204);
		expect(received).toEqual(["internal-1"]);

		const secret = "super-secret-prompt-body";
		const bodyShaped = await fetch(url, {
			method: "POST",
			headers: { Authorization: `Bearer ${INGEST_TOKEN}` },
			body: JSON.stringify({ ...requestEvent(), prompt: secret, messages: [{ role: "user", content: secret }] }),
		});
		expect(bodyShaped.status).toBe(400);
		expect(await bodyShaped.text()).not.toContain(secret);
		expect(received).toEqual(["internal-1"]);

		const malformed = await fetch(url, {
			method: "POST",
			headers: { Authorization: `Bearer ${INGEST_TOKEN}` },
			body: "{not json",
		});
		expect(malformed.status).toBe(400);

		const oversized = await fetch(url, {
			method: "POST",
			headers: { Authorization: `Bearer ${INGEST_TOKEN}` },
			body: JSON.stringify({ ...requestEvent(), padding: "x".repeat(70 * 1024) }),
		});
		expect(oversized.status).toBe(413);
		expect(received).toEqual(["internal-1"]);
	});

	test("stops the ingest listener with the edge service", async () => {
		const ingestPort = await freePort();
		const server = await startServer(
			{
				[TOKEN_ENV]: TOKEN,
				[PROVIDER_EVENTS_TOKEN_ENV]: INGEST_TOKEN,
				[PROVIDER_EVENTS_PORT_ENV]: String(ingestPort),
			},
			ingestPort,
		);
		const url = `http://127.0.0.1:${ingestPort}${INTERNAL_PROVIDER_EVENTS_PATH}`;
		expect((await fetch(url, { method: "POST" })).status).toBe(401);

		await server.stop();
		const index = running.indexOf(server);
		if (index >= 0) running.splice(index, 1);
		await expect(
			fetch(url, {
				method: "POST",
				headers: { Authorization: `Bearer ${INGEST_TOKEN}` },
				body: JSON.stringify(requestEvent()),
			}),
		).rejects.toThrow();
	});
});

describe("ingest environment", () => {
	test("defaults the port and rejects invalid overrides", () => {
		const resolved = resolveProviderEventIngestEnv({ [PROVIDER_EVENTS_TOKEN_ENV]: "token" });
		expect(resolved).toEqual({ token: "token", port: DEFAULT_PROVIDER_EVENTS_PORT });
		expect(resolveProviderEventIngestEnv({})).toBeUndefined();
		expect(resolveProviderEventIngestEnv({ [PROVIDER_EVENTS_TOKEN_ENV]: "   " })).toBeUndefined();
		expect(() =>
			resolveProviderEventIngestEnv({
				[PROVIDER_EVENTS_TOKEN_ENV]: "token",
				[PROVIDER_EVENTS_PORT_ENV]: "eighty",
			}),
		).toThrow(PROVIDER_EVENTS_PORT_ENV);
		expect(() =>
			resolveProviderEventIngestEnv({
				[PROVIDER_EVENTS_TOKEN_ENV]: "token",
				[PROVIDER_EVENTS_PORT_ENV]: "70000",
			}),
		).toThrow(PROVIDER_EVENTS_PORT_ENV);
	});
});
