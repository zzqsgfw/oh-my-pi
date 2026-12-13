import { createHash } from "node:crypto";
import { describe, expect, it, spyOn } from "bun:test";
import {
	buildProviderMetadataAccount,
	createHttpProviderMetadataSink,
	createProviderMetadataSinkFromEnv,
	type ProviderMetadataAccountSource,
	type ProviderMetadataEventV1,
	type ProviderMetadataOutboundEvent,
	type ProviderMetadataSink,
	providerUsageSnapshotFromReport,
	type ProviderUsageSnapshotV1,
	resolveProviderMetadataAccount,
	startProviderUsageSnapshotPublisher,
} from "@oh-my-pi/pi-ai/auth-gateway/provider-metadata";
import type { Context } from "@oh-my-pi/pi-ai/types";
import type { UsageReport } from "@oh-my-pi/pi-ai/usage";
import { startMockGateway } from "./helpers/tai7";

const context: Context = {
	systemPrompt: ["SECRET-SYSTEM-PROMPT"],
	messages: [{ role: "user", content: "SECRET-USER-PROMPT", timestamp: 0 }],
};

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CLIENT_REQUEST_ID = "client-call-0123456789abcdef";
const CLIENT_TOKEN = "scoped-client-token";
const FORBIDDEN_EVENT_KEYS = [
	"prompt",
	"response",
	"content",
	"messages",
	"toolArgs",
	"toolResult",
	"authorization",
	"accessToken",
	"refreshToken",
	"token",
	"body",
	"headers",
	"request",
];

function capturingSink(): { sink: ProviderMetadataSink; events: ProviderMetadataEventV1[] } {
	const events: ProviderMetadataEventV1[] = [];
	return {
		sink: {
			emit: event => {
				if (event.event !== "usage.snapshot") events.push(event);
			},
		},
		events,
	};
}

function sampleEvent(overrides: Partial<ProviderMetadataEventV1> = {}): ProviderMetadataEventV1 {
	return {
		v: 1,
		event: "request.start",
		eventId: "event-1",
		clientRequestId: "client-1",
		relayRequestId: "relay-1",
		provider: "mock",
		model: "mock-model",
		startedAt: 1,
		...overrides,
	};
}

describe("auth-gateway provider metadata events", () => {
	it("emits start/end for a pi-native call with the client's correlation id and no body content", async () => {
		const { sink, events } = capturingSink();
		const digest = createHash("sha256").update(CLIENT_TOKEN).digest("hex");
		await using gw = await startMockGateway(
			{
				responses: [
					{
						content: ["SECRET-ASSISTANT-TEXT"],
						usage: { input: 4, output: 2, totalTokens: 6 },
						responseRequestId: "provider-request-1",
					},
				],
			},
			{
				providerMetadata: sink,
				clients: [{ name: "trace-client", tokenSha256: digest, models: ["mock/*"] }],
			},
		);

		const response = await gw.post(
			"/v1/pi/stream",
			{ modelId: "mock-model", context, stream: false },
			{ Authorization: `Bearer ${CLIENT_TOKEN}`, "x-omp-client-request-id": CLIENT_REQUEST_ID },
		);
		expect(response.status).toBe(200);
		await response.json();

		expect(events.map(event => event.event)).toEqual(["request.start", "request.end"]);
		const [start, end] = events;
		expect(start).toMatchObject({
			v: 1,
			eventId: expect.any(String),
			clientRequestId: CLIENT_REQUEST_ID,
			relayRequestId: expect.stringMatching(UUID_PATTERN),
			provider: "mock",
			model: "mock-model",
			clientId: "trace-client",
			startedAt: expect.any(Number),
		});
		expect(start).not.toHaveProperty("status");
		expect(start).not.toHaveProperty("usage");
		expect(start).not.toHaveProperty("endedAt");
		expect(end).toMatchObject({
			event: "request.end",
			clientRequestId: CLIENT_REQUEST_ID,
			relayRequestId: start?.relayRequestId,
			provider: "mock",
			model: "mock-model",
			clientId: "trace-client",
			startedAt: start?.startedAt,
			endedAt: expect.any(Number),
			status: 200,
			stopReason: "stop",
			providerRequestId: "provider-request-1",
			usage: { input: 4, output: 2, cacheRead: 0, cacheWrite: 0, totalTokens: 6, costUsd: 0 },
		});
		expect(end?.eventId).not.toBe(start?.eventId);

		// Metadata is payload-free: request/response text must never appear.
		const serialized = JSON.stringify(events);
		expect(serialized).not.toContain("SECRET-ASSISTANT-TEXT");
		expect(serialized).not.toContain("SECRET-USER-PROMPT");
		expect(serialized).not.toContain("SECRET-SYSTEM-PROMPT");
		for (const event of events) {
			for (const key of FORBIDDEN_EVENT_KEYS) expect(event).not.toHaveProperty(key);
		}
	});

	it("falls back to a generated UUID for an absent or malformed correlation header", async () => {
		const { sink, events } = capturingSink();
		await using gw = await startMockGateway({ responses: [{ content: ["ok"] }] }, { providerMetadata: sink });

		const response = await gw.post(
			"/v1/pi/stream",
			{ modelId: "mock-model", context, stream: false },
			{ "x-omp-client-request-id": "bad id with spaces; drop table" },
		);
		expect(response.status).toBe(200);
		await response.json();

		expect(events).toHaveLength(2);
		for (const event of events) {
			expect(event.clientRequestId).toMatch(UUID_PATTERN);
			expect(event.clientRequestId).not.toBe("bad id with spaces; drop table");
		}
	});

	it("classifies error turns without copying the provider message", async () => {
		const { sink, events } = capturingSink();
		await using gw = await startMockGateway(
			{ responses: [{ throw: "429 rate limit exceeded: SECRET-PROVIDER-BODY" }] },
			{ providerMetadata: sink },
		);

		const response = await gw.post(
			"/v1/pi/stream",
			{ modelId: "mock-model", context, stream: false },
			{ "x-omp-client-request-id": CLIENT_REQUEST_ID },
		);
		expect(response.status).toBe(429);
		await response.json();

		expect(events).toHaveLength(2);
		const end = events[1];
		expect(end).toMatchObject({
			event: "request.end",
			status: 429,
			errorClass: "rate_limit_error",
			stopReason: "error",
		});
		expect(end).not.toHaveProperty("errorMessage");
		expect(JSON.stringify(events)).not.toContain("SECRET-PROVIDER-BODY");
	});

	it("attributes the stored credential/account and reports usage", async () => {
		const { sink, events } = capturingSink();
		await using gw = await startMockGateway(
			{
				responses: [
					{
						content: ["ok"],
						usage: { input: 7, output: 3, cacheRead: 2, cacheWrite: 1, totalTokens: 13 },
					},
				],
			},
			// No runtime key: resolve the stored credential so it carries a credentialId.
			{ keys: {}, providerMetadata: sink },
		);
		await gw.storage.credentials.set("mock", { type: "api_key", key: "stored-key" });
		const accounts = spyOn(gw.storage.oauth, "accounts").mockImplementation(provider =>
			provider === "mock"
				? [
						{
							position: 0,
							credentialId: 1,
							accountId: "stored-account",
							email: "user@example.com",
							active: false,
						},
					]
				: [],
		);
		try {
			const response = await gw.post(
				"/v1/pi/stream",
				{ modelId: "mock-model", context, stream: false },
				{ "x-omp-client-request-id": CLIENT_REQUEST_ID },
			);
			expect(response.status).toBe(200);
			await response.json();
		} finally {
			accounts.mockRestore();
		}

		expect(events).toHaveLength(2);
		expect(events[0]?.account).toEqual({
			email: "user@example.com",
			accountId: "stored-account",
			credentialId: 1,
		});
		expect(events[1]?.usage).toEqual({
			input: 7,
			output: 3,
			cacheRead: 2,
			cacheWrite: 1,
			totalTokens: 13,
			costUsd: 0,
		});
	});

	it("never lets a throwing sink fail the request", async () => {
		const sink: ProviderMetadataSink = {
			emit: () => {
				throw new Error("sink crashed");
			},
		};
		await using gw = await startMockGateway(
			{ responses: [{ content: ["still served"] }] },
			{ providerMetadata: sink },
		);
		const response = await gw.post("/v1/pi/stream", { modelId: "mock-model", context, stream: false });
		expect(response.status).toBe(200);
		expect(JSON.stringify(await response.json())).toContain("still served");
	});
});

describe("provider metadata sink configuration", () => {
	it("stays disabled unless both env vars are set", () => {
		expect(createProviderMetadataSinkFromEnv({})).toBeUndefined();
		expect(
			createProviderMetadataSinkFromEnv({ OMP_PROVIDER_EVENTS_URL: "http://127.0.0.1:1/internal/provider-events" }),
		).toBeUndefined();
		expect(createProviderMetadataSinkFromEnv({ OMP_PROVIDER_EVENTS_TOKEN: "token" })).toBeUndefined();
		const sink = createProviderMetadataSinkFromEnv({
			OMP_PROVIDER_EVENTS_URL: "http://127.0.0.1:1/internal/provider-events",
			OMP_PROVIDER_EVENTS_TOKEN: "token",
		});
		expect(typeof sink?.emit).toBe("function");
	});

	it("posts one sanitized JSON event and never retries a failure", async () => {
		const calls: Array<{ url: string; init?: RequestInit }> = [];
		const sink = createHttpProviderMetadataSink({
			url: "http://127.0.0.1:9/internal/provider-events",
			token: "events-token",
			timeoutMs: 10,
			fetch: (async (input: string | URL | Request, init?: RequestInit) => {
				calls.push({ url: String(input), init });
				throw new Error("edge down");
			}) as unknown as typeof fetch,
		});

		const event = {
			...sampleEvent({
				event: "request.end",
				status: 200,
				usage: { input: 1, output: 2, cacheRead: 0, cacheWrite: 0, totalTokens: 3, costUsd: 0.5 },
			}),
			prompt: "SECRET-PROMPT",
			response: "SECRET-RESPONSE",
		} as ProviderMetadataEventV1;
		expect(() => sink.emit(event)).not.toThrow();
		expect(() => sink.emit(sampleEvent({ eventId: "event-2" }))).not.toThrow();
		await Bun.sleep(0);

		expect(calls).toHaveLength(2);
		expect(calls[0]?.url).toBe("http://127.0.0.1:9/internal/provider-events");
		const headers = new Headers(calls[0]?.init?.headers);
		expect(headers.get("authorization")).toBe("Bearer events-token");
		expect(headers.get("content-type")).toBe("application/json");
		expect(calls[0]?.init?.method).toBe("POST");
		expect(calls[0]?.init?.signal).toBeInstanceOf(AbortSignal);
		const body = JSON.parse(String(calls[0]?.init?.body)) as Record<string, unknown>;
		expect(body).toMatchObject({
			v: 1,
			event: "request.end",
			eventId: "event-1",
			clientRequestId: "client-1",
			relayRequestId: "relay-1",
			usage: { input: 1, output: 2, cacheRead: 0, cacheWrite: 0, totalTokens: 3, costUsd: 0.5 },
		});
		expect(body).not.toHaveProperty("prompt");
		expect(body).not.toHaveProperty("response");
		expect(JSON.stringify(body)).not.toContain("SECRET");
	});

	it("refuses non-loopback endpoints so the events token cannot be sent to a remote host", () => {
		expect(() =>
			createHttpProviderMetadataSink({ url: "https://edge.example.com/internal/provider-events", token: "t" }),
		).toThrow(/loopback/);
		expect(() => createHttpProviderMetadataSink({ url: "http://127.0.0.1:1/x", token: " " })).toThrow(/token/);
	});
});

describe("provider metadata account helpers", () => {
	it("prefers the selected OAuth identity and only fills the stored email", () => {
		expect(
			buildProviderMetadataAccount(
				{ credentialId: 9, oauthIdentity: { accountId: "selected-account", orgId: "org-1" } },
				{ email: "user@example.com", accountId: "stored-account" },
			),
		).toEqual({
			email: "user@example.com",
			accountId: "selected-account",
			orgId: "org-1",
			credentialId: 9,
		});
		expect(buildProviderMetadataAccount({}, undefined)).toBeUndefined();
	});

	it("looks up stored accounts by credential id with a short-lived cache", () => {
		let reads = 0;
		const source: ProviderMetadataAccountSource = {
			oauth: {
				accounts: () => {
					reads++;
					return [{ credentialId: 3, email: "a@example.com", accountId: "acct-a" }];
				},
			},
		};
		expect(resolveProviderMetadataAccount(source, "mock", 3)).toEqual({
			email: "a@example.com",
			accountId: "acct-a",
		});
		expect(resolveProviderMetadataAccount(source, "mock", 3)).toEqual({
			email: "a@example.com",
			accountId: "acct-a",
		});
		expect(resolveProviderMetadataAccount(source, "mock", 4)).toBeUndefined();
		expect(reads).toBe(1);
		expect(resolveProviderMetadataAccount(undefined, "mock", 3)).toBeUndefined();
	});
});

const SNAPSHOT_FETCHED_AT = Date.UTC(2026, 0, 2, 3, 4, 5);
const SNAPSHOT_RESETS_AT = SNAPSHOT_FETCHED_AT + 24 * 60 * 60 * 1_000;

/** A realistic monthly quota report, including payloads the wire must never carry. */
function monthlyUsageReport(overrides: Partial<UsageReport> = {}): UsageReport {
	return {
		provider: "mock",
		fetchedAt: SNAPSHOT_FETCHED_AT,
		limits: [
			{
				id: "monthly",
				label: "Monthly",
				scope: { provider: "mock", windowId: "monthly", shared: true },
				window: {
					id: "monthly",
					label: "Monthly",
					durationMs: 30 * 24 * 60 * 60 * 1_000,
					resetsAt: SNAPSHOT_RESETS_AT,
				},
				amount: { used: 61, limit: 100, remaining: 39, unit: "percent" },
				status: "warning",
				modelUsages: [{ modelId: "mock-model", usedPercentage: 61 }],
				notes: ["SECRET-LIMIT-NOTE"],
			},
		],
		metadata: {
			email: "user@example.com",
			accountId: "acct-1",
			orgId: "org-1",
			credentialId: 7,
			subscriptionPlan: "Max",
		},
		resetCredits: { availableCount: 1, credits: [{ id: "SECRET-CREDIT" }] },
		notes: ["SECRET-REPORT-NOTE"],
		raw: { body: "SECRET-RAW-PAYLOAD" },
		...overrides,
	};
}

async function waitFor(condition: () => boolean, timeoutMs = 2_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error("timed out waiting for condition");
		await Bun.sleep(2);
	}
}

describe("provider usage snapshot producer", () => {
	it("maps a monthly report to a 0.61 limit with account metadata only", () => {
		const snapshot = providerUsageSnapshotFromReport(monthlyUsageReport());
		expect(snapshot).toEqual({
			v: 1,
			event: "usage.snapshot",
			provider: "mock",
			fetchedAt: SNAPSHOT_FETCHED_AT,
			account: {
				email: "user@example.com",
				accountId: "acct-1",
				orgId: "org-1",
				credentialId: 7,
			},
			limits: [
				{
					id: "monthly",
					label: "Monthly",
					window: { id: "monthly", label: "Monthly", resetsAt: SNAPSHOT_RESETS_AT },
					usedFraction: 0.61,
					status: "warning",
				},
			],
		});
		// modelUsages, notes, resetCredits, raw and provider metadata never travel.
		expect(snapshot).not.toHaveProperty("raw");
		expect(snapshot).not.toHaveProperty("notes");
		expect(snapshot).not.toHaveProperty("resetCredits");
		expect(JSON.stringify(snapshot)).not.toContain("SECRET");
	});

	it("fills a sparse account from the stored credential identity", () => {
		const snapshot = providerUsageSnapshotFromReport(
			monthlyUsageReport({ provider: "antigravity-cli", metadata: { credentialId: 3 } }),
			{
				oauth: {
					accounts: () => [{ credentialId: 3, email: "user@example.test", accountId: "acct-example-0001" }],
				},
			},
		);
		expect(snapshot?.account).toEqual({
			email: "user@example.test",
			accountId: "acct-example-0001",
			credentialId: 3,
		});
	});

	it("omits wrong-typed account fields and produces no event for empty limits", () => {
		const snapshot = providerUsageSnapshotFromReport(
			monthlyUsageReport({
				metadata: { email: 42, accountId: "acct-1", orgId: null, credentialId: "7" },
			}),
		);
		expect(snapshot?.account).toEqual({ accountId: "acct-1" });
		expect(providerUsageSnapshotFromReport(monthlyUsageReport({ limits: [] }))).toBeUndefined();
	});

	it("posts only the usage-snapshot allow-list, even when the input carries extra keys", async () => {
		const calls: Array<{ url: string; init?: RequestInit }> = [];
		const sink = createHttpProviderMetadataSink({
			url: "http://127.0.0.1:9/internal/provider-events",
			token: "events-token",
			fetch: (async (input: string | URL | Request, init?: RequestInit) => {
				calls.push({ url: String(input), init });
				return new Response(null, { status: 204 });
			}) as unknown as typeof fetch,
		});
		const snapshot: ProviderUsageSnapshotV1 = {
			v: 1,
			event: "usage.snapshot",
			provider: "mock",
			fetchedAt: SNAPSHOT_FETCHED_AT,
			account: { email: "user@example.com", credentialId: 7 },
			limits: [
				{
					id: "monthly",
					label: "Monthly",
					window: { id: "monthly", label: "Monthly", resetsAt: SNAPSHOT_RESETS_AT },
					usedFraction: 0.61,
					status: "warning",
				},
			],
		};
		const dirty = {
			...snapshot,
			raw: { body: "SECRET-RAW-PAYLOAD" },
			notes: ["SECRET-NOTE"],
			resetCredits: { availableCount: 1 },
			body: "SECRET-BODY",
			accessToken: "SECRET-ACCESS-TOKEN",
			authorization: "Bearer SECRET-AUTHORIZATION",
		} as ProviderUsageSnapshotV1;

		expect(() => sink.emit(dirty)).not.toThrow();
		await Bun.sleep(0);

		expect(calls).toHaveLength(1);
		const body = JSON.parse(String(calls[0]?.init?.body)) as Record<string, unknown>;
		expect(body).toEqual(snapshot as unknown as Record<string, unknown>);
		expect(Object.keys(body).sort()).toEqual(["account", "event", "fetchedAt", "limits", "provider", "v"]);
		for (const key of ["raw", "notes", "resetCredits", "body", "accessToken", "authorization"]) {
			expect(body).not.toHaveProperty(key);
		}
		expect(JSON.stringify(body)).not.toContain("SECRET");
	});
});

describe("provider usage snapshot publisher", () => {
	it("publishes one event per non-empty report and skips empty reports", async () => {
		const events: ProviderMetadataOutboundEvent[] = [];
		let calls = 0;
		const publisher = startProviderUsageSnapshotPublisher({
			initialDelayMs: 1,
			intervalMs: 60_000,
			reports: async options => {
				calls++;
				expect(options.signal).toBeInstanceOf(AbortSignal);
				expect(options.signal).toBeInstanceOf(AbortSignal);
				return [monthlyUsageReport(), monthlyUsageReport({ limits: [] })];
			},
			sink: { emit: event => events.push(event) },
		});
		try {
			await waitFor(() => events.length > 0);
			await Bun.sleep(15);
			expect(calls).toBe(1);
			expect(events).toHaveLength(1);
			expect(events[0]).toMatchObject({
				v: 1,
				event: "usage.snapshot",
				provider: "mock",
				fetchedAt: SNAPSHOT_FETCHED_AT,
				limits: [{ id: "monthly", usedFraction: 0.61 }],
			});
		} finally {
			publisher.stop();
		}
	});

	it("never overlaps refreshes while a slow reports call is pending", async () => {
		let release!: (reports: UsageReport[] | null) => void;
		const pending = new Promise<UsageReport[] | null>(resolve => {
			release = resolve;
		});
		const events: ProviderMetadataOutboundEvent[] = [];
		let calls = 0;
		const publisher = startProviderUsageSnapshotPublisher({
			initialDelayMs: 1,
			intervalMs: 5,
			reports: () => {
				calls++;
				return calls === 1 ? pending : Promise.resolve([]);
			},
			sink: { emit: event => events.push(event) },
		});
		try {
			await waitFor(() => calls === 1);
			// Several intervals pass while the first fetch is still pending.
			await Bun.sleep(30);
			expect(calls).toBe(1);
			expect(events).toHaveLength(0);

			release([monthlyUsageReport()]);
			await waitFor(() => events.length === 1);
			await waitFor(() => calls >= 2);
		} finally {
			publisher.stop();
		}
	});

	it("stop clears the timer and aborts an in-flight reports call", async () => {
		let signal: AbortSignal | undefined;
		let release!: (reports: UsageReport[] | null) => void;
		const pending = new Promise<UsageReport[] | null>(resolve => {
			release = resolve;
		});
		const events: ProviderMetadataOutboundEvent[] = [];
		const publisher = startProviderUsageSnapshotPublisher({
			initialDelayMs: 1,
			intervalMs: 60_000,
			reports: options => {
				signal = options.signal;
				return pending;
			},
			sink: { emit: event => events.push(event) },
		});
		try {
			await waitFor(() => signal !== undefined);
			publisher.stop();
			expect(signal?.aborted).toBe(true);

			// A fetch settling after stop must not emit or re-arm the timer.
			release([monthlyUsageReport()]);
			await Bun.sleep(15);
			expect(events).toHaveLength(0);
		} finally {
			publisher.stop();
		}
	});

	it("stops before the initial delay without fetching", async () => {
		let calls = 0;
		const publisher = startProviderUsageSnapshotPublisher({
			initialDelayMs: 40,
			intervalMs: 10,
			reports: async () => {
				calls++;
				return [monthlyUsageReport()];
			},
			sink: { emit: () => {} },
		});
		publisher.stop();
		await Bun.sleep(80);
		expect(calls).toBe(0);
	});

	it("treats rejected or null reports as advisory and keeps scheduling", async () => {
		const events: ProviderMetadataOutboundEvent[] = [];
		let calls = 0;
		const publisher = startProviderUsageSnapshotPublisher({
			initialDelayMs: 1,
			intervalMs: 5,
			reports: async () => {
				calls++;
				if (calls === 1) throw new Error("usage upstream down");
				if (calls === 2) return null;
				return [monthlyUsageReport()];
			},
			sink: { emit: event => events.push(event) },
		});
		try {
			await waitFor(() => events.length === 1);
			expect(calls).toBeGreaterThanOrEqual(3);
			expect(events[0]).toMatchObject({ event: "usage.snapshot", provider: "mock" });
		} finally {
			publisher.stop();
		}
	});
});
