import { afterEach, describe, expect, test } from "bun:test";
import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	readdirSync,
	rmSync,
	statSync,
	utimesSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	ProviderEventStore,
	providerEventFileName,
	providerEventsDir,
	providerUsageFileName,
	startProviderEventStream,
	validateProviderUsageSnapshot,
	type ProviderEventStreamHandle,
	type ProviderEventStreamOptions,
	type ProviderMetadataEventV1,
	type ProviderUsageSnapshotV1,
} from "../src/provider-events";

const dirs: string[] = [];

afterEach(() => {
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(prefix: string): string {
	const dir = mkdtempSync(join(tmpdir(), prefix));
	dirs.push(dir);
	return dir;
}

function writeFile(file: string, content: string, mode = 0o600): string {
	writeFileSync(file, content, { mode });
	return file;
}

function tlsFixture(root: string): { caFile: string; certFile: string; keyFile: string; pinFile: string } {
	return {
		caFile: writeFile(join(root, "ca.pem"), "test-ca"),
		certFile: writeFile(join(root, "client.crt"), "test-client-cert"),
		keyFile: writeFile(join(root, "client.key"), "test-client-key"),
		pinFile: writeFile(join(root, "server.pin"), "a".repeat(64)),
	};
}

function baseEvent(overrides: Record<string, unknown> = {}): ProviderMetadataEventV1 {
	return {
		v: 1,
		event: "request.start",
		eventId: "event-1",
		clientRequestId: "client-request-1",
		relayRequestId: "relay-request-1",
		provider: "openai-codex",
		model: "gpt-6",
		...overrides,
	} as ProviderMetadataEventV1;
}

function usageSnapshot(overrides: Record<string, unknown> = {}): ProviderUsageSnapshotV1 {
	return {
		v: 1,
		event: "usage.snapshot",
		provider: "openai-codex",
		fetchedAt: 1_700_000_100_000,
		account: { email: "user@example.com", accountId: "acct-1" },
		limits: [
			{
				id: "five-hour",
				label: "5h",
				window: { id: "five-hour", label: "5-hour window", resetsAt: 1_700_003_600_000 },
				usedFraction: 0.42,
				status: "ok",
			},
			{ id: "weekly", label: "Week", usedFraction: 0.7, status: "warning" },
		],
		...overrides,
	} as ProviderUsageSnapshotV1;
}

function sseFrame(event: unknown): string {
	return `data: ${JSON.stringify(event)}\n\n`;
}

function sseResponse(frames: string[]): Response {
	const encoder = new TextEncoder();
	const body = new ReadableStream<Uint8Array>({
		start(controller) {
			for (const frame of frames) controller.enqueue(encoder.encode(frame));
			controller.close();
		},
	});
	return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}

interface FetchCall {
	url: string;
	init: BunFetchRequestInit;
}

function queuedFetch(...responses: Array<Response | (() => Response | Promise<Response>)>): {
	fetchImpl: NonNullable<ProviderEventStreamOptions["fetch"]>;
	calls: FetchCall[];
} {
	const calls: FetchCall[] = [];
	const queue = [...responses];
	const fetchImpl: NonNullable<ProviderEventStreamOptions["fetch"]> = async (input, init) => {
		calls.push({ url: input, init });
		const next = queue.shift();
		if (next === undefined) throw new Error("test fetch queue is empty");
		return typeof next === "function" ? next() : next;
	};
	return { fetchImpl, calls };
}

async function waitFor(check: () => boolean, timeoutMs = 5_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (check()) return;
		await Bun.sleep(5);
	}
	throw new Error("condition was not met before the timeout");
}

function readFileSafe(file: string): string | undefined {
	try {
		return readFileSync(file, "utf8");
	} catch {
		return undefined;
	}
}

describe("provider event SSE subscriber", () => {
	test("subscribes with the external URL, mTLS files and token, then writes a validated event", async () => {
		const root = tempDir("provider-events-sse-");
		const tls = tlsFixture(root);
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const token = "edge-model-token-secret";
		const event = baseEvent({
			startedAt: 1_700_000_000_000,
			account: { email: "user@example.com", accountId: "acct-1", credentialId: 7 },
			usage: { input: 10, output: 4, cacheRead: 2, cacheWrite: 0, totalTokens: 16, costUsd: 0.001 },
			requestBytes: 1_024,
		});
		const { fetchImpl, calls } = queuedFetch(sseResponse([": keepalive\n\n", sseFrame(event)]));
		const events: ProviderMetadataEventV1[] = [];
		const errors: string[] = [];
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example/gw",
			token,
			tls,
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onEvent: received => {
				events.push(received);
				void store.write(received);
				handle?.stop();
			},
			onError: error => errors.push(error.message),
		});
		const file = join(store.dir, providerEventFileName(event.clientRequestId));
		await waitFor(() => readFileSafe(file) !== undefined);
		handle?.stop();
		await handle?.done;

		expect(events).toEqual([event]);
		// Keepalive comments are not events and are not errors.
		expect(errors).toEqual([]);
		expect(calls).toHaveLength(1);
		expect(calls[0]!.url).toBe("https://relay.example/gw/v1/provider-events");
		const headers = new Headers(calls[0]!.init.headers);
		expect(headers.get("authorization")).toBe(`Bearer ${token}`);
		expect(headers.get("accept")).toBe("text/event-stream");
		expect(calls[0]!.init.method).toBe("GET");
		expect(calls[0]!.init.proxy).toBe("");
		expect(calls[0]!.init.timeout).toBe(false);
		const tlsOptions = calls[0]!.init.tls as
			| { ca?: unknown; cert?: unknown; key?: unknown; checkServerIdentity?: unknown }
			| undefined;
		expect(tlsOptions?.ca).toBeDefined();
		expect(tlsOptions?.cert).toBeDefined();
		expect(tlsOptions?.key).toBeDefined();
		expect(typeof tlsOptions?.checkServerIdentity).toBe("function");

		const text = readFileSafe(file)!;
		expect(JSON.parse(text)).toEqual(event);
		expect(statSync(file).mode & 0o777).toBe(0o600);
		expect(text).not.toContain(token);
		expect(text).not.toContain("prompt");
	});

	test("merges request.start and request.end into one sidecar record", async () => {
		const root = tempDir("provider-events-merge-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const start = baseEvent({
			event: "request.start",
			startedAt: 1_000,
			account: { email: "user@example.com" },
			usage: { input: 10, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 10 },
		});
		const end = baseEvent({
			event: "request.end",
			eventId: "event-2",
			endedAt: 1_250,
			durationMs: 250,
			ttftMs: 80,
			status: 200,
			stopReason: "stop",
			providerRequestId: "provider-request-1",
			usage: { input: 10, output: 5, cacheRead: 4, cacheWrite: 0, totalTokens: 19, costUsd: 0.002 },
		});
		const { fetchImpl } = queuedFetch(sseResponse([sseFrame(start), sseFrame(end)]));
		const events: ProviderMetadataEventV1[] = [];
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token: "token",
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onEvent: received => {
				events.push(received);
				void store.write(received);
				if (events.length === 2) handle?.stop();
			},
		});
		const file = join(store.dir, providerEventFileName(start.clientRequestId));
		await waitFor(() => {
			const text = readFileSafe(file);
			if (text === undefined) return false;
			try {
				return JSON.parse(text).event === "request.end";
			} catch {
				return false;
			}
		});
		handle?.stop();
		await handle?.done;

		const merged = JSON.parse(readFileSafe(file)!) as ProviderMetadataEventV1;
		expect(merged.event).toBe("request.end");
		expect(merged.eventId).toBe("event-2");
		expect(merged.startedAt).toBe(1_000);
		expect(merged.endedAt).toBe(1_250);
		expect(merged.durationMs).toBe(250);
		expect(merged.status).toBe(200);
		expect(merged.account).toEqual({ email: "user@example.com" });
		expect(merged.usage).toEqual({
			input: 10,
			output: 5,
			cacheRead: 4,
			cacheWrite: 0,
			totalTokens: 19,
			costUsd: 0.002,
		});
	});

	test("rejects forbidden fields without writing or echoing them", async () => {
		const root = tempDir("provider-events-forbidden-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const forbidden = [
			{ ...baseEvent({ eventId: "bad-1" }), prompt: "PROMPT-SECRET" },
			{ ...baseEvent({ eventId: "bad-2" }), messages: [{ role: "user", content: "MESSAGE-SECRET" }] },
			{ ...baseEvent({ eventId: "bad-3" }), Authorization: "Bearer AUTH-SECRET" },
			{
				...baseEvent({ eventId: "bad-4" }),
				usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2, refreshToken: "REFRESH-SECRET" },
			},
		];
		const valid = baseEvent({ eventId: "good" });
		const frames = [...forbidden.map(event => sseFrame(event)), sseFrame(valid)];
		const { fetchImpl } = queuedFetch(sseResponse(frames));
		const errors: Array<{ message: string }> = [];
		const accepted: ProviderMetadataEventV1[] = [];
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token: "token",
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onEvent: received => {
				accepted.push(received);
				void store.write(received);
				handle?.stop();
			},
			onError: error => errors.push({ message: error.message }),
		});
		const file = join(store.dir, providerEventFileName(valid.clientRequestId));
		await waitFor(() => readFileSafe(file) !== undefined);
		handle?.stop();
		await handle?.done;

		expect(accepted.map(event => event.eventId)).toEqual(["good"]);
		expect(errors.length).toBeGreaterThanOrEqual(forbidden.length);
		const errorText = JSON.stringify(errors);
		expect(errorText).not.toContain("SECRET");
		const text = readFileSafe(file)!;
		expect(text).not.toContain("SECRET");
		expect(
			readdirSync(store.dir)
				.filter(name => name !== "usage")
				.sort(),
		).toEqual([providerEventFileName(valid.clientRequestId)]);

		// The sidecar writer validates independently of the SSE client.
		await expect(
			store.write({ ...baseEvent({ clientRequestId: "direct" }), toolResult: "TOOL-SECRET" } as never),
		).rejects.toThrow(/forbidden/);
		expect(readFileSafe(join(store.dir, providerEventFileName("direct")))).toBeUndefined();
	});

	test("reconnects with backoff after a failed HTTP response", async () => {
		const root = tempDir("provider-events-reconnect-");
		const token = "reconnect-token-secret";
		const event = baseEvent();
		const { fetchImpl, calls } = queuedFetch(new Response("down", { status: 503 }), sseResponse([sseFrame(event)]));
		const errors: Array<{ message: string; status?: number }> = [];
		const accepted: ProviderMetadataEventV1[] = [];
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token,
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 10,
			onEvent: received => {
				accepted.push(received);
				handle?.stop();
			},
			onError: error => errors.push({ message: error.message, status: error.status }),
		});
		await waitFor(() => accepted.length === 1);
		handle?.stop();
		await handle?.done;

		expect(calls).toHaveLength(2);
		expect(errors[0]).toEqual({ message: "HTTP 503", status: 503 });
		expect(JSON.stringify(errors)).not.toContain(token);
		expect(JSON.stringify(errors)).not.toContain(event.clientRequestId);
		expect(handle?.status().connections).toBe(1);
		expect(handle?.status().state).toBe("stopped");
	});
});

describe("provider usage snapshots", () => {
	test("delivers a validated usage snapshot to onUsageSnapshot and persists it with safe modes", async () => {
		const root = tempDir("provider-usage-sse-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const snapshot = usageSnapshot();
		const received: ProviderUsageSnapshotV1[] = [];
		const errors: string[] = [];
		const request = baseEvent({ eventId: "after-usage" });
		const { fetchImpl } = queuedFetch(sseResponse([sseFrame(snapshot), sseFrame(request)]));
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token: "token",
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onUsageSnapshot: event => {
				received.push(event);
				void store.writeUsage(event);
			},
			onEvent: () => handle?.stop(),
			onError: error => errors.push(error.message),
		});
		const file = join(store.usageDir, providerUsageFileName(snapshot));
		await waitFor(() => readFileSafe(file) !== undefined);
		handle?.stop();
		await handle?.done;

		expect(received).toEqual([snapshot]);
		expect(errors).toEqual([]);
		expect(readdirSync(store.usageDir)).toEqual([providerUsageFileName(snapshot)]);
		expect(JSON.parse(readFileSafe(file)!)).toEqual(snapshot);
		expect(statSync(file).mode & 0o777).toBe(0o600);
		expect(statSync(store.usageDir).mode & 0o777).toBe(0o700);
	});

	test("accepts usage snapshots without an observer and keeps request events flowing", async () => {
		const root = tempDir("provider-usage-no-callback-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const request = baseEvent({ clientRequestId: "after-usage" });
		const accepted: ProviderMetadataEventV1[] = [];
		const errors: string[] = [];
		const { fetchImpl } = queuedFetch(sseResponse([sseFrame(usageSnapshot()), sseFrame(request)]));
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token: "token",
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onEvent: received => {
				accepted.push(received);
				void store.write(received);
				handle?.stop();
			},
			onError: error => errors.push(error.message),
		});
		const file = join(store.dir, providerEventFileName(request.clientRequestId));
		await waitFor(() => readFileSafe(file) !== undefined);
		handle?.stop();
		await handle?.done;

		expect(accepted).toEqual([request]);
		expect(errors).toEqual([]);
		expect(readdirSync(store.usageDir)).toEqual([]);
	});

	test("rejects invalid and forbidden usage snapshots without persisting or echoing values", async () => {
		const root = tempDir("provider-usage-reject-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		await store.start();
		const good = usageSnapshot();
		const bad: unknown[] = [
			{ ...good, extra: "UNKNOWN-SECRET" },
			{ ...good, v: 2 },
			{ ...good, fetchedAt: -1 },
			{ ...good, fetchedAt: "yesterday" },
			{ ...good, account: "ACCOUNT-SECRET" },
			{ ...good, account: { ...good.account, refreshToken: "REFRESH-SECRET" } },
			{ ...good, limits: { id: "five-hour" } },
			{ ...good, limits: [{ id: "five-hour" }] },
			{ ...good, limits: [{ id: "five-hour", label: "5h", usedFraction: -0.2 }] },
			{ ...good, limits: [{ id: "five-hour", label: "5h", usedFraction: "0.5" }] },
			{ ...good, limits: [{ id: "five-hour", label: "5h", status: "critical" }] },
			{ ...good, limits: [{ id: "five-hour", label: "5h", window: { id: "w", label: "w", resetsAt: -5 } }] },
			{ ...good, limits: [{ id: "five-hour", label: "5h", window: { id: "w", label: "w", body: "BODY-SECRET" } }] },
			{ ...good, prompt: "PROMPT-SECRET" },
		];
		const request = baseEvent({ clientRequestId: "stop" });
		const frames = [...bad.map(event => sseFrame(event)), sseFrame(request)];
		const received: ProviderUsageSnapshotV1[] = [];
		const errors: string[] = [];
		const { fetchImpl } = queuedFetch(sseResponse(frames));
		let handle: ProviderEventStreamHandle | undefined;
		handle = startProviderEventStream({
			remote: "https://relay.example",
			token: "token",
			tls: tlsFixture(root),
			fetch: fetchImpl,
			initialBackoffMs: 5,
			maxBackoffMs: 20,
			onUsageSnapshot: event => received.push(event),
			onEvent: () => handle?.stop(),
			onError: error => errors.push(error.message),
		});
		await waitFor(() => handle?.status().state === "stopped");
		await handle?.done;

		expect(received).toEqual([]);
		expect(errors.length).toBeGreaterThanOrEqual(bad.length);
		expect(JSON.stringify(errors)).not.toContain("SECRET");
		expect(readdirSync(store.usageDir)).toEqual([]);

		// The store rejects independently of the SSE client.
		await expect(
			store.writeUsage({
				...good,
				limits: [{ id: "five-hour", label: "5h", window: { id: "w", label: "w", body: "BODY-SECRET" } }],
			} as never),
		).rejects.toThrow(/forbidden/);
		expect(readdirSync(store.usageDir)).toEqual([]);
		expect(() =>
			validateProviderUsageSnapshot({ ...good, limits: [{ id: "x", label: "x", usedFraction: -1 }] }),
		).toThrow(/invalid numeric/);
	});

	test("uses a deterministic file name and replaces a redelivered snapshot instead of duplicating it", async () => {
		const root = tempDir("provider-usage-name-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events") });
		const snapshot = usageSnapshot();
		const name = providerUsageFileName(snapshot);
		expect(
			providerUsageFileName({
				...snapshot,
				limits: snapshot.limits.map(limit => ({ ...limit, label: "relabelled", usedFraction: 0.99 })),
			}),
		).toBe(name);
		expect(providerUsageFileName({ ...snapshot, fetchedAt: snapshot.fetchedAt + 1 })).not.toBe(name);
		expect(providerUsageFileName({ ...snapshot, limits: [snapshot.limits[0]!] })).not.toBe(name);
		expect(providerUsageFileName({ ...snapshot, account: { email: "other@example.com" } })).not.toBe(name);

		await store.writeUsage(snapshot);
		await store.writeUsage(snapshot);
		await store.writeUsage({
			...snapshot,
			limits: snapshot.limits.map(limit => ({ ...limit, usedFraction: 0.9 })),
		});
		expect(readdirSync(store.usageDir)).toEqual([name]);
		const persisted = JSON.parse(readFileSafe(join(store.usageDir, name))!) as ProviderUsageSnapshotV1;
		expect(persisted.limits[0]!.usedFraction).toBe(0.9);
		expect(persisted.limits[1]!.usedFraction).toBe(0.9);
	});

	test("cleans usage files and temp files older than 7 days on startup", async () => {
		const home = tempDir("provider-usage-retention-");
		const env = { HOME: home, PI_CODING_AGENT_DIR: join(home, "agent") };
		const dir = providerEventsDir(env);
		const usageDir = join(dir, "usage");
		mkdirSync(usageDir, { recursive: true, mode: 0o700 });
		const oldJson = writeFile(join(usageDir, "usage-old.json"), "{}");
		const oldTemp = writeFile(join(usageDir, ".usage-old.tmp"), "partial");
		const fresh = writeFile(join(usageDir, "usage-fresh.json"), "{}");
		const oldTime = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
		utimesSync(oldJson, oldTime, oldTime);
		utimesSync(oldTemp, oldTime, oldTime);

		const store = new ProviderEventStore({ env });
		await store.start();
		expect(readFileSafe(oldJson)).toBeUndefined();
		expect(readFileSafe(oldTemp)).toBeUndefined();
		expect(readFileSafe(fresh)).toBe("{}");
		expect(statSync(usageDir).mode & 0o777).toBe(0o700);
	});

	test("refuses a usage snapshot that would exceed the size cap and leaves no temp files", async () => {
		const root = tempDir("provider-usage-cap-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events"), maxBytes: 100 });
		await store.start();
		await expect(store.writeUsage(usageSnapshot())).rejects.toThrow(/size cap/);
		expect(readdirSync(store.usageDir)).toEqual([]);
	});
});

describe("provider event sidecar", () => {
	test("uses the agent dir, enforces mode 600 files and cleans 7-day retention on startup", async () => {
		const home = tempDir("provider-events-home-");
		const env = { HOME: home, PI_CODING_AGENT_DIR: join(home, "agent") };
		const dir = providerEventsDir(env);
		expect(dir).toBe(join(home, "agent", "provider-events"));
		expect(providerEventsDir({ HOME: home })).toBe(join(home, ".omp", "agent", "provider-events"));

		mkdirSync(dir, { recursive: true });
		const oldFile = writeFile(join(dir, "old.json"), "{}");
		const oldTemp = writeFile(join(dir, ".crashed.tmp"), "partial");
		const freshFile = writeFile(join(dir, "fresh.json"), "{}");
		const oldTime = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
		utimesSync(oldFile, oldTime, oldTime);
		utimesSync(oldTemp, oldTime, oldTime);

		const store = new ProviderEventStore({ env });
		await store.start();
		expect(readFileSafe(oldFile)).toBeUndefined();
		expect(readFileSafe(oldTemp)).toBeUndefined();
		expect(readFileSafe(freshFile)).toBe("{}");
		expect(statSync(dir).mode & 0o777).toBe(0o700);

		const event = baseEvent({ clientRequestId: "default-path" });
		await store.write(event);
		const file = join(dir, providerEventFileName(event.clientRequestId));
		expect(JSON.parse(readFileSafe(file)!)).toEqual(event);
		expect(statSync(file).mode & 0o777).toBe(0o600);
	});

	test("qualifies bare legacy request providers without touching usage snapshots", async () => {
		const home = tempDir("provider-events-qualify-");
		const store = new ProviderEventStore({ env: { HOME: home, PI_CODING_AGENT_DIR: join(home, "agent") } });
		const event = baseEvent({ clientRequestId: "legacy-request" });
		await store.write(event);
		const snapshot = usageSnapshot({ provider: "host-uk" });
		await store.writeUsage(snapshot);

		await store.qualifyBareProviders("host-uk");
		const file = join(store.dir, providerEventFileName(event.clientRequestId));
		expect(JSON.parse(readFileSafe(file)!).provider).toBe("host-uk/openai-codex");

		// Idempotent: a second pass never double-qualifies.
		await store.qualifyBareProviders("host-uk");
		expect(JSON.parse(readFileSafe(file)!).provider).toBe("host-uk/openai-codex");

		const usageFile = join(store.usageDir, providerUsageFileName(snapshot));
		expect(JSON.parse(readFileSafe(usageFile)!).provider).toBe("host-uk");
	});

	test("refuses an event that would exceed the 64 KiB style size cap", async () => {
		const root = tempDir("provider-events-cap-");
		const store = new ProviderEventStore({ dir: join(root, "provider-events"), maxBytes: 512 });
		const event = baseEvent({
			provider: "p".repeat(400),
			model: "m".repeat(400),
		});
		await expect(store.write(event)).rejects.toThrow(/size cap/);
		expect(readdirSync(store.dir).filter(name => name !== "usage")).toEqual([]);
	});
});
