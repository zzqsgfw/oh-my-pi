/**
 * Edge WebSocket tool-bridge proxy tests.
 *
 * A disposable PKI (openssl) provides a CA, a server certificate with
 * SAN IP:127.0.0.1, and a client certificate. A fake loopback broker
 * (`Bun.serve` WebSocket) stands in for the real tool-broker; no external
 * network is touched. These tests cover mTLS + tools-token admission, token
 * namespace separation, exact-route matching, single-bridge policy,
 * pre-open buffering, binary/text relay, and close propagation.
 */

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createRemoteServer } from "../src/server/index";
import type { LogEntry, LogSink } from "../src/server/log";
import { MAX_UPSTREAM_BUFFER_BYTES } from "../src/server/tools-bridge";
import type { ServerConfig, ToolsConfig } from "../src/shared/types";

const MODEL_TOKEN_ENV = "OMP_TEST_BRIDGE_MODEL_TOKEN";
const MODEL_TOKEN = "bridge-model-token-0123456789";
const TOOL_TOKEN_ENV = "OMP_TEST_BRIDGE_TOOL_TOKEN";
const TOOL_TOKEN = "bridge-tool-token-0123456789";
const UPSTREAM_TOKEN_ENV = "OMP_TEST_BRIDGE_BROKER_TOKEN";
const UPSTREAM_TOKEN = "broker-bridge-token-0123456789";

const hasOpenssl = Bun.spawnSync({ cmd: ["openssl", "version"], stdout: "pipe", stderr: "pipe" }).exitCode === 0;

interface Pki {
	dir: string;
	caPem: string;
	serverCert: string;
	serverKey: string;
	clientCert: string;
	clientKey: string;
}

let pki: Pki | null = null;

function openssl(args: string[], cwd: string): void {
	const proc = Bun.spawnSync({ cmd: ["openssl", ...args], cwd, stdout: "pipe", stderr: "pipe" });
	if (proc.exitCode !== 0) throw new Error(`openssl ${args.join(" ")} failed: ${proc.stderr.toString()}`);
}

beforeAll(async () => {
	if (!hasOpenssl) return;
	const dir = await mkdtemp(path.join(tmpdir(), "omp-tools-bridge-"));
	openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=omp-tools-test-ca"], dir);
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], dir);
	await writeFile(path.join(dir, "server.ext"), "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
	openssl(["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-sha256", "-extfile", "server.ext"], dir);
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "client.key", "-out", "client.csr", "-subj", "/CN=omp-bridge-client"], dir);
	openssl(["x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "client.pem", "-days", "2", "-sha256"], dir);
	pki = {
		dir,
		caPem: path.join(dir, "ca.pem"),
		serverCert: path.join(dir, "server.pem"),
		serverKey: path.join(dir, "server.key"),
		clientCert: path.join(dir, "client.pem"),
		clientKey: path.join(dir, "client.key"),
	};
});

afterAll(async () => {
	if (pki !== null) await rm(pki.dir, { recursive: true, force: true });
	pki = null;
});

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

/* ------------------------------------------------------------------------- */
/* Fake loopback broker                                                       */
/* ------------------------------------------------------------------------- */

interface FakeUpstream {
	url: string;
	authorization: Array<string | undefined>;
	frames: Array<string | Uint8Array>;
	opens: number;
	closes: number;
	stop(): Promise<void>;
}

async function startFakeUpstream(options: { delayMs?: number } = {}): Promise<FakeUpstream> {
	const delayMs = options.delayMs ?? 0;
	const state = {
		authorization: [] as Array<string | undefined>,
		frames: [] as Array<string | Uint8Array>,
		opens: 0,
		closes: 0,
	};
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		async fetch(req, bunServer) {
			const url = new URL(req.url);
			if (url.pathname !== "/v1/tools/bridge") return new Response("not found", { status: 404 });
			state.authorization.push(req.headers.get("authorization") ?? undefined);
			if (delayMs > 0) await Bun.sleep(delayMs);
			const upgraded = bunServer.upgrade(req);
			return upgraded ? undefined : new Response("upgrade failed", { status: 400 });
		},
		websocket: {
			open() {
				state.opens++;
			},
			message(ws, message) {
				state.frames.push(typeof message === "string" ? message : new Uint8Array(message));
				ws.send(message);
			},
			close() {
				state.closes++;
			},
		},
	});
	return {
		url: `ws://127.0.0.1:${server.port}/v1/tools/bridge`,
		get authorization() {
			return state.authorization;
		},
		get frames() {
			return state.frames;
		},
		get opens() {
			return state.opens;
		},
		get closes() {
			return state.closes;
		},
		stop: () => server.stop(true),
	};
}

/* ------------------------------------------------------------------------- */
/* Edge server                                                                */
/* ------------------------------------------------------------------------- */

function makeConfig(tools: ToolsConfig, upstreamUrl: string): ServerConfig {
	return {
		version: 1,
		server: {
			listen: "127.0.0.1:0",
			tls: {
				certPath: pki!.serverCert,
				keyPath: pki!.serverKey,
				clientCaPath: pki!.caPem,
				requireClientCert: true,
			},
			auth: { mode: "mtls+bearer", clients: [{ id: "laptop", tokenEnv: MODEL_TOKEN_ENV }] },
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
			},
		},
		upstreams: [
			{
				id: "uk",
				type: "serve",
				wire: "openai",
				baseUrl: "https://upstream.example.test/v1",
				auth: { type: "none" },
				models: { source: "static", prefix: "", entries: [{ id: "alpha" }] },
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
			},
		],
		tools: { ...tools, upstreamUrl },
	};
}

const TOOL_ENV = {
	[MODEL_TOKEN_ENV]: MODEL_TOKEN,
	[TOOL_TOKEN_ENV]: TOOL_TOKEN,
	[UPSTREAM_TOKEN_ENV]: UPSTREAM_TOKEN,
};

interface Edge {
	port: number;
	logs: LogEntry[];
	stop(): Promise<void>;
}

const running: Edge[] = [];

async function startEdge(toolsEnabled: boolean, upstreamUrl: string): Promise<Edge> {
	const port = await freePort();
	const config = makeConfig(
		!toolsEnabled
			? { enabled: false }
			: {
					enabled: true,
					path: "/v1/tools/bridge",
					clients: [{ id: "device-a", tokenEnv: TOOL_TOKEN_ENV }],
					upstreamTokenEnv: UPSTREAM_TOKEN_ENV,
				},
		upstreamUrl,
	);
	config.server.listen = `127.0.0.1:${port}`;
	const logs: LogEntry[] = [];
	const sink: LogSink = entry => logs.push(entry);
	const server = await createRemoteServer(config, [], {
		env: TOOL_ENV,
		logSink: sink,
		resolveToolsUpstreamHost: async () => ["127.0.0.1"],
	});
	const edge: Edge = { port: server.port, logs, stop: () => server.stop() };
	running.push(edge);
	return edge;
}

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

/* ------------------------------------------------------------------------- */
/* Clients                                                                    */
/* ------------------------------------------------------------------------- */

type Frame = string | Uint8Array;

interface WsClient {
	ws: WebSocket;
	frames: Frame[];
	opened: boolean;
	close?: CloseEvent;
	waitOpen(ms?: number): Promise<void>;
	waitClose(ms?: number): Promise<CloseEvent>;
	waitFrame(predicate: (frame: Frame) => boolean, ms?: number): Promise<Frame>;
	send(frame: Frame): void;
	stop(): void;
}

function normalizeFrame(data: unknown): Frame {
	if (typeof data === "string") return data;
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) {
		const view = data as ArrayBufferView;
		return new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
	}
	return new Uint8Array(0);
}

function connect(
	url: string,
	options: { token?: string; cert?: boolean } = {},
): WsClient {
	const headers: Record<string, string> = {};
	if (options.token !== undefined) headers.Authorization = `Bearer ${options.token}`;
	const tls =
		options.cert === false || pki === null
			? undefined
			: {
					ca: Bun.file(pki.caPem),
					cert: Bun.file(pki.clientCert),
					key: Bun.file(pki.clientKey),
					rejectUnauthorized: true,
				};
	const ws = new WebSocket(url, { headers, tls });
	ws.binaryType = "arraybuffer";

	const client: WsClient = {
		ws,
		frames: [],
		opened: false,
		close: undefined,
		waitOpen: ms => waitUntil(() => client.opened, ms ?? 4_000, "websocket open").then(() => undefined),
		waitClose: async ms => {
			await waitUntil(() => client.close !== undefined, ms ?? 4_000, "websocket close");
			return client.close!;
		},
		waitFrame: async (predicate, ms) => {
			const deadline = Date.now() + (ms ?? 4_000);
			for (;;) {
				const found = client.frames.find(predicate);
				if (found !== undefined) return found;
				if (Date.now() > deadline) throw new Error("timeout waiting for websocket frame");
				await Bun.sleep(5);
			}
		},
		send: frame => ws.send(frame),
		stop: () => {
			try {
				ws.close(1000, "test done");
			} catch {
				// Already closed.
			}
		},
	};
	ws.onopen = () => {
		client.opened = true;
	};
	ws.onmessage = event => {
		client.frames.push(normalizeFrame(event.data));
	};
	ws.onclose = event => {
		client.close = event;
	};
	ws.onerror = () => {
		// Tests assert on close/opened, not the error surface.
	};
	return client;
}

async function waitUntil(condition: () => boolean, ms: number, label: string): Promise<void> {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timeout waiting for ${label}`);
		await Bun.sleep(5);
	}
}

function tlsFetch(
	edge: Edge,
	requestPath: string,
	options: { token?: string; method?: string; headers?: Record<string, string> } = {},
): Promise<Response> {
	const headers: Record<string, string> = { ...(options.headers ?? {}) };
	if (options.token !== undefined) headers.Authorization = `Bearer ${options.token}`;
	return fetch(`https://127.0.0.1:${edge.port}${requestPath}`, {
		method: options.method ?? "GET",
		headers,
		tls: {
			ca: Bun.file(pki!.caPem),
			cert: Bun.file(pki!.clientCert),
			key: Bun.file(pki!.clientKey),
			rejectUnauthorized: true,
		},
	});
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                      */
/* ------------------------------------------------------------------------- */

describe("tools bridge route", () => {
	test.skipIf(!hasOpenssl)("answers 404 when tools are disabled", async () => {
		const edge = await startEdge(false, "ws://127.0.0.1:1/v1/tools/bridge");
		const response = await tlsFetch(edge, "/v1/tools/bridge", { token: TOOL_TOKEN });
		expect(response.status).toBe(404);
	});

	test.skipIf(!hasOpenssl)("answers 426 for a plain GET and 404 for the query variant", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const plain = await tlsFetch(edge, "/v1/tools/bridge", { token: TOOL_TOKEN });
			expect(plain.status).toBe(426);
			expect(plain.headers.get("upgrade")?.toLowerCase()).toBe("websocket");

			const withQuery = await tlsFetch(edge, "/v1/tools/bridge?x=1", { token: TOOL_TOKEN });
			expect(withQuery.status).toBe(404);

			const trailing = await tlsFetch(edge, "/v1/tools/bridge/", { token: TOOL_TOKEN });
			// Trailing variants never reach the model auth surface either.
			expect(trailing.status).toBe(404);
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("requires a client certificate at the TLS layer", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const client = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, {
				token: TOOL_TOKEN,
				cert: false,
			});
			const close = await client.waitClose(4_000);
			expect(client.opened).toBe(false);
			expect(close.code).not.toBe(1000);
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("rejects missing, wrong and model tokens before upgrade", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const url = `wss://127.0.0.1:${edge.port}/v1/tools/bridge`;
			for (const token of [undefined, "wrong-token-value-not-configured", MODEL_TOKEN]) {
				const client = connect(url, { token });
				await client.waitClose(4_000);
				expect(client.opened).toBe(false);
			}
			await waitUntil(
				() => edge.logs.filter(entry => entry.event === "tools.auth.rejected").length === 3,
				2_000,
				"three auth rejections",
			);
			const rejected = edge.logs.filter(entry => entry.event === "tools.auth.rejected");
			expect(rejected.map(entry => entry.status)).toEqual([401, 401, 401]);
			expect(rejected.map(entry => entry.reason)).toEqual(["missing_token", "invalid_token", "invalid_token"]);
			expect(upstream.opens).toBe(0);
			const text = JSON.stringify(edge.logs);
			expect(text).not.toContain(TOOL_TOKEN);
			expect(text).not.toContain(MODEL_TOKEN);
			expect(text).not.toContain(UPSTREAM_TOKEN);
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("does not accept the tools token on model routes", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const models = await tlsFetch(edge, "/v1/models", { token: TOOL_TOKEN });
			expect(models.status).toBe(401);
			const health = await tlsFetch(edge, "/healthz");
			expect(health.status).toBe(200);
		} finally {
			await upstream.stop();
		}
	});
});

describe("tools bridge proxy", () => {
	test.skipIf(!hasOpenssl)("relays text and binary frames and injects only the broker token", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const client = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
			await client.waitOpen();
			client.send("hello-1");
			expect(await client.waitFrame(frame => frame === "hello-1")).toBe("hello-1");

			const binary = new Uint8Array([0, 1, 2, 250, 255]);
			client.send(binary);
			const echoed = (await client.waitFrame(
				frame => frame instanceof Uint8Array && frame.byteLength === binary.byteLength,
			)) as Uint8Array;
			expect([...echoed]).toEqual([...binary]);

			expect(upstream.authorization[0]).toBe(`Bearer ${UPSTREAM_TOKEN}`);
			expect(upstream.authorization[0]).not.toContain(TOOL_TOKEN);
			expect(upstream.frames).toContain("hello-1");

			await waitUntil(() => edge.logs.some(entry => entry.event === "tools.bridge.open"), 2_000, "open log");
			const logs = JSON.stringify(edge.logs);
			expect(logs).not.toContain(TOOL_TOKEN);
			expect(logs).not.toContain(UPSTREAM_TOKEN);
			expect(logs).not.toContain("hello-1");

			client.stop();
			await waitUntil(() => upstream.closes === 1, 2_000, "upstream close propagation");
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("buffers frames sent before the upstream is open", async () => {
		const upstream = await startFakeUpstream({ delayMs: 200 });
		const edge = await startEdge(true, upstream.url);
		try {
			const client = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
			await client.waitOpen();
			// The broker is still inside its delayed upgrade; these frames must
			// be buffered by the edge until the upstream socket opens.
			client.send("early-1");
			client.send("early-2");
			client.send(new Uint8Array([7, 7, 7]));

			expect(await client.waitFrame(frame => frame === "early-1", 5_000)).toBe("early-1");
			expect(await client.waitFrame(frame => frame === "early-2", 5_000)).toBe("early-2");
			expect(
				[...((await client.waitFrame(
					frame => frame instanceof Uint8Array && frame.byteLength === 3,
					5_000,
				)) as Uint8Array)],
			).toEqual([7, 7, 7]);
			expect(upstream.frames.slice(0, 3)).toEqual(["early-1", "early-2", new Uint8Array([7, 7, 7])]);
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("rejects a second bridge with 409 while one is active", async () => {
		const upstream = await startFakeUpstream();
		const edge = await startEdge(true, upstream.url);
		try {
			const first = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
			await first.waitOpen();
			await waitUntil(() => edge.logs.some(entry => entry.event === "tools.bridge.open"), 2_000, "open log");

			const second = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
			await second.waitClose(4_000);
			expect(second.opened).toBe(false);
			await waitUntil(
				() => edge.logs.some(entry => entry.event === "tools.bridge.busy" && entry.status === 409),
				2_000,
				"busy log",
			);
			first.stop();
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("closes the device with 1009 past the pre-open buffer cap", async () => {
		const upstream = await startFakeUpstream({ delayMs: 400 });
		const edge = await startEdge(true, upstream.url);
		try {
			const client = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
			await client.waitOpen();
			client.send(new Uint8Array(MAX_UPSTREAM_BUFFER_BYTES + 1));
			const close = await client.waitClose(5_000);
			expect(close.code).toBe(1009);
			await waitUntil(
				() =>
					edge.logs.some(
						entry => entry.event === "tools.bridge.error" && entry.reason === "frame_buffer_overflow",
					),
				2_000,
				"overflow log",
			);
		} finally {
			await upstream.stop();
		}
	});

	test.skipIf(!hasOpenssl)("closes the device with 1011 when the broker is unreachable", async () => {
		const deadPort = await freePort();
		const edge = await startEdge(true, `ws://127.0.0.1:${deadPort}/v1/tools/bridge`);
		const client = connect(`wss://127.0.0.1:${edge.port}/v1/tools/bridge`, { token: TOOL_TOKEN });
		const close = await client.waitClose(5_000);
		expect(client.opened).toBe(true);
		expect(close.code).toBe(1011);
		await waitUntil(
			() => edge.logs.some(entry => entry.event === "tools.bridge.error"),
			2_000,
			"upstream failure log",
		);
	});
});
