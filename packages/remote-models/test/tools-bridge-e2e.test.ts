/**
 * Real tool-bridge command test.
 *
 * Chain under test (all on the host, no external network):
 *
 *   WSS test client (client certificate + edge tools token)
 *     -> edge :<port> with mTLS, /v1/tools/bridge
 *     -> loopback tool-broker (edge injects the broker bridge token)
 *     -> broker POST /v1/tools/exec (exec token, loopback only)
 *     -> broker sends an `exec` frame back over the proxied WebSocket
 *     -> test client spawns `whoami` and streams stdout + result frames
 *     -> broker returns the stdout in its HTTP response.
 *
 * The test client is a minimal bridge implementing protocol v1. It proves
 * mTLS admission, edge token auth, broker-token injection, real local command
 * execution, and result relay through the edge.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createRemoteServer } from "../src/relay/index";
import type { LogEntry, LogSink } from "../src/relay/log";
import type { ServerConfig, ToolsConfig } from "../src/shared/types";

const MODEL_TOKEN_ENV = "OMP_E2E_MODEL_TOKEN";
const MODEL_TOKEN = "e2e-model-token-0123456789";
const EDGE_TOOL_TOKEN_ENV = "OMP_E2E_EDGE_TOOLS_TOKEN";
const EDGE_TOOL_TOKEN = "e2e-edge-tools-token-0123456789";
const BROKER_BRIDGE_TOKEN_ENV = "OMP_E2E_BROKER_BRIDGE_TOKEN";
const BROKER_BRIDGE_TOKEN = "e2e-broker-bridge-token-0123456789";
const BROKER_EXEC_TOKEN_ENV = "OMP_E2E_BROKER_EXEC_TOKEN";
const BROKER_EXEC_TOKEN = "e2e-broker-exec-token-0123456789";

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
let tempDir: string | null = null;

function openssl(args: string[], cwd: string): void {
	const proc = Bun.spawnSync({ cmd: ["openssl", ...args], cwd, stdout: "pipe", stderr: "pipe" });
	if (proc.exitCode !== 0) throw new Error(`openssl ${args.join(" ")} failed: ${proc.stderr.toString()}`);
}

beforeAll(async () => {
	if (!hasOpenssl) return;
	const dir = await mkdtemp(path.join(tmpdir(), "omp-tools-e2e-"));
	tempDir = dir;
	openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=omp-tools-e2e-ca"], dir);
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], dir);
	await writeFile(path.join(dir, "server.ext"), "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
	openssl(["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-sha256", "-extfile", "server.ext"], dir);
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "client.key", "-out", "client.csr", "-subj", "/CN=omp-e2e-client"], dir);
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
	tempDir = null;
});

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

async function waitUntil(condition: () => boolean, ms: number, label: string): Promise<void> {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timeout waiting for ${label}`);
		await Bun.sleep(10);
	}
}

/* ------------------------------------------------------------------------- */
/* Minimal protocol-v1 bridge (the WSS client)                                */
/* ------------------------------------------------------------------------- */

interface ExecFrame {
	type: "exec";
	jobId: string;
	argv: string[];
	cwd?: string;
	timeoutMs?: number;
	env?: Record<string, string>;
	maxOutputBytes?: number;
}

interface MiniBridge {
	framesSeen: string[];
	execFrames: ExecFrame[];
	opened: boolean;
	close?: CloseEvent;
	waitOpen(ms?: number): Promise<void>;
	waitHelloAck(ms?: number): Promise<void>;
	stop(): void;
}

function connectMiniBridge(url: string, token: string, timeoutMs: number): MiniBridge {
	const ws = new WebSocket(url, {
		headers: { Authorization: `Bearer ${token}` },
		tls: {
			ca: Bun.file(pki!.caPem),
			cert: Bun.file(pki!.clientCert),
			key: Bun.file(pki!.clientKey),
			rejectUnauthorized: true,
		},
	});
	const bridge: MiniBridge = {
		framesSeen: [],
		execFrames: [],
		opened: false,
		close: undefined,
		waitOpen: async ms => {
			await waitUntil(() => bridge.opened, ms ?? 5_000, "bridge open");
		},
		waitHelloAck: async ms => {
			await waitUntil(() => bridge.framesSeen.includes("hello_ack"), ms ?? 5_000, "hello_ack");
		},
		stop: () => {
			try {
				ws.close(1000, "e2e done");
			} catch {
				// Already closed.
			}
		},
	};

	const send = (frame: unknown): void => {
		ws.send(JSON.stringify(frame));
	};

	async function runExec(frame: ExecFrame): Promise<void> {
		const env: Record<string, string> = {};
		for (const [key, value] of Object.entries(process.env)) {
			if (value !== undefined) env[key] = value;
		}
		Object.assign(env, frame.env ?? {});
		const proc = Bun.spawn({
			cmd: frame.argv,
			cwd: frame.cwd,
			env,
			stdin: "ignore",
			stdout: "pipe",
			stderr: "pipe",
		});
		const started = performance.now();
		let stdoutBytes = 0;
		let stderrBytes = 0;
		const pump = async (stream: ReadableStream<Uint8Array>, kind: "stdout" | "stderr"): Promise<void> => {
			const reader = stream.getReader();
			let seq = 0;
			for (;;) {
				const { done, value } = await reader.read();
				if (done) break;
				if (value === undefined) continue;
				if (kind === "stdout") stdoutBytes += value.length;
				else stderrBytes += value.length;
				send({ type: kind, jobId: frame.jobId, seq: ++seq, data: Buffer.from(value).toString("base64") });
			}
		};
		await Promise.all([pump(proc.stdout, "stdout"), pump(proc.stderr, "stderr")]);
		const exitCode = await proc.exited;
		send({
			type: "result",
			jobId: frame.jobId,
			exitCode,
			signal: proc.signalCode ?? null,
			durationMs: Math.round(performance.now() - started),
			stdoutBytes,
			stderrBytes,
			truncated: false,
			timedOut: false,
			cancelled: false,
		});
	}

	ws.onopen = () => {
		bridge.opened = true;
		send({
			type: "hello",
			protocol: 1,
			bridgeId: "e2e-bridge",
			client: { name: "e2e-test", version: "1" },
		});
	};
	ws.onmessage = event => {
		if (typeof event.data !== "string") return;
		let frame: { type?: unknown };
		try {
			frame = JSON.parse(event.data) as { type?: unknown };
		} catch {
			return;
		}
		if (typeof frame.type !== "string") return;
		bridge.framesSeen.push(frame.type);
		if (frame.type === "ping") {
			send({ type: "pong", ts: (frame as { ts?: number }).ts ?? Date.now() });
		} else if (frame.type === "exec") {
			const exec = frame as ExecFrame;
			bridge.execFrames.push(exec);
			// Safety: this test only executes the command it asserts on.
			if (exec.argv[0] === "whoami") {
				void runExec(exec);
			} else {
				send({
					type: "result",
					jobId: exec.jobId,
					exitCode: null,
					signal: null,
					durationMs: 0,
					stdoutBytes: 0,
					stderrBytes: 0,
					truncated: false,
					timedOut: false,
					cancelled: false,
					denied: "command_not_allowed",
					error: "e2e bridge only runs whoami",
				});
			}
		}
	};
	ws.onclose = event => {
		bridge.close = event;
	};
	ws.onerror = () => {};
	void timeoutMs;
	return bridge;
}

/* ------------------------------------------------------------------------- */
/* Tool broker process                                                        */
/* ------------------------------------------------------------------------- */

interface Broker {
	port: number;
	pid: number;
	stdout: string;
	stop(): Promise<void>;
}

async function startBroker(): Promise<Broker> {
	const port = await freePort();
	const configPath = path.join(tempDir!, "tools.json");
	await writeFile(
		configPath,
		JSON.stringify({
			bind: `127.0.0.1:${port}`,
			tokenEnv: BROKER_BRIDGE_TOKEN_ENV,
			execTokenEnv: BROKER_EXEC_TOKEN_ENV,
			heartbeatMs: 1_000,
			helloTimeoutMs: 5_000,
			jobTimeoutMs: 30_000,
			maxOutputBytes: 256 * 1024,
			maxConcurrentJobs: 4,
			maxBodyBytes: 64 * 1024,
		}),
	);
	const entry = path.resolve(import.meta.dir, "../src/adapters/tools-broker/index.ts");
	const proc = Bun.spawn({
		cmd: [process.execPath, entry],
		cwd: path.resolve(import.meta.dir, ".."),
		env: {
			PATH: process.env.PATH ?? "",
			HOME: process.env.HOME ?? tempDir!,
			OMP_REMOTE_TOOLS_CONFIG: configPath,
			[BROKER_BRIDGE_TOKEN_ENV]: BROKER_BRIDGE_TOKEN,
			[BROKER_EXEC_TOKEN_ENV]: BROKER_EXEC_TOKEN,
		},
		stdout: "pipe",
		stderr: "pipe",
	});
	const pid = proc.pid;
	let output = "";
	let exited = false;
	const stdoutDone = (async () => {
		const reader = proc.stdout.getReader();
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			output += new TextDecoder().decode(value);
		}
	})();
	const stderrText = new Response(proc.stderr).text().catch(() => "");
	void proc.exited.then(() => {
		exited = true;
	});

	const deadline = Date.now() + 10_000;
	for (;;) {
		if (exited) throw new Error(`tool broker exited early: ${await stderrText}`);
		try {
			const response = await fetch(`http://127.0.0.1:${port}/healthz`);
			if (response.status === 200) break;
		} catch {
			// Not listening yet.
		}
		if (Date.now() > deadline) {
			proc.kill("SIGKILL");
			throw new Error(`tool broker did not become healthy: ${await stderrText}`);
		}
		await Bun.sleep(20);
	}

	return {
		port,
		pid,
		get stdout() {
			return output;
		},
		stop: async () => {
			if (exited) return;
			try {
				proc.kill("SIGTERM");
			} catch {
				// Already gone.
			}
			const stopDeadline = Date.now() + 5_000;
			while (!exited && Date.now() < stopDeadline) await Bun.sleep(20);
			if (!exited) {
				try {
					proc.kill("SIGKILL");
				} catch {
					// Already gone.
				}
			}
			await proc.exited.catch(() => undefined);
			await stdoutDone;
		},
	};
}

/* ------------------------------------------------------------------------- */
/* Edge                                                                       */
/* ------------------------------------------------------------------------- */

const TOOL_ENV = {
	[MODEL_TOKEN_ENV]: MODEL_TOKEN,
	[EDGE_TOOL_TOKEN_ENV]: EDGE_TOOL_TOKEN,
	[BROKER_BRIDGE_TOKEN_ENV]: BROKER_BRIDGE_TOKEN,
};

async function startEdge(brokerPort: number, logs: LogEntry[]): Promise<{ port: number; stop(): Promise<void> }> {
	const listenPort = await freePort();
	const tools: ToolsConfig = {
		enabled: true,
		path: "/v1/tools/bridge",
		upstreamUrl: `ws://127.0.0.1:${brokerPort}/v1/tools/bridge`,
		clients: [{ id: "device-e2e", tokenEnv: EDGE_TOOL_TOKEN_ENV }],
		upstreamTokenEnv: BROKER_BRIDGE_TOKEN_ENV,
	};
	const config: ServerConfig = {
		version: 1,
		server: {
			listen: `127.0.0.1:${listenPort}`,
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
				upstreamTimeoutMs: 30_000,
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
		tools,
	};
	const sink: LogSink = entry => logs.push(entry);
	const server = await createRemoteServer(config, [], {
		env: TOOL_ENV,
		logSink: sink,
		resolveToolsUpstreamHost: async () => ["127.0.0.1"],
	});
	return { port: server.port, stop: () => server.stop() };
}

/* ------------------------------------------------------------------------- */
/* Test                                                                       */
/* ------------------------------------------------------------------------- */

describe("real tool-bridge command path", () => {
	test.skipIf(!hasOpenssl)(
		"executes whoami through WSS edge + broker and returns stdout",
		async () => {
			const broker = await startBroker();

			// Broker auth fails closed on a missing/wrong/short token without
			// crashing the constant-time comparison on a length mismatch.
			for (const token of [undefined, "x", "wrong-token-value"]) {
				const headers: Record<string, string> = { "Content-Type": "application/json" };
				if (token !== undefined) headers.Authorization = `Bearer ${token}`;
				const rejected = await fetch(`http://127.0.0.1:${broker.port}/v1/tools/exec`, {
					method: "POST",
					headers,
					body: JSON.stringify({ argv: ["whoami"] }),
				});
				expect(rejected.status).toBe(401);
				await rejected.body?.cancel();
			}

			const logs: LogEntry[] = [];
			const edge = await startEdge(broker.port, logs);
			const bridge = connectMiniBridge(
				`wss://127.0.0.1:${edge.port}/v1/tools/bridge`,
				EDGE_TOOL_TOKEN,
				10_000,
			);
			try {
				await bridge.waitOpen();
				await bridge.waitHelloAck(10_000);

				const expectedUser = new TextDecoder()
					.decode(Bun.spawnSync({ cmd: ["whoami"], stdout: "pipe" }).stdout)
					.trim();
				expect(expectedUser.length).toBeGreaterThan(0);

				const response = await fetch(`http://127.0.0.1:${broker.port}/v1/tools/exec`, {
					method: "POST",
					headers: {
						Authorization: `Bearer ${BROKER_EXEC_TOKEN}`,
						"Content-Type": "application/json",
					},
					body: JSON.stringify({ argv: ["whoami"] }),
				});
				expect(response.status).toBe(200);
				const body = (await response.json()) as {
					ok: boolean;
					exitCode: number | null;
					stdout: string;
					stderr: string;
					error?: unknown;
				};
				expect(body.ok).toBe(true);
				expect(body.exitCode).toBe(0);
				expect(body.stdout.trim()).toBe(expectedUser);

				// The proxied bridge saw hello_ack and the broker's exec frame,
				// and executed the command locally.
				expect(bridge.framesSeen).toContain("hello_ack");
				expect(bridge.framesSeen).toContain("exec");
				expect(bridge.execFrames.map(frame => frame.argv)).toContainEqual(["whoami"]);

				// Edge logs are metadata-only: no tokens, no argv/output.
				const edgeLogs = JSON.stringify(logs);
				expect(edgeLogs).not.toContain(EDGE_TOOL_TOKEN);
				expect(edgeLogs).not.toContain(BROKER_BRIDGE_TOKEN);
				expect(edgeLogs).not.toContain(BROKER_EXEC_TOKEN);
				expect(edgeLogs).not.toContain(MODEL_TOKEN);
				expect(edgeLogs).not.toContain("whoami");
				expect(edgeLogs).not.toContain(expectedUser);
				expect(logs.some(entry => entry.event === "tools.bridge.open")).toBe(true);
			} finally {
				bridge.stop();
				await edge.stop();
				await broker.stop();
			}

			// Broker metadata logs also stay free of tokens and argv, and the
			// captured stream proves the real process logged the round trip.
			const brokerLogs = broker.stdout;
			expect(brokerLogs).toContain("listening");
			expect(brokerLogs).toContain("job_finished");
			expect(brokerLogs).not.toContain(EDGE_TOOL_TOKEN);
			expect(brokerLogs).not.toContain(BROKER_BRIDGE_TOKEN);
			expect(brokerLogs).not.toContain(BROKER_EXEC_TOKEN);
			expect(brokerLogs).not.toContain("whoami");
		},
		30_000,
	);
});
