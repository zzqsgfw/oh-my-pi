/**
 * Mutual-TLS acceptance tests: public (non-loopback) listeners must use
 * client-certificate authentication, and the TLS handshake must reject peers
 * without a CA-signed certificate.
 *
 * Certificates are generated with the `openssl` CLI into a temp directory; the
 * tests skip when openssl is unavailable. Nothing here touches a real network.
 */

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createRemoteServer } from "../src/relay/index";
import type { LogEntry, LogSink } from "../src/relay/log";
import type {
	ExposedModel,
	ServerAuthConfig,
	ServerAuthMode,
	ServerConfig,
	TlsConfig,
	UpstreamAdapter,
	UpstreamStatus,
} from "../src/shared/types";

const TOKEN_ENV = "OMP_TEST_MTLS_TOKEN";
const TOKEN = "mtls-test-token-0123456789";

function exposedModel(id: string): ExposedModel {
	return {
		id,
		upstreamId: id,
		upstream: "uk",
		upstreamType: "forward",
		name: id,
		input: ["text"],
		ownedBy: "uk",
		created: 0,
	};
}

class FakeAdapter implements UpstreamAdapter {
	readonly id = "uk";
	readonly type = "forward" as const;
	private readonly models: ExposedModel[] = [exposedModel("alpha")];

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

	async handle(): Promise<Response> {
		return Response.json({ ok: true });
	}
}

function serverConfig(
	listen: string,
	tls: TlsConfig | undefined,
	mode: ServerAuthMode,
	clients: ServerAuthConfig["clients"] = [{ id: "laptop", tokenEnv: TOKEN_ENV }],
): ServerConfig {
	const config: ServerConfig = {
		version: 1,
		server: {
			listen,
			auth: { mode, clients: mode === "none" ? [] : clients },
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
				type: "forward",
				wire: "pi-native",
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
		tools: { enabled: false },
	};
	if (tls !== undefined) config.server.tls = tls;
	return config;
}

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

interface Pki {
	dir: string;
	caPem: string;
	serverCert: string;
	serverKey: string;
	clientCert: string;
	clientKey: string;
	rogueCert: string;
	rogueKey: string;
}

let pki: Pki | null = null;
const hasOpenssl = Bun.spawnSync({ cmd: ["openssl", "version"], stdout: "pipe", stderr: "pipe" }).exitCode === 0;

function openssl(args: string[], cwd: string): void {
	const proc = Bun.spawnSync({ cmd: ["openssl", ...args], cwd, stdout: "pipe", stderr: "pipe" });
	if (proc.exitCode !== 0) {
		throw new Error(`openssl ${args.join(" ")} failed: ${proc.stderr.toString()}`);
	}
}

beforeAll(async () => {
	if (!hasOpenssl) return;
	const dir = await mkdtemp(path.join(tmpdir(), "omp-remote-mtls-"));
	// Trusted CA and a second CA used to mint an unexpected client certificate.
	openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=omp-test-ca"], dir);
	openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rogue-ca.key", "-out", "rogue-ca.pem", "-days", "2", "-subj", "/CN=omp-test-rogue-ca"], dir);
	// Server certificate (the client disables identity checks, so no SAN needed).
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"], dir);
	openssl(["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2"], dir);
	// Valid client certificate signed by the trusted CA.
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "client.key", "-out", "client.csr", "-subj", "/CN=omp-client"], dir);
	openssl(["x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "client.pem", "-days", "2"], dir);
	// Client certificate signed by an untrusted CA.
	openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "rogue.key", "-out", "rogue.csr", "-subj", "/CN=omp-rogue"], dir);
	openssl(["x509", "-req", "-in", "rogue.csr", "-CA", "rogue-ca.pem", "-CAkey", "rogue-ca.key", "-CAcreateserial", "-out", "rogue.pem", "-days", "2"], dir);
	pki = {
		dir,
		caPem: path.join(dir, "ca.pem"),
		serverCert: path.join(dir, "server.pem"),
		serverKey: path.join(dir, "server.key"),
		clientCert: path.join(dir, "client.pem"),
		clientKey: path.join(dir, "client.key"),
		rogueCert: path.join(dir, "rogue.pem"),
		rogueKey: path.join(dir, "rogue.key"),
	};
});

afterAll(async () => {
	if (pki !== null) await rm(pki.dir, { recursive: true, force: true });
	pki = null;
});

const running: Array<{ stop(): Promise<void> }> = [];

afterEach(async () => {
	while (running.length > 0) await running.pop()!.stop();
});

interface TlsRequestOptions {
	cert?: string;
	key?: string;
	token?: string | null;
}

function tlsFetch(url: string, options: TlsRequestOptions = {}): Promise<Response> {
	const headers: Record<string, string> = {};
	if (options.token !== null) headers.Authorization = `Bearer ${options.token ?? TOKEN}`;
	const tls: BunFetchRequestInitTLS = { rejectUnauthorized: false };
	if (options.cert !== undefined) tls.cert = Bun.file(options.cert);
	if (options.key !== undefined) tls.key = Bun.file(options.key);
	return fetch(url, { headers, tls });
}

/** Distinguishes a rejected handshake from a response or a hang. */
async function outcome(promise: Promise<unknown>): Promise<"response" | "error" | "timeout"> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const timeout = new Promise<"timeout">(resolve => {
		timer = setTimeout(() => resolve("timeout"), 5_000);
	});
	const settled = promise.then(
		() => "response" as const,
		() => "error" as const,
	);
	try {
		return await Promise.race([settled, timeout]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

describe("createRemoteServer: public listener gate", () => {
	test.skipIf(!hasOpenssl)("rejects public bearer-only auth even with client-cert TLS", async () => {
		const config = serverConfig(
			"0.0.0.0:8443",
			{
				certPath: pki!.serverCert,
				keyPath: pki!.serverKey,
				clientCaPath: pki!.caPem,
				requireClientCert: true,
			},
			"bearer",
		);
		await expect(createRemoteServer(config, [new FakeAdapter()], { env: { [TOKEN_ENV]: TOKEN } })).rejects.toThrow(
			/mtls\+bearer/,
		);
	});

	test.skipIf(!hasOpenssl)("rejects public TLS without requireClientCert", async () => {
		const config = serverConfig(
			"0.0.0.0:8443",
			{ certPath: pki!.serverCert, keyPath: pki!.serverKey, clientCaPath: pki!.caPem },
			"mtls+bearer",
		);
		await expect(createRemoteServer(config, [new FakeAdapter()], { env: { [TOKEN_ENV]: TOKEN } })).rejects.toThrow(
			/requireClientCert/,
		);
	});

	test.skipIf(!hasOpenssl)("rejects public mTLS without a client CA path", async () => {
		const config = serverConfig(
			"0.0.0.0:8443",
			{ certPath: pki!.serverCert, keyPath: pki!.serverKey, requireClientCert: true },
			"mtls+bearer",
		);
		await expect(createRemoteServer(config, [new FakeAdapter()], { env: { [TOKEN_ENV]: TOKEN } })).rejects.toThrow(
			/clientCaPath/,
		);
	});

	test.skipIf(!hasOpenssl)("rejects an unreadable client CA bundle", async () => {
		const config = serverConfig(
			"0.0.0.0:8443",
			{
				certPath: pki!.serverCert,
				keyPath: pki!.serverKey,
				clientCaPath: path.join(pki!.dir, "missing-ca.pem"),
				requireClientCert: true,
			},
			"mtls+bearer",
		);
		await expect(createRemoteServer(config, [new FakeAdapter()], { env: { [TOKEN_ENV]: TOKEN } })).rejects.toThrow(
			/missing or unreadable/,
		);
	});
});

describe("mTLS handshake", () => {
	async function startMtlsServer(): Promise<{ baseUrl: string; logs: LogEntry[] }> {
		const port = await freePort();
		const config = serverConfig(
			`127.0.0.1:${port}`,
			{
				certPath: pki!.serverCert,
				keyPath: pki!.serverKey,
				clientCaPath: pki!.caPem,
				requireClientCert: true,
			},
			"mtls+bearer",
		);
		const logs: LogEntry[] = [];
		const sink: LogSink = entry => {
			logs.push(entry);
		};
		const server = await createRemoteServer(config, [new FakeAdapter()], {
			env: { [TOKEN_ENV]: TOKEN },
			logSink: sink,
		});
		running.push(server);
		return { baseUrl: `https://127.0.0.1:${server.port}`, logs };
	}

	test.skipIf(!hasOpenssl)("rejects a client without a certificate", async () => {
		const server = await startMtlsServer();
		expect(await outcome(tlsFetch(`${server.baseUrl}/v1/pi/models`))).toBe("error");
	});

	test.skipIf(!hasOpenssl)("rejects a certificate not signed by the client CA", async () => {
		const server = await startMtlsServer();
		const result = await outcome(
			tlsFetch(`${server.baseUrl}/v1/pi/models`, { cert: pki!.rogueCert, key: pki!.rogueKey }),
		);
		expect(result).toBe("error");
	});

	test.skipIf(!hasOpenssl)("accepts a CA-signed certificate but still requires a bearer token", async () => {
		const server = await startMtlsServer();
		const response = await tlsFetch(`${server.baseUrl}/v1/pi/models`, {
			cert: pki!.clientCert,
			key: pki!.clientKey,
			token: null,
		});
		expect(response.status).toBe(401);
		expect(server.logs.find(entry => entry.event === "auth.rejected")?.reason).toBe("missing_token");
	});

	test.skipIf(!hasOpenssl)("rejects a wrong token even with a valid certificate", async () => {
		const server = await startMtlsServer();
		const response = await tlsFetch(`${server.baseUrl}/v1/pi/models`, {
			cert: pki!.clientCert,
			key: pki!.clientKey,
			token: "wrong-token-value",
		});
		expect(response.status).toBe(401);
		expect(server.logs.find(entry => entry.event === "auth.rejected")?.reason).toBe("invalid_token");
	});

	test.skipIf(!hasOpenssl)("accepts a valid certificate plus a valid bearer token", async () => {
		const server = await startMtlsServer();
		const response = await tlsFetch(`${server.baseUrl}/v1/pi/models`, {
			cert: pki!.clientCert,
			key: pki!.clientKey,
		});
		expect(response.status).toBe(200);
		const body = (await response.json()) as { models: Array<{ id: string }> };
		expect(body.models.map(entry => entry.id)).toEqual(["alpha"]);

		// Logs stay metadata-only: no token, no certificate bytes.
		const text = JSON.stringify(server.logs);
		expect(text).not.toContain(TOKEN);
		expect(text).not.toContain("BEGIN CERTIFICATE");
		expect(text).not.toContain("upstream.example.test");
	});
});
