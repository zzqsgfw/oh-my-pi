/**
 * The bridge WebSocket must present the device mTLS identity (CA + client
 * certificate + key) and the edge tools token. A fake WebSocket captures the
 * constructor options without touching the network.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/bridge/audit";
import { RemoteBridge } from "../src/bridge/bridge";
import { parseBridgeConfig } from "../src/bridge/config";

const TOKEN_ENV = "OMP_TEST_BRIDGE_WS_TOKEN";
const TOKEN = "bridge-ws-token-0123456789";

interface Captured {
	url: string;
	options: Bun.WebSocketOptions;
}

let captured: Captured | undefined;
const originalWebSocket = globalThis.WebSocket;

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;

	static instances = 0;

	readyState = FakeWebSocket.CONNECTING;
	onopen: (() => void) | null = null;
	onmessage: ((event: MessageEvent) => void) | null = null;
	onerror: ((event: Event) => void) | null = null;
	onclose: ((event: CloseEvent) => void) | null = null;

	constructor(url: string, options?: Bun.WebSocketOptions) {
		FakeWebSocket.instances++;
		captured = { url, options: options ?? {} };
	}

	close(): void {
		this.readyState = FakeWebSocket.CLOSED;
	}

	send(): void {}
}

const log = { info: () => {}, error: () => {} };

afterEach(() => {
	globalThis.WebSocket = originalWebSocket;
	delete process.env[TOKEN_ENV];
	captured = undefined;
	FakeWebSocket.instances = 0;
});

describe("RemoteBridge WebSocket TLS", () => {
	test("presents ca/cert/key and sends only the edge tools token", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		const config = parseBridgeConfig({
			enabled: true,
			url: "wss://edge.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
			bridgeId: "ws-tls-test",
			allowlist: [process.execPath],
			cwdRoot: process.cwd(),
			safePath: "/usr/bin:/bin",
			tls: {
				caFile: "/tmp/remote-models-test/ca.pem",
				certFile: "/tmp/remote-models-test/client.pem",
				keyFile: "/tmp/remote-models-test/client.key",
			},
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		bridge.start();
		try {
			expect(captured).toBeDefined();
			expect(captured!.url).toBe("wss://edge.example/v1/tools/bridge");
			const headers = captured!.options.headers as Record<string, string>;
			expect(headers.Authorization).toBe(`Bearer ${TOKEN}`);
			const tls = captured!.options.tls!;
			expect(tls.rejectUnauthorized).toBe(true);
			expect(tls.ca).toBeDefined();
			expect(tls.cert).toBeDefined();
			expect(tls.key).toBeDefined();
			// The token never appears in user-visible status text.
			const status = bridge.statusText();
			expect(status).not.toContain(TOKEN);
			expect(status).toContain("edge tools token, separate from the model token");
			expect(status).toContain("CA + client certificate configured");
		} finally {
			bridge.stop();
		}
	});

	test("uses the top-level TLS files inherited by the bridge parser", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const config = parseBridgeConfig(
			{
				enabled: true,
				url: "wss://edge.example/v1/tools/bridge",
				tokenEnv: TOKEN_ENV,
				bridgeId: "ws-tls-inherit",
				allowlist: [process.execPath],
				cwdRoot: process.cwd(),
				safePath: "/usr/bin:/bin",
			},
			{
				caFile: "/tmp/remote-models-test/ca.pem",
				certFile: "/tmp/remote-models-test/client.pem",
				keyFile: "/tmp/remote-models-test/client.key",
			},
		);
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		bridge.start();
		try {
			const tls = captured!.options.tls!;
			expect(tls.ca).toBeDefined();
			expect(tls.cert).toBeDefined();
			expect(tls.key).toBeDefined();
		} finally {
			bridge.stop();
		}
	});
});

describe("RemoteBridge tools token file and pause", () => {
	test("reads the tools token from tokenFile and never prints it", () => {
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-token-"));
		const tokenFile = join(dir, "tools.token");
		const secret = "file-tools-token-0123456789";
		writeFileSync(tokenFile, `${secret}\n`, { mode: 0o600 });
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		const config = parseBridgeConfig({
			url: "wss://edge.example/v1/tools/bridge",
			tokenFile,
			bridgeId: "ws-token-file",
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		try {
			bridge.start();
			expect(captured).toBeDefined();
			const headers = captured!.options.headers as Record<string, string>;
			expect(headers.Authorization).toBe(`Bearer ${secret}`);
			const status = bridge.statusText();
			expect(status).toContain("token: file (set;");
			expect(status).toContain("edge tools token, separate from the model token");
			expect(status).not.toContain(secret);
			// The token file path is not echoed into status.
			expect(status).not.toContain(tokenFile);
		} finally {
			bridge.stop();
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a missing tokenFile fails closed without opening a socket", () => {
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const config = parseBridgeConfig({
			url: "wss://edge.example/v1/tools/bridge",
			tokenFile: "/tmp/remote-models-test/does-not-exist.token",
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		try {
			bridge.start();
			expect(captured).toBeUndefined();
			expect(bridge.state).toBe("error");
			expect(bridge.status().lastError).toMatch(/tokenFile/);
			// A later start retries rather than latching.
			bridge.start();
			expect(captured).toBeUndefined();
		} finally {
			bridge.stop();
		}
	});

	test("pause closes the socket and blocks start/acquire reconnects until resume", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const config = parseBridgeConfig({
			url: "wss://edge.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
			bridgeId: "ws-pause",
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		try {
			bridge.start();
			expect(FakeWebSocket.instances).toBe(1);
			expect(bridge.state).toBe("connecting");

			bridge.pause();
			expect(bridge.status().paused).toBe(true);
			expect(bridge.state).toBe("stopped");
			bridge.start(); // session_start while paused
			expect(FakeWebSocket.instances).toBe(1);

			bridge.resume();
			expect(bridge.status().paused).toBe(false);
			expect(FakeWebSocket.instances).toBe(2);
		} finally {
			bridge.stop();
		}
	});
});
