/**
 * The bridge WebSocket must present the device mTLS identity (CA + client
 * certificate + key) and the edge tools token. A fake WebSocket captures the
 * constructor options without touching the network.
 */

import { afterEach, describe, expect, test } from "bun:test";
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

	readyState = FakeWebSocket.CONNECTING;
	onopen: (() => void) | null = null;
	onmessage: ((event: MessageEvent) => void) | null = null;
	onerror: ((event: Event) => void) | null = null;
	onclose: ((event: CloseEvent) => void) | null = null;

	constructor(url: string, options?: Bun.WebSocketOptions) {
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
