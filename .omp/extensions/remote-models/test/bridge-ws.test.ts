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
	static current: FakeWebSocket | undefined;

	readyState = FakeWebSocket.CONNECTING;
	onopen: (() => void) | null = null;
	onmessage: ((event: MessageEvent) => void) | null = null;
	onerror: ((event: Event) => void) | null = null;
	onclose: ((event: CloseEvent) => void) | null = null;

	constructor(url: string, options?: Bun.WebSocketOptions) {
		FakeWebSocket.instances++;
		FakeWebSocket.current = this;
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
	FakeWebSocket.current = undefined;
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

describe("RemoteBridge permanent close codes", () => {
	test("4429 means another bridge is active and does not reconnect", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const config = parseBridgeConfig({
			url: "wss://edge.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
			bridgeId: "ws-4429",
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
		bridge.start();
		try {
			expect(FakeWebSocket.instances).toBe(1);
			const live = FakeWebSocket.current;
			expect(live).toBeDefined();
			live!.onclose?.({ code: 4429 } as CloseEvent);
			expect(bridge.statusText()).toContain("remote-models bridge: error");
			expect(bridge.statusText()).toContain("another bridge is already active");
		} finally {
			bridge.stop();
		}
	});
});

/*
 * TLS/certificate classification.
 *
 * Bun 1.4.x reports a failed dial through `onerror` as an ErrorEvent whose
 * `error` is an Error carrying the OpenSSL/network code (e.g.
 * UNABLE_TO_VERIFY_LEAF_SIGNATURE, CERT_HAS_EXPIRED, EPROTO, ECONNREFUSED);
 * `onclose` then only sees code 1006 with an empty reason. These tests feed
 * that exact shape into the fake socket.
 */

/** Throwaway EC client identity: valid 2020-01-01 .. 2120-01-01. */
const CLIENT_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBHjCBxgICYAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOYnJpZGdlLXRlc3Qt
Y2EwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMM
EWJyaWRnZS10ZXN0LWRhdGVkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECafa
R77upULlBWFroqu+T0U5Z0PKEfHGvEh8iPhEHf5pNn5sGT3iPK0d+ogdJKNdnIn6
KEgaR1xVyyJljnCGjjAKBggqhkjOPQQDAgNHADBEAiAuBzUdT8ynnRW6Wki16pLU
r0l00gaTa8+SbdbQibGvBAIgUyB2RK4G1LEozRVwA2iCV5YP0b2OfeYg2Hog/1T3
Q+c=
-----END CERTIFICATE-----`;
const CLIENT_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6XLzdKVgiMb+Vf6+
xC/70MyVedlryV7+s0Mnz4cccfShRANCAAQJp9pHvu6lQuUFYWuiq75PRTlnQ8oR
8ca8SHyI+EQd/mk2fmwZPeI8rR36iB0ko12cifooSBpHXFXLImWOcIaO
-----END PRIVATE KEY-----`;
/** Same curve, unrelated key. */
const OTHER_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqItLGCT4O8Q4SX3h
35jiDyuKrJS1d2ZPfSI6tAXT0C6hRANCAAT71Ka4rhssUcf42MqYjA85hQdNFiov
wLRQsWlq2VgL4ADA1H4clKVcpSs+RNE+4eeeAHdS+fuXOYAQMU32GbAh
-----END PRIVATE KEY-----`;
/** Same key and subject as CLIENT_CERT_PEM, signed for 2020-01-01 .. 2020-01-02. */
const EXPIRED_CLIENT_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBHTCBxAICQAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOYnJpZGdlLXRlc3Qt
Y2EwHhcNMjAwMTAxMDAwMDAwWhcNMjAwMTAyMDAwMDAwWjAcMRowGAYDVQQDDBFi
cmlkZ2UtdGVzdC1kYXRlZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAmn2ke+
7qVC5QVha6Krvk9FOWdDyhHxxrxIfIj4RB3+aTZ+bBk94jytHfqIHSSjXZyJ+ihI
GkdcVcsiZY5who4wCgYIKoZIzj0EAwIDSAAwRQIhAN0rmLBpIxuI+eAW9Qnnnfak
SbLZSNSOIhRVNn/WwkgHAiAbIPNaJnroKUnIFgmkyjrtKLECR8SxzjroJIUFIp8n
zA==
-----END CERTIFICATE-----`;
/** Same key and subject as CLIENT_CERT_PEM, signed for 2035-01-01 .. 2035-01-02. */
const FUTURE_CLIENT_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBHDCBxAICUAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOYnJpZGdlLXRlc3Qt
Y2EwHhcNMzUwMTAxMDAwMDAwWhcNMzUwMTAyMDAwMDAwWjAcMRowGAYDVQQDDBFi
cmlkZ2UtdGVzdC1kYXRlZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAmn2ke+
7qVC5QVha6Krvk9FOWdDyhHxxrxIfIj4RB3+aTZ+bBk94jytHfqIHSSjXZyJ+ihI
GkdcVcsiZY5who4wCgYIKoZIzj0EAwIDRwAwRAIgYEgEcmcmH+Y8apo0WVvQzS29
5U8YifZFozKtdVmwFjsCIAfefPX/9sOx1KCUsLn1VfTLLoenL5kBXvQGmRMMASfs
-----END CERTIFICATE-----`;

function writeFixture(dir: string, name: string, contents: string): string {
	const file = join(dir, name);
	writeFileSync(file, contents, { mode: 0o600 });
	return file;
}

function bridgeConfig(overrides: Record<string, unknown> = {}) {
	return parseBridgeConfig({
		url: "wss://edge.example/v1/tools/bridge",
		tokenEnv: TOKEN_ENV,
		...overrides,
	});
}

/** Deliver the same onerror -> 1006 onclose sequence Bun uses for a failed dial. */
function failConnection(socket: FakeWebSocket, failure: { code?: string; message?: string }, closeCode = 1006): void {
	const message =
		failure.message ??
		`WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: ${failure.code ?? "Failed to connect"}`;
	const error = new Error(message) as Error & { code?: string };
	if (failure.code !== undefined) error.code = failure.code;
	socket.onerror?.({ error, message } as unknown as Event);
	socket.onclose?.({ code: closeCode, reason: "", wasClean: false } as CloseEvent);
}

/** Complete the protocol handshake on a fake socket. */
function openWithHelloAck(socket: FakeWebSocket): void {
	socket.readyState = FakeWebSocket.OPEN;
	socket.onopen?.();
	socket.onmessage?.({
		data: JSON.stringify({
			type: "hello_ack",
			protocol: 1,
			bridgeId: "fake-bridge",
			server: { name: "fake-broker", version: "1" },
			heartbeatMs: 30_000,
			jobTimeoutMs: 30_000,
			maxOutputBytes: 256 * 1024,
		}),
	} as MessageEvent);
}

const TLS_ALERT = {
	code: "EPROTO",
	message:
		"WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: TLS handshake failed: error:1000045c:SSL routines:OPENSSL_internal:TLSV1_ALERT_CERTIFICATE_REQUIRED",
};

/**
 * Bun labels a socket reset during the TLS phase "TLS handshake failed" but
 * still attaches the network errno. This must never count as a TLS fault.
 */
const TLS_PHASE_RESET = {
	code: "ECONNRESET",
	message:
		"WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: TLS handshake failed: Client network socket disconnected before secure TLS connection was established",
};

describe("RemoteBridge TLS failure classification", () => {
	test("a certificate verification failure stops the loop on the first attempt", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const bridge = new RemoteBridge(bridgeConfig({ bridgeId: "ws-cert-stop" }), new AuditLog(undefined), log);
		bridge.start();
		try {
			expect(FakeWebSocket.instances).toBe(1);
			failConnection(FakeWebSocket.current!, {
				code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
				message:
					"WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: TLS handshake failed: unable to verify the first certificate",
			});
			expect(bridge.state).toBe("error");
			expect(bridge.status().reconnectAttempts).toBe(0);
			const status = bridge.statusText();
			expect(status).toContain("remote-models bridge: error");
			expect(status).toContain("TLS certificate verification failed");
			expect(status).toContain("UNABLE_TO_VERIFY_LEAF_SIGNATURE");
			expect(status).toContain("reconnect cannot succeed until tls.caFile");
			// An explicit start still dials: the certificate may have been fixed.
			bridge.start();
			expect(FakeWebSocket.instances).toBe(2);
		} finally {
			bridge.stop();
		}
	});

	test("generic TLS handshake failures need two in a row; a transient failure resets the streak", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const bridge = new RemoteBridge(bridgeConfig({ bridgeId: "ws-generic-tls" }), new AuditLog(undefined), log);
		bridge.start();
		try {
			failConnection(FakeWebSocket.current!, TLS_ALERT);
			expect(bridge.state).toBe("connecting");
			expect(bridge.status().reconnectAttempts).toBe(1);

			// A reset during the TLS phase ("TLS handshake failed" text) still
			// carries a network errno, so it resets the streak rather than
			// counting as a TLS fault.
			bridge.stop();
			bridge.start();
			failConnection(FakeWebSocket.current!, TLS_PHASE_RESET);
			expect(bridge.state).toBe("connecting");

			// One TLS failure after the reset is not enough to latch.
			bridge.stop();
			bridge.start();
			failConnection(FakeWebSocket.current!, TLS_ALERT);
			expect(bridge.state).toBe("connecting");

			// The second consecutive TLS failure stops the reconnect loop.
			bridge.stop();
			bridge.start();
			failConnection(FakeWebSocket.current!, TLS_ALERT);
			expect(bridge.state).toBe("error");
			expect(bridge.statusText()).toContain("TLS handshake failed");
			expect(bridge.statusText()).toContain("2 times in a row");
			expect(bridge.status().reconnectAttempts).toBe(3);

			bridge.start();
			expect(FakeWebSocket.instances).toBe(5);
		} finally {
			bridge.stop();
		}
	});

	test("transient network failures never latch, even with TLS files configured", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-net-"));
		const bridge = new RemoteBridge(
			bridgeConfig({
				bridgeId: "ws-net-transient",
				tls: {
					caFile: join(dir, "ca.pem"),
					certFile: join(dir, "client.pem"),
					keyFile: join(dir, "client.key"),
				},
			}),
			new AuditLog(undefined),
			log,
		);
		try {
			bridge.start();
			for (let attempt = 0; attempt < 5; attempt++) {
				if (attempt > 0) {
					bridge.stop();
					bridge.start();
				}
				failConnection(
					FakeWebSocket.current!,
					attempt % 2 === 0
						? TLS_PHASE_RESET
						: {
								code: "ETIMEDOUT",
								message:
									"WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: Failed to connect",
							},
				);
				expect(bridge.state).toBe("connecting");
			}
			expect(bridge.status().lastError).toBe("websocket error (handshake or transport failure)");
			expect(bridge.status().reconnectAttempts).toBe(5);
		} finally {
			bridge.stop();
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a successful handshake resets an earlier TLS failure streak", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const bridge = new RemoteBridge(bridgeConfig({ bridgeId: "ws-streak-reset" }), new AuditLog(undefined), log);
		bridge.start();
		try {
			failConnection(FakeWebSocket.current!, TLS_ALERT);
			expect(bridge.state).toBe("connecting");

			bridge.stop();
			bridge.start();
			openWithHelloAck(FakeWebSocket.current!);
			expect(bridge.state).toBe("online");

			// The online handshake reset the streak: one TLS failure would have
			// been the second consecutive one otherwise.
			bridge.stop();
			bridge.start();
			failConnection(FakeWebSocket.current!, TLS_ALERT);
			expect(bridge.state).toBe("connecting");
			expect(bridge.statusText()).toContain("remote-models bridge: connecting");
		} finally {
			bridge.stop();
		}
	});
});

describe("RemoteBridge X509 precheck", () => {
	test("expired and not-yet-valid client certificates fail closed before dialing", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-x509-"));
		try {
			const key = writeFixture(dir, "client.key", CLIENT_KEY_PEM);
			const expiredCert = writeFixture(dir, "expired.pem", EXPIRED_CLIENT_CERT_PEM);
			const futureCert = writeFixture(dir, "future.pem", FUTURE_CLIENT_CERT_PEM);

			const expired = new RemoteBridge(
				bridgeConfig({ bridgeId: "ws-x509-expired", tls: { certFile: expiredCert, keyFile: key } }),
				new AuditLog(undefined),
				log,
			);
			expired.start();
			expect(FakeWebSocket.instances).toBe(0);
			expect(expired.state).toBe("error");
			expect(expired.statusText()).toContain("client certificate is expired");
			expired.start();
			expect(FakeWebSocket.instances).toBe(0);
			expired.stop();

			const future = new RemoteBridge(
				bridgeConfig({ bridgeId: "ws-x509-future", tls: { certFile: futureCert, keyFile: key } }),
				new AuditLog(undefined),
				log,
			);
			future.start();
			expect(FakeWebSocket.instances).toBe(0);
			expect(future.state).toBe("error");
			expect(future.statusText()).toContain("client certificate is not valid yet");
			future.stop();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a client key that does not match the certificate fails closed before dialing", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-key-"));
		try {
			const cert = writeFixture(dir, "client.pem", CLIENT_CERT_PEM);
			const matchingKey = writeFixture(dir, "client.key", CLIENT_KEY_PEM);
			const otherKey = writeFixture(dir, "other.key", OTHER_KEY_PEM);

			const matching = new RemoteBridge(
				bridgeConfig({ bridgeId: "ws-key-match", tls: { certFile: cert, keyFile: matchingKey } }),
				new AuditLog(undefined),
				log,
			);
			matching.start();
			expect(FakeWebSocket.instances).toBe(1);
			matching.stop();

			const mismatched = new RemoteBridge(
				bridgeConfig({ bridgeId: "ws-key-mismatch", tls: { certFile: cert, keyFile: otherKey } }),
				new AuditLog(undefined),
				log,
			);
			mismatched.start();
			expect(FakeWebSocket.instances).toBe(1);
			expect(mismatched.state).toBe("error");
			expect(mismatched.statusText()).toContain("client certificate does not match tls.keyFile");
			mismatched.stop();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("RemoteBridge certificate pin", () => {
	test("passes a checkServerIdentity hook to the WebSocket tls options", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-"));
		try {
			const pinFile = join(dir, "server.pin");
			// Uppercase hex is normalized to lowercase by the pin reader.
			writeFileSync(pinFile, `${"AB".repeat(32)}\n`, { mode: 0o600 });
			const config = bridgeConfig({ bridgeId: "ws-pin-valid", tls: { pinFile } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				expect(captured).toBeDefined();
				const tls = captured!.options.tls!;
				expect(typeof tls.checkServerIdentity).toBe("function");
				expect(bridge.state).toBe("connecting");
				expect(bridge.statusText()).toContain("tls.pinFile");
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a missing pin file is a permanent error and never dials", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-missing-"));
		try {
			const config = bridgeConfig({ bridgeId: "ws-pin-missing", tls: { pinFile: join(dir, "absent.pin") } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				expect(FakeWebSocket.instances).toBe(0);
				expect(bridge.state).toBe("error");
				expect(bridge.status().reconnectAttempts).toBe(0);
				expect(bridge.status().lastError).toMatch(/tls\.pinFile/);
				// An explicit start retries (the pin may be provisioned later)
				// but still never downgrades to CA-only trust.
				bridge.start();
				expect(FakeWebSocket.instances).toBe(0);
				expect(bridge.state).toBe("error");
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a direct config cannot bypass the pin with rejectUnauthorized:false", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-insecure-"));
		try {
			const pinFile = join(dir, "server.pin");
			writeFileSync(pinFile, "ab".repeat(32), { mode: 0o600 });
			// Bypass the parser guard on purpose: RemoteBridge itself must also
			// refuse a direct config that would disable the pin check.
			const parsed = bridgeConfig({ bridgeId: "ws-pin-insecure", tls: { pinFile } });
			const config = { ...parsed, tls: { ...parsed.tls!, rejectUnauthorized: false } };
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				expect(FakeWebSocket.instances).toBe(0);
				expect(bridge.state).toBe("error");
				expect(bridge.status().lastError).toMatch(/rejectUnauthorized/);
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a malformed pin file fails closed before dialing", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-bad-"));
		try {
			const pinFile = join(dir, "malformed.pin");
			writeFileSync(pinFile, "not-a-fingerprint\n", { mode: 0o600 });
			const config = bridgeConfig({ bridgeId: "ws-pin-malformed", tls: { pinFile } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				expect(FakeWebSocket.instances).toBe(0);
				expect(bridge.state).toBe("error");
				expect(bridge.status().lastError).toMatch(/tls\.pinFile/);
				expect(bridge.status().lastError).toMatch(/SHA-256 hex/);
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("a pin mismatch is a certificate failure that stops the reconnect loop", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-mismatch-"));
		try {
			const pinFile = join(dir, "server.pin");
			writeFileSync(pinFile, "ab".repeat(32), { mode: 0o600 });
			const config = bridgeConfig({ bridgeId: "ws-pin-mismatch", tls: { pinFile } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				expect(FakeWebSocket.instances).toBe(1);
				failConnection(FakeWebSocket.current!, {
					code: "CERT_PIN_MISMATCH",
					message:
						"WebSocket connection to 'wss://edge.example/v1/tools/bridge' failed: the server certificate does not match tls.pinFile (possible MITM)",
				});
				expect(bridge.state).toBe("error");
				expect(bridge.status().reconnectAttempts).toBe(0);
				const status = bridge.statusText();
				expect(status).toContain("TLS certificate verification failed");
				expect(status).toContain("CERT_PIN_MISMATCH");
				expect(status).toContain("tls.pinFile");
				expect(status).toContain("possible MITM");
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("Bun's generic hostname wrapping is still reported against the configured pin", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-wrapped-"));
		try {
			const pinFile = join(dir, "server.pin");
			writeFileSync(pinFile, "ef".repeat(32), { mode: 0o600 });
			const config = bridgeConfig({ bridgeId: "ws-pin-wrapped", tls: { pinFile } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				// This is what Bun 1.4.5 actually reports when checkServerIdentity
				// rejects a pin: the custom code/message are replaced.
				failConnection(FakeWebSocket.current!, {
					code: "ERR_TLS_CERT_ALTNAME_INVALID",
					message: "WebSocket connection failed: TLS handshake failed: Hostname/IP does not match certificate's altnames",
				});
				expect(bridge.state).toBe("error");
				expect(bridge.status().reconnectAttempts).toBe(0);
				const status = bridge.statusText();
				expect(status).toContain("tls.pinFile");
				expect(status).toContain("possible MITM");
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("pin text without an error code still classifies as a certificate failure", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-pin-text-"));
		try {
			const pinFile = join(dir, "server.pin");
			writeFileSync(pinFile, "cd".repeat(32), { mode: 0o600 });
			const config = bridgeConfig({ bridgeId: "ws-pin-text", tls: { pinFile } });
			const bridge = new RemoteBridge(config, new AuditLog(undefined), log);
			bridge.start();
			try {
				failConnection(FakeWebSocket.current!, {
					message: "WebSocket handshake failed: the server certificate does not match tls.pinFile (possible MITM)",
				});
				expect(bridge.state).toBe("error");
				expect(bridge.status().reconnectAttempts).toBe(0);
				expect(bridge.statusText()).toContain("possible MITM");
			} finally {
				bridge.stop();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
