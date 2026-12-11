/**
 * BridgeManager: one instance per remote/bridge key, first-acquire
 * auto-connect, and a pause hold that survives later session acquires until
 * an explicit resume.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { parseBridgeConfig } from "../src/bridge/config";
import { BridgeManager, bridgeKey } from "../src/bridge/manager";

const log = { info: () => {}, error: () => {} };

const TOKEN_ENV = "OMP_TEST_MANAGER_TOKEN";
const TOKEN_ENV_B = "OMP_TEST_MANAGER_TOKEN_B";
const originalWebSocket = globalThis.WebSocket;

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];

	readyState = FakeWebSocket.CONNECTING;
	onopen: (() => void) | null = null;
	onmessage: ((event: MessageEvent) => void) | null = null;
	onerror: ((event: Event) => void) | null = null;
	onclose: ((event: CloseEvent) => void) | null = null;

	constructor(
		readonly url: string,
		readonly options?: Bun.WebSocketOptions,
	) {
		FakeWebSocket.instances.push(this);
	}

	close(): void {
		this.readyState = FakeWebSocket.CLOSED;
	}

	send(): void {}
}

function bridgeConfig(tokenEnv = TOKEN_ENV, bridgeId?: string) {
	return parseBridgeConfig({
		url: "wss://broker.example/v1/tools/bridge",
		...(bridgeId ? { bridgeId } : {}),
		tokenEnv,
	});
}

afterEach(() => {
	globalThis.WebSocket = originalWebSocket;
	delete process.env[TOKEN_ENV];
	delete process.env[TOKEN_ENV_B];
	FakeWebSocket.instances = [];
});

describe("BridgeManager sharing", () => {
	test("shares one bridge per url + bridgeId with reference counting", () => {
		const manager = new BridgeManager();
		const config = bridgeConfig();
		const first = manager.acquire(config, log);
		const second = manager.acquire(config, log);

		expect(first.bridge).toBe(second.bridge);
		expect(first.key).toBe(second.key);
		expect(manager.count()).toBe(1);
		expect(manager.peek(config)).toBe(first.bridge);

		first.release();
		expect(manager.count()).toBe(1);
		expect(manager.peek(config)).toBe(first.bridge);

		second.release();
		expect(manager.count()).toBe(0);
		expect(manager.peek(config)).toBeUndefined();
	});

	test("release is idempotent", () => {
		const manager = new BridgeManager();
		const shared = manager.acquire(bridgeConfig(), log);
		shared.release();
		shared.release();
		expect(manager.count()).toBe(0);
	});

	test("keeps distinct bridge ids in separate entries", () => {
		const manager = new BridgeManager();
		const a = manager.acquire(bridgeConfig(TOKEN_ENV, "bridge-a"), log);
		const b = manager.acquire(bridgeConfig(TOKEN_ENV, "bridge-b"), log);
		expect(a.bridge).not.toBe(b.bridge);
		expect(manager.count()).toBe(2);
		a.release();
		b.release();
		expect(manager.count()).toBe(0);
	});
});

describe("BridgeManager multi-remote keys", () => {
	afterEach(() => {
		globalThis.WebSocket = originalWebSocket;
	});

	test("first acquire auto-connects and explicit remote keys stay separate", () => {
		process.env[TOKEN_ENV] = "token-a";
		process.env[TOKEN_ENV_B] = "token-b";
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const configA = bridgeConfig(TOKEN_ENV);
		const configB = bridgeConfig(TOKEN_ENV_B);

		const a = manager.acquire(configA, log, "remote-a");
		const b = manager.acquire(configB, log, "remote-b");

		expect(FakeWebSocket.instances).toHaveLength(2);
		expect(a.bridge).not.toBe(b.bridge);
		expect(manager.count()).toBe(2);
		expect(manager.list().map(entry => entry.key).sort()).toEqual(["remote-a", "remote-b"]);

		manager.pause("remote-a");
		expect(a.bridge.state).toBe("stopped");
		expect(manager.isPaused("remote-a")).toBe(true);
		expect(b.bridge.status().paused).toBe(false);

		manager.resume("remote-a");
		expect(manager.isPaused("remote-a")).toBe(false);
		expect(FakeWebSocket.instances).toHaveLength(3);

		a.release();
		b.release();
		expect(manager.count()).toBe(0);
	});

	test("a disabled bridge never auto-connects", () => {
		process.env[TOKEN_ENV] = "token-a";
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const config = parseBridgeConfig({
			enabled: false,
			url: "wss://broker.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
		});
		const shared = manager.acquire(config, log, "remote-off");
		expect(FakeWebSocket.instances).toHaveLength(0);
		shared.bridge.start();
		expect(FakeWebSocket.instances).toHaveLength(0);
		expect(shared.bridge.state).toBe("stopped");
		shared.release();
	});

	test("distinct tools-token sources are distinct instances even on one URL", () => {
		const manager = new BridgeManager();
		const a = manager.acquire(bridgeConfig(TOKEN_ENV), log);
		const b = manager.acquire(bridgeConfig(TOKEN_ENV_B), log);
		expect(a.bridge).not.toBe(b.bridge);
		expect(manager.count()).toBe(2);
		a.release();
		b.release();
	});
});

describe("BridgeManager pause/resume", () => {
	afterEach(() => {
		globalThis.WebSocket = originalWebSocket;
	});

	test("pause before first acquire suppresses auto-connect; resume connects", () => {
		process.env[TOKEN_ENV] = "token-a";
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const config = bridgeConfig();

		manager.pause("remote-c");
		const shared = manager.acquire(config, log, "remote-c");
		expect(FakeWebSocket.instances).toHaveLength(0);
		expect(shared.bridge.state).toBe("stopped");
		expect(shared.bridge.status().paused).toBe(true);

		manager.resume("remote-c");
		expect(FakeWebSocket.instances).toHaveLength(1);
		expect(shared.bridge.status().paused).toBe(false);

		shared.release();
	});

	test("a later acquire while paused never reconnects until resume", () => {
		process.env[TOKEN_ENV] = "token-a";
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const config = bridgeConfig();

		const first = manager.acquire(config, log, "remote-d");
		expect(FakeWebSocket.instances).toHaveLength(1);
		manager.pause("remote-d");

		// session_start of another session arrives while paused.
		const second = manager.acquire(config, log, "remote-d");
		expect(second.bridge).toBe(first.bridge);
		expect(FakeWebSocket.instances).toHaveLength(1);
		second.bridge.start();
		expect(FakeWebSocket.instances).toHaveLength(1);

		manager.resume("remote-d");
		expect(FakeWebSocket.instances).toHaveLength(2);

		first.release();
		second.release();
		expect(manager.count()).toBe(0);
		// The pause key itself is not a live entry and is gone after resume.
		expect(manager.isPaused("remote-d")).toBe(false);
	});
});

describe("BridgeManager full-config identity", () => {
	afterEach(() => {
		globalThis.WebSocket = originalWebSocket;
		FakeWebSocket.instances = [];
		delete process.env[TOKEN_ENV];
	});

	test("same url/token but a different policy is a different instance", () => {
		process.env[TOKEN_ENV] = "token-policy";
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const permissive = bridgeConfig();
		const restricted = parseBridgeConfig({
			url: "wss://broker.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
			allowlist: ["/bin/sh"],
			cwdRoot: process.cwd(),
			defaultTimeoutMs: 5_000,
			maxConcurrentJobs: 1,
			envAllowlist: ["PATH"],
			env: { LANG: "C" },
		});

		expect(bridgeKey(permissive)).not.toBe(bridgeKey(restricted));
		const a = manager.acquire(permissive, log);
		const b = manager.acquire(restricted, log);
		expect(a.bridge).not.toBe(b.bridge);
		expect(manager.count()).toBe(2);
		expect(FakeWebSocket.instances).toHaveLength(2);
		a.release();
		b.release();
	});

	test("hashes the resolved token value instead of embedding it in the key", () => {
		const first = { ...bridgeConfig(), resolvedToken: "secret-token-one" };
		const second = { ...bridgeConfig(), resolvedToken: "secret-token-two" };
		const firstKey = bridgeKey(first);
		const secondKey = bridgeKey(second);
		expect(firstKey).not.toBe(secondKey);
		expect(firstKey).not.toContain("secret-token-one");
		expect(secondKey).not.toContain("secret-token-two");
		expect(bridgeKey({ ...bridgeConfig() })).not.toBe(firstKey);
	});
});
