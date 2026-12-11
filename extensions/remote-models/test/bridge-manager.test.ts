import { describe, expect, test } from "bun:test";
import { parseBridgeConfig } from "../src/bridge/config";
import { BridgeManager } from "../src/bridge/manager";

const log = { info: () => {}, error: () => {} };

function bridgeConfig(bridgeId?: string) {
	return parseBridgeConfig({
		enabled: true,
		url: "wss://broker.example/v1/tools/bridge",
		...(bridgeId ? { bridgeId } : {}),
		tokenEnv: "REMOTE_BRIDGE_TOKEN",
		allowlist: ["echo"],
		cwdRoot: "/tmp/remote-models-test-work",
		safePath: "/usr/bin:/bin",
	});
}

describe("BridgeManager", () => {
	test("shares one bridge per url + bridgeId with reference counting", () => {
		const manager = new BridgeManager();
		const config = bridgeConfig();
		const first = manager.acquire(config, log);
		const second = manager.acquire(config, log);

		expect(first.bridge).toBe(second.bridge);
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
		const a = manager.acquire(bridgeConfig("bridge-a"), log);
		const b = manager.acquire(bridgeConfig("bridge-b"), log);
		expect(a.bridge).not.toBe(b.bridge);
		expect(manager.count()).toBe(2);
		a.release();
		b.release();
		expect(manager.count()).toBe(0);
	});
});
