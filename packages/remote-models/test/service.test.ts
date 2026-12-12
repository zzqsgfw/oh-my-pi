import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { ToolsBrokerService } from "../src/adapters/tools-broker/index";
import { EdgeService } from "../src/relay/index";
import {
	type RelayService,
	type RelayServiceHealth,
	runServiceUntilSignal,
	startRelayService,
} from "../src/service";
import type { ServerConfig } from "../src/shared/types";

class FakeService implements RelayService {
	readonly name = "fake";
	calls: string[] = [];
	started = false;

	async start(): Promise<void> {
		this.calls.push("start");
		this.started = true;
	}

	health(): RelayServiceHealth {
		this.calls.push("health");
		return this.started ? { ok: true, detail: "up" } : { ok: false, detail: "down" };
	}

	async close(): Promise<void> {
		this.calls.push("close");
		this.started = false;
	}
}

async function freePort(): Promise<number> {
	const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("probe") });
	const port = probe.port;
	await probe.stop();
	if (port === undefined) throw new Error("probe server did not bind a port");
	return port;
}

async function waitFor(condition: () => boolean, label: string, ms = 2_000): Promise<void> {
	const deadline = Date.now() + ms;
	while (!condition()) {
		if (Date.now() > deadline) throw new Error(`timeout waiting for ${label}`);
		await Bun.sleep(5);
	}
}

function edgeConfig(port: number): ServerConfig {
	return {
		version: 1,
		server: {
			listen: `127.0.0.1:${port}`,
			auth: { mode: "none", clients: [] },
			limits: {
				maxBodyBytes: 1_048_576,
				maxConcurrentStreams: 8,
				requestsPerMinute: 1_000,
				upstreamTimeoutMs: 10_000,
			},
		},
		upstreams: [
			{
				id: "local",
				type: "serve",
				wire: "openai",
				baseUrl: "http://127.0.0.1:9/v1",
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
}

describe("RelayService lifecycle", () => {
	test("startRelayService starts, then requires a healthy snapshot", async () => {
		const service = new FakeService();
		await startRelayService(service);
		expect(service.calls).toEqual(["start", "health"]);
		expect(service.started).toBe(true);

		service.started = false;
		expect(service.health()).toEqual({ ok: false, detail: "down" });
	});

	test("startRelayService rejects when health reports not ready", async () => {
		const service = new FakeService();
		service.start = async () => {
			service.calls.push("start");
			service.started = false;
		};
		await expect(startRelayService(service)).rejects.toThrow(/fake failed to start: down/);
	});
});

describe("EdgeService", () => {
	const running: EdgeService[] = [];

	afterEach(async () => {
		while (running.length > 0) await running.pop()!.close();
	});

	test("start binds a listener and health/close track the process", async () => {
		const service = new EdgeService(edgeConfig(await freePort()));
		running.push(service);
		expect(service.health()).toEqual({ ok: false, detail: "not started" });

		await service.start();
		const health = service.health();
		expect(health.ok).toBe(true);
		expect(health.detail).toContain("127.0.0.1");

		await service.close();
		expect(service.health()).toEqual({ ok: false, detail: "stopped" });
	});
});

describe("ToolsBrokerService", () => {
	const scratch = mkdtempSync(path.join(tmpdir(), "omp-tools-service-"));
	const running: ToolsBrokerService[] = [];

	afterEach(async () => {
		while (running.length > 0) await running.pop()!.close();
	});

	test("start binds the broker and health/close track the process", async () => {
		const port = await freePort();
		const configPath = path.join(scratch, "tools.json");
		writeFileSync(configPath, JSON.stringify({ bind: `127.0.0.1:${port}`, tokenEnv: "OMP_TEST_TOOLS_SERVICE_TOKEN" }));
		const service = new ToolsBrokerService({
			configPath,
			env: { OMP_TEST_TOOLS_SERVICE_TOKEN: "tools-service-token-0123456789" },
		});
		running.push(service);
		expect(service.health()).toEqual({ ok: false, detail: "not started" });

		await service.start();
		expect(service.health().ok).toBe(true);
		const response = await fetch(`http://127.0.0.1:${port}/healthz`);
		expect(response.status).toBe(200);

		await service.close();
		expect(service.health()).toEqual({ ok: false, detail: "stopped" });
		await expect(fetch(`http://127.0.0.1:${port}/healthz`)).rejects.toBeDefined();
	});

	afterAll(() => {
		rmSync(scratch, { recursive: true, force: true });
	});
});

describe("runServiceUntilSignal", () => {
	test("starts and health-checks before closing on SIGTERM/SIGINT", async () => {
		const service = new FakeService();
		const exits: number[] = [];
		const listeners = new Map<string, () => void>();
		void runServiceUntilSignal(service, {
			exit: code => exits.push(code),
			signals: {
				once: (signal, listener) => {
					listeners.set(signal, listener);
				},
			},
		});
		await waitFor(() => listeners.size === 2, "signal handlers");
		expect(service.started).toBe(true);
		expect(service.calls).toEqual(["start", "health"]);

		listeners.get("SIGTERM")!();
		await waitFor(() => exits.length > 0, "service exit");
		// A second signal is ignored once shutdown has started.
		listeners.get("SIGINT")!();
		expect(service.calls).toEqual(["start", "health", "close"]);
		expect(exits).toEqual([0]);
		expect(service.started).toBe(false);
	});
});
