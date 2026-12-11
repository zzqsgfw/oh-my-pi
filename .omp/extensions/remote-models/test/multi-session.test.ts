/**
 * Same-process multi-session behavior.
 *
 * One OMP process (main session, subagents and parallel sessions) shares a
 * single process-level runtime keyed by remote home + legacy config path: one
 * inventory load, one watcher, one set of provider owners and one RemoteBridge
 * per full bridge config. These tests drive RemoteRuntime directly with fake
 * WebSockets and injected discovery fetches; no gateway or broker is touched.
 *
 * The broker-side counterpart (independent OMP processes) is covered in
 * broker-multiprocess.test.ts; README "Multiple sessions and processes"
 * documents the resulting limitations.
 */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import { ConcurrencyLimiter, TokenBucketLimiter } from "../../../../packages/remote-models/src/server/limits";
import { DEFAULT_SERVER_LIMITS } from "../../../../packages/remote-models/src/shared/config";
import remoteModelsExtension from "../index";
import { BridgeManager } from "../src/bridge/manager";
import { ModelDiscovery } from "../src/discovery";
import { RemoteRuntime, type RemoteRuntimeOptions } from "../src/runtime";
import { TlsProxyRegistry } from "../src/tls-proxy";

type Frame = Record<string, any>;

const BRIDGE_TOKEN_ENV = "OMP_MULTI_SESSION_BRIDGE_TOKEN";
const originalWebSocket = globalThis.WebSocket;
const originalRemoteHome = process.env.OMP_REMOTE_HOME;
const originalRemoteConfig = process.env.OMP_REMOTE_CONFIG;
const originalBridgeToken = process.env[BRIDGE_TOKEN_ENV];

const homes: string[] = [];
const runtimes: RemoteRuntime[] = [];
const registries: TlsProxyRegistry[] = [];
let restoreWatchSpy: (() => void) | undefined;

const ack: Frame = {
	type: "hello_ack",
	protocol: 1,
	bridgeId: "fake",
	server: { name: "fake-broker", version: "1" },
	heartbeatMs: 30_000,
	jobTimeoutMs: 30_000,
	maxOutputBytes: 256 * 1024,
};

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];

	readyState = FakeWebSocket.CONNECTING;
	sent: Frame[] = [];
	closes: Array<{ code?: number; reason?: string }> = [];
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

	send(data: string): void {
		this.sent.push(JSON.parse(data) as Frame);
	}

	close(code?: number, reason?: string): void {
		this.readyState = FakeWebSocket.CLOSED;
		this.closes.push({ code, reason });
	}

	/** Bring the socket up and complete the protocol handshake. */
	open(): void {
		this.readyState = FakeWebSocket.OPEN;
		this.onopen?.();
		this.server(ack);
	}

	/** Deliver one broker frame to the bridge. */
	server(frame: Frame): void {
		this.onmessage?.({ data: JSON.stringify(frame) } as MessageEvent);
	}

	frames(type: string, jobId?: string): Frame[] {
		return this.sent.filter(frame => frame.type === type && (jobId === undefined || frame.jobId === jobId));
	}
}

beforeEach(() => {
	FakeWebSocket.instances = [];
});

afterEach(async () => {
	restoreWatchSpy?.();
	restoreWatchSpy = undefined;
	for (const runtime of runtimes.splice(0)) await runtime.dispose();
	for (const registry of registries.splice(0)) registry.closeAll();
	for (const home of homes.splice(0)) rmSync(home, { recursive: true, force: true });
	globalThis.WebSocket = originalWebSocket;
	FakeWebSocket.instances = [];
	if (originalRemoteHome === undefined) delete process.env.OMP_REMOTE_HOME;
	else process.env.OMP_REMOTE_HOME = originalRemoteHome;
	if (originalRemoteConfig === undefined) delete process.env.OMP_REMOTE_CONFIG;
	else process.env.OMP_REMOTE_CONFIG = originalRemoteConfig;
	if (originalBridgeToken === undefined) delete process.env[BRIDGE_TOKEN_ENV];
	else process.env[BRIDGE_TOKEN_ENV] = originalBridgeToken;
});

function tempHome(): string {
	const home = mkdtempSync(join(tmpdir(), "remote-models-multi-"));
	homes.push(home);
	mkdirSync(join(home, "remotes"), { recursive: true, mode: 0o700 });
	return home;
}

function writeRemote(home: string, name: string, value: unknown): string {
	const file = join(home, "remotes", name);
	mkdirSync(join(home, "remotes"), { recursive: true, mode: 0o700 });
	writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
	return file;
}

const bridgeSection = (extra: Record<string, unknown> = {}) => ({
	url: "wss://edge.example/v1/tools/bridge",
	tokenEnv: BRIDGE_TOKEN_ENV,
	...extra,
});

function remote(id: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		id,
		provider: id,
		baseUrl: "https://gateway.example/v1",
		bridge: { enabled: false },
		...overrides,
	};
}

const offlineFetch = (async () => {
	throw new TypeError("fetch disabled in multi-session tests");
}) as unknown as typeof fetch;

interface RecordedBinding {
	providers: Map<string, ProviderConfig>;
	events: string[];
	api: {
		register(name: string, config: ProviderConfig): void;
		unregister(name: string): void;
	};
}

function recordingBinding(): RecordedBinding {
	const providers = new Map<string, ProviderConfig>();
	const events: string[] = [];
	return {
		providers,
		events,
		api: {
			register(name, config) {
				events.push(`register:${name}`);
				providers.set(name, config);
			},
			unregister(name) {
				events.push(`unregister:${name}`);
				providers.delete(name);
			},
		},
	};
}

function makeRuntime(home: string, options: Partial<RemoteRuntimeOptions> = {}): RemoteRuntime {
	const registry = new TlsProxyRegistry();
	registries.push(registry);
	const runtime = new RemoteRuntime({
		env: { HOME: home },
		home,
		watch: false,
		proxies: registry,
		bridgeManager: new BridgeManager(),
		discovery: new ModelDiscovery({ fetchImpl: offlineFetch }),
		geminiDiscovery: new ModelDiscovery({ flavor: "gemini", fetchImpl: offlineFetch }),
		...options,
	});
	runtimes.push(runtime);
	return runtime;
}

async function waitFor(check: () => boolean, timeoutMs = 20_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (check()) return;
		await Bun.sleep(10);
	}
	throw new Error("condition was not met before the timeout");
}

function stdoutOf(socket: FakeWebSocket, jobId: string): string {
	return [...socket.frames("stdout", jobId), ...socket.frames("stderr", jobId)]
		.map(frame => Buffer.from(frame.data, "base64").toString("utf8"))
		.join("");
}

function countWatchCalls(): { count(): number; restore(): void } {
	const originalWatch = fs.watch;
	const spy = spyOn(fs, "watch");
	let calls = 0;
	spy.mockImplementation(((dir: any, options: any, listener: any) => {
		calls++;
		return (originalWatch as any)(dir, options, listener);
	}) as any);
	return { count: () => calls, restore: () => spy.mockRestore() };
}

describe("RemoteRuntime multi-session lifecycle", () => {
	test("concurrent sessionStart loads once, starts one watcher and one shared bridge", async () => {
		const home = tempHome();
		const tokenFile = join(home, "remotes", "model.token");
		writeFileSync(tokenFile, "token-one\n");
		writeRemote(home, "alpha.json", remote("alpha", { tokenFile, bridge: bridgeSection() }));

		let modelReads = 0;
		const runtime = makeRuntime(home, {
			env: { HOME: home, [BRIDGE_TOKEN_ENV]: "bridge-token" },
			watch: true,
			debounceMs: 10,
			readTokenFile: async file => {
				if (file === tokenFile) modelReads++;
				return readFileSync(file, "utf8").trim();
			},
		});
		const sessionA = recordingBinding();
		const sessionB = recordingBinding();
		runtime.bind(sessionA.api);
		runtime.bind(sessionB.api);

		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const watch = countWatchCalls();
		restoreWatchSpy = watch.restore;
		try {
			await Promise.all([runtime.sessionStart(), runtime.sessionStart()]);

			// One serialized reload for the first reference; the second session
			// joins the same runtime without loading the inventory again.
			expect(modelReads).toBe(1);
			expect(watch.count()).toBe(1);
			expect(runtime.statusView().watcherActive).toBe(true);
			expect(FakeWebSocket.instances).toHaveLength(1);
			expect(FakeWebSocket.instances[0]!.url).toBe("wss://edge.example/v1/tools/bridge");
			const headers = FakeWebSocket.instances[0]!.options?.headers as Record<string, string>;
			expect(headers.Authorization).toBe("Bearer bridge-token");

			// Both session registries receive the provider exactly once, and both
			// resolve to the same process-level provider spec.
			for (const binding of [sessionA, sessionB]) {
				expect([...binding.providers.keys()]).toEqual(["alpha"]);
				expect(binding.events).toEqual(["register:alpha"]);
			}
			expect(sessionA.providers.get("alpha")).toBe(sessionB.providers.get("alpha"));

			// A single watcher instance picks up the token rotation.
			writeFileSync(tokenFile, "token-two\n");
			await waitFor(() => modelReads >= 2);
			expect(watch.count()).toBe(1);
			expect(FakeWebSocket.instances).toHaveLength(1);
			expect(sessionA.providers.get("alpha")!.apiKey).toBe("token-two");
			expect(sessionB.providers.get("alpha")!.apiKey).toBe("token-two");
		} finally {
			watch.restore();
			restoreWatchSpy = undefined;
		}
	}, 30_000);

	test("concurrent sessionShutdown releases the shared bridge and watcher only at the last session", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha", { bridge: bridgeSection() }));
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, {
			env: { HOME: home, [BRIDGE_TOKEN_ENV]: "bridge-token" },
			watch: true,
			debounceMs: 10,
			bridgeManager: manager,
		});
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		await Promise.all([runtime.sessionStart(), runtime.sessionStart()]);
		const socket = FakeWebSocket.instances[0]!;
		expect(manager.count()).toBe(1);
		expect(runtime.statusView().watcherActive).toBe(true);

		const first = runtime.sessionShutdown();
		const second = runtime.sessionShutdown();
		await first;
		// The first shutdown only drops one reference.
		expect(manager.count()).toBe(1);
		expect(runtime.statusView().watcherActive).toBe(true);
		expect(socket.closes).toHaveLength(0);

		await second;
		expect(manager.count()).toBe(0);
		expect(runtime.statusView().watcherActive).toBe(false);
		expect(socket.closes).toHaveLength(1);
	});

	test("two sessions share one bridge; concurrent exec jobs stay isolated; pause and resume are process-wide", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha", { bridge: bridgeSection() }));
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, {
			env: { HOME: home, [BRIDGE_TOKEN_ENV]: "bridge-token" },
			bridgeManager: manager,
		});
		const sessionA = recordingBinding();
		const sessionB = recordingBinding();
		runtime.bind(sessionA.api);
		runtime.bind(sessionB.api);
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		await Promise.all([runtime.sessionStart(), runtime.sessionStart()]);
		// Two sessions acquired the same bridge: exactly one WebSocket.
		expect(manager.count()).toBe(1);
		expect(FakeWebSocket.instances).toHaveLength(1);

		const socket = FakeWebSocket.instances[0]!;
		socket.open();
		expect(runtime.statusView().remotes[0]!.bridge.state).toBe("online");

		// Two exec frames arrive back-to-back; each result and stream frame must
		// stay on its own job id.
		socket.server({
			type: "exec",
			jobId: "job-a",
			argv: ["sh", "-c", "sleep 0.05; printf AAA"],
			cwd: process.cwd(),
		});
		socket.server({
			type: "exec",
			jobId: "job-b",
			argv: ["sh", "-c", "printf BBB"],
			cwd: process.cwd(),
		});
		await waitFor(() => socket.frames("result", "job-a").length > 0 && socket.frames("result", "job-b").length > 0);
		expect(stdoutOf(socket, "job-a")).toBe("AAA");
		expect(stdoutOf(socket, "job-b")).toBe("BBB");
		expect(socket.frames("result", "job-a")[0]!.exitCode).toBe(0);
		expect(socket.frames("result", "job-b")[0]!.exitCode).toBe(0);

		// Pause issued from one session stops the shared socket for both.
		runtime.pauseBridge("alpha");
		const paused = runtime.statusView().remotes[0]!;
		expect(paused.bridge.paused).toBe(true);
		expect(paused.bridge.state).toBe("stopped");
		// runtime.pauseBridge stops the shared socket; the paused flag lives on
		// the remote state so session_start cannot reconnect it.
		expect(socket.closes.at(-1)).toMatchObject({ code: 1000, reason: "bridge stopped" });

		// A third session starting while paused must not reconnect.
		await runtime.sessionStart();
		expect(FakeWebSocket.instances).toHaveLength(1);
		expect(manager.count()).toBe(1);

		// Resume reconnects once and the new socket serves jobs again.
		runtime.resumeBridge("alpha");
		expect(runtime.statusView().remotes[0]!.bridge.paused).toBe(false);
		expect(FakeWebSocket.instances).toHaveLength(2);
		const resumed = FakeWebSocket.instances[1]!;
		resumed.open();
		resumed.server({
			type: "exec",
			jobId: "job-c",
			argv: ["sh", "-c", "printf CCC"],
			cwd: process.cwd(),
		});
		await waitFor(() => resumed.frames("result", "job-c").length > 0);
		expect(stdoutOf(resumed, "job-c")).toBe("CCC");

		// Both original sessions plus the paused-start session are still bound.
		expect([...sessionA.providers.keys()]).toEqual(["alpha"]);
		expect([...sessionB.providers.keys()]).toEqual(["alpha"]);
		await runtime.sessionShutdown();
		await runtime.sessionShutdown();
		expect(manager.count()).toBe(1);
		await runtime.sessionShutdown();
		expect(manager.count()).toBe(0);
	});

	test("concurrent reloads serialize and never duplicate provider registrations or bridge sockets", async () => {
		const home = tempHome();
		const tokenFile = join(home, "remotes", "model.token");
		writeFileSync(tokenFile, "token-one\n");
		writeRemote(home, "alpha.json", remote("alpha", { tokenFile, bridge: bridgeSection() }));

		let inFlight = 0;
		let maxInFlight = 0;
		let reads = 0;
		const runtime = makeRuntime(home, {
			env: { HOME: home, [BRIDGE_TOKEN_ENV]: "bridge-token" },
			readTokenFile: async file => {
				reads++;
				inFlight++;
				maxInFlight = Math.max(maxInFlight, inFlight);
				try {
					await Bun.sleep(15);
					return readFileSync(file, "utf8").trim();
				} finally {
					inFlight--;
				}
			},
		});
		const binding = recordingBinding();
		runtime.bind(binding.api);
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		await runtime.sessionStart();
		expect(binding.events).toEqual(["register:alpha"]);
		expect(FakeWebSocket.instances).toHaveLength(1);

		reads = 0;
		maxInFlight = 0;
		await Promise.all([runtime.reload("one"), runtime.reload("two"), runtime.reload("three")]);
		// The runtime queue runs one apply at a time.
		expect(maxInFlight).toBe(1);
		expect(reads).toBe(3);
		expect(binding.events).toEqual(["register:alpha"]);
		expect(FakeWebSocket.instances).toHaveLength(1);

		// A concurrent token rotation applies once (unregister + register) even
		// though two reloads race; the second sees the same fingerprint.
		writeFileSync(tokenFile, "token-two\n");
		reads = 0;
		maxInFlight = 0;
		await Promise.all([runtime.reload("manual-one"), runtime.reload("manual-two")]);
		expect(maxInFlight).toBe(1);
		expect(reads).toBe(2);
		expect(binding.providers.get("alpha")!.apiKey).toBe("token-two");
		expect(binding.events.filter(event => event === "register:alpha")).toHaveLength(2);
		expect(binding.events.filter(event => event === "unregister:alpha")).toHaveLength(1);
		expect(FakeWebSocket.instances).toHaveLength(1);
	});

	test("two remotes with different broker endpoints run independent bridges and jobs", async () => {
		const home = tempHome();
		writeRemote(
			home,
			"alpha.json",
			remote("alpha", { bridge: bridgeSection({ url: "wss://broker-a.example/v1/tools/bridge" }) }),
		);
		writeRemote(
			home,
			"beta.json",
			remote("beta", { bridge: bridgeSection({ url: "wss://broker-b.example/v1/tools/bridge" }) }),
		);
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, {
			env: { HOME: home, [BRIDGE_TOKEN_ENV]: "bridge-token" },
			bridgeManager: manager,
		});
		const sessionA = recordingBinding();
		const sessionB = recordingBinding();
		runtime.bind(sessionA.api);
		runtime.bind(sessionB.api);
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		await Promise.all([runtime.sessionStart(), runtime.sessionStart()]);
		expect(manager.count()).toBe(2);
		expect(FakeWebSocket.instances).toHaveLength(2);
		for (const binding of [sessionA, sessionB]) {
			expect([...binding.providers.keys()].sort()).toEqual(["alpha", "beta"]);
		}
		const socketA = FakeWebSocket.instances.find(socket => socket.url.includes("broker-a"))!;
		const socketB = FakeWebSocket.instances.find(socket => socket.url.includes("broker-b"))!;
		socketA.open();
		socketB.open();

		socketA.server({ type: "exec", jobId: "job-a", argv: ["sh", "-c", "printf A"], cwd: process.cwd() });
		socketB.server({ type: "exec", jobId: "job-b", argv: ["sh", "-c", "printf B"], cwd: process.cwd() });
		await waitFor(() => socketA.frames("result", "job-a").length > 0 && socketB.frames("result", "job-b").length > 0);
		expect(stdoutOf(socketA, "job-a")).toBe("A");
		expect(stdoutOf(socketB, "job-b")).toBe("B");
		expect(socketA.frames("result", "job-b")).toHaveLength(0);
		expect(socketB.frames("result", "job-a")).toHaveLength(0);

		// Pausing one remote never touches the other remote's broker socket.
		runtime.pauseBridge("alpha");
		const view = runtime.statusView();
		const alpha = view.remotes.find(item => item.id === "alpha")!;
		const beta = view.remotes.find(item => item.id === "beta")!;
		expect(alpha.bridge.paused).toBe(true);
		expect(alpha.bridge.state).toBe("stopped");
		expect(beta.bridge.paused).toBe(false);
		expect(beta.bridge.state).toBe("online");

		runtime.resumeBridge("alpha");
		await waitFor(() => FakeWebSocket.instances.filter(socket => socket.url.includes("broker-a")).length === 2);
		const resumedA = FakeWebSocket.instances.filter(socket => socket.url.includes("broker-a")).at(-1)!;
		resumedA.open();
		resumedA.server({ type: "exec", jobId: "job-a2", argv: ["sh", "-c", "printf A2"], cwd: process.cwd() });
		await waitFor(() => resumedA.frames("result", "job-a2").length > 0);
		expect(stdoutOf(resumedA, "job-a2")).toBe("A2");
		// B's socket is untouched by alpha's pause/resume.
		expect(FakeWebSocket.instances.filter(socket => socket.url.includes("broker-b"))).toHaveLength(1);

		await Promise.all([runtime.sessionShutdown(), runtime.sessionShutdown()]);
		expect(manager.count()).toBe(0);
	});

	test("provider discovery from two session bindings runs concurrently; one provider dedups in flight", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha", { baseUrl: "https://alpha.example/v1" }));
		writeRemote(home, "beta.json", remote("beta", { baseUrl: "https://beta.example/v1" }));

		let active = 0;
		let maxActive = 0;
		const hits: string[] = [];
		const fetchImpl = (async (input: string | URL | Request) => {
			const url = String(input);
			hits.push(url);
			active++;
			maxActive = Math.max(maxActive, active);
			try {
				await Bun.sleep(25);
				return Response.json({
					data: [{ id: url.includes("alpha") ? "alpha-live" : "beta-live" }],
				});
			} finally {
				active--;
			}
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });
		const runtime = makeRuntime(home, { discovery });
		await runtime.ensureLoaded();
		const sessionA = recordingBinding();
		const sessionB = recordingBinding();
		runtime.bind(sessionA.api);
		runtime.bind(sessionB.api);
		expect(sessionA.providers.get("alpha")).toBe(sessionB.providers.get("alpha"));

		const [alpha, beta] = await Promise.all([
			sessionA.providers.get("alpha")!.fetchDynamicModels!("token"),
			sessionB.providers.get("beta")!.fetchDynamicModels!("token"),
		]);
		expect(alpha.map(model => model.id)).toEqual(["alpha-live"]);
		expect(beta.map(model => model.id)).toEqual(["beta-live"]);
		// Two independent provider requests were allowed in flight together.
		expect(maxActive).toBe(2);

		// The same provider from both sessions shares one discovery instance and
		// one in-flight request (single-flight), not two concurrent probes.
		discovery.clear();
		hits.length = 0;
		maxActive = 0;
		const [first, second] = await Promise.all([
			sessionA.providers.get("alpha")!.fetchDynamicModels!("token"),
			sessionB.providers.get("alpha")!.fetchDynamicModels!("token"),
		]);
		expect(hits).toHaveLength(1);
		expect(maxActive).toBe(1);
		expect(first.map(model => model.id)).toEqual(["alpha-live"]);
		expect(second.map(model => model.id)).toEqual(["alpha-live"]);
	});
});

describe("extension-level sharing", () => {
	function fakePi(): {
		pi: ExtensionAPI;
		providers: Map<string, ProviderConfig>;
		events: Map<string, () => Promise<void>>;
	} {
		const providers = new Map<string, ProviderConfig>();
		const events = new Map<string, () => Promise<void>>();
		const pi = {
			providers,
			events,
			registerProvider(name: string, config: ProviderConfig) {
				providers.set(name, config);
			},
			unregisterProvider(name: string) {
				providers.delete(name);
			},
			registerCommand() {},
			on(name: string, handler: () => Promise<void>) {
				events.set(name, handler);
			},
			sendMessage() {},
			logger: { info() {}, error() {} },
		};
		return { pi: pi as unknown as ExtensionAPI, providers, events };
	}

	test("two concurrent extension factories share one runtime, provider spec and bridge", async () => {
		const home = tempHome();
		process.env.OMP_REMOTE_HOME = home;
		delete process.env.OMP_REMOTE_CONFIG;
		process.env[BRIDGE_TOKEN_ENV] = "shared-token";
		writeRemote(home, "shared.json", {
			id: "shared",
			provider: "shared-provider",
			baseUrl: "https://gateway.example/v1",
			bridge: bridgeSection(),
		});
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;

		const a = fakePi();
		const b = fakePi();
		try {
			await Promise.all([remoteModelsExtension(a.pi), remoteModelsExtension(b.pi)]);
			expect(a.providers.has("shared-provider")).toBe(true);
			expect(b.providers.has("shared-provider")).toBe(true);
			// The module-level runtimes map hands both sessions the same spec.
			expect(a.providers.get("shared-provider")).toBe(b.providers.get("shared-provider"));

			await Promise.all([a.events.get("session_start")!(), b.events.get("session_start")!()]);
			expect(FakeWebSocket.instances).toHaveLength(1);
			const headers = FakeWebSocket.instances[0]!.options?.headers as Record<string, string>;
			expect(headers.Authorization).toBe("Bearer shared-token");

			// The first session shutdown keeps the shared bridge; the last one
			// stops it.
			await a.events.get("session_shutdown")!();
			expect(FakeWebSocket.instances[0]!.closes).toHaveLength(0);
			await b.events.get("session_shutdown")!();
			expect(FakeWebSocket.instances[0]!.closes).toHaveLength(1);
		} finally {
			// Idempotent: calls after a successful shutdown only decrement zero.
			await a.events.get("session_shutdown")!().catch(() => {});
			await b.events.get("session_shutdown")!().catch(() => {});
		}
	});
});

describe("edge request limits with multiple sessions", () => {
	test("defaults are per edge client token, so every session presenting it shares them", () => {
		expect(DEFAULT_SERVER_LIMITS.requestsPerMinute).toBe(120);
		expect(DEFAULT_SERVER_LIMITS.maxConcurrentStreams).toBe(8);

		const clock = () => 1_000_000;
		const rate = new TokenBucketLimiter(DEFAULT_SERVER_LIMITS.requestsPerMinute, clock);
		// All sessions in one OMP process (and every process using this token)
		// authenticate as the same edge client id.
		for (let index = 0; index < DEFAULT_SERVER_LIMITS.requestsPerMinute; index++) {
			expect(rate.allow("omp-client")).toBe(true);
		}
		expect(rate.allow("omp-client")).toBe(false);
		expect(rate.allow("other-device")).toBe(true);

		const concurrency = new ConcurrencyLimiter(DEFAULT_SERVER_LIMITS.maxConcurrentStreams);
		const leases = [];
		for (let index = 0; index < DEFAULT_SERVER_LIMITS.maxConcurrentStreams; index++) {
			const lease = concurrency.tryAcquire("omp-client");
			expect(lease).not.toBeNull();
			leases.push(lease!);
		}
		expect(concurrency.tryAcquire("omp-client")).toBeNull();
		expect(concurrency.count("omp-client")).toBe(DEFAULT_SERVER_LIMITS.maxConcurrentStreams);
		const other = concurrency.tryAcquire("other-device");
		expect(other).not.toBeNull();
		for (const lease of leases) lease();
		other!();
		expect(concurrency.count("omp-client")).toBe(0);
	});
});
