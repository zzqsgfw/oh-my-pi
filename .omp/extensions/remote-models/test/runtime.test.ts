import { afterEach, describe, expect, test } from "bun:test";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import { BridgeManager } from "../src/bridge/manager";
import { ModelDiscovery } from "../src/discovery";
import {
	ProviderEventStore,
	providerEventFileName,
	providerUsageFileName,
	type ProviderEventStreamHandle,
	type ProviderEventStreamOptions,
	type ProviderMetadataEventV1,
	type ProviderUsageSnapshotV1,
} from "../src/provider-events";
import { RemoteRuntime, type RemoteRuntimeOptions, remoteProviderLabel } from "../src/runtime";
import { formatRuntimeStatus, formatStartupStatus } from "../src/status";
import { TlsProxyRegistry } from "../src/tls-proxy";

const homes: string[] = [];
const runtimes: RemoteRuntime[] = [];
const registries: TlsProxyRegistry[] = [];
const originalWebSocket = globalThis.WebSocket;
const originalBridgeToken = process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN;
const originalStatusToken = process.env.OMP_RUNTIME_TEST_STATUS_TOKEN;

afterEach(async () => {
	for (const runtime of runtimes.splice(0)) await runtime.dispose();
	for (const registry of registries.splice(0)) registry.closeAll();
	for (const home of homes.splice(0)) rmSync(home, { recursive: true, force: true });
	globalThis.WebSocket = originalWebSocket;
	if (originalBridgeToken === undefined) delete process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN;
	else process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN = originalBridgeToken;
	if (originalStatusToken === undefined) delete process.env.OMP_RUNTIME_TEST_STATUS_TOKEN;
	else process.env.OMP_RUNTIME_TEST_STATUS_TOKEN = originalStatusToken;
});

function tempHome(): string {
	const home = mkdtempSync(join(tmpdir(), "remote-models-runtime-"));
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

function remote(id: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		id,
		provider: id,
		baseUrl: "http://127.0.0.1:1",
		bridge: { enabled: false },
		...overrides,
	};
}

const offlineFetch = (async () => {
	throw new TypeError("fetch disabled in runtime tests");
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
		...options,
	});
	runtimes.push(runtime);
	return runtime;
}

function readFileSafe(file: string): string | undefined {
	try {
		return readFileSync(file, "utf8");
	} catch {
		return undefined;
	}
}

async function waitFor(check: () => boolean, timeoutMs = 20_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (check()) return;
		await Bun.sleep(10);
	}
	throw new Error("condition was not met before the timeout");
}

describe("remoteProviderLabel", () => {
	test("qualifies the upstream provider with the local remote id once", () => {
		expect(remoteProviderLabel("host-uk", "antigravity-cli")).toBe("host-uk/antigravity-cli");
		expect(remoteProviderLabel("host-uk", "google-ai-ultra")).toBe("host-uk/google-ai-ultra");
		expect(remoteProviderLabel("host-uk", "host-uk/antigravity-cli")).toBe("host-uk/antigravity-cli");
		expect(remoteProviderLabel("host-uk", "host-uk")).toBe("host-uk");
	});
});

describe("RemoteRuntime provider registration", () => {
	test("registers one pi-native provider per remote", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha"));
		writeRemote(home, "beta.json", remote("beta", { baseUrl: "https://gateway.example/gw" }));

		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		expect([...binding.providers.keys()]).toEqual(["alpha", "beta"]);

		for (const name of ["alpha", "beta"]) {
			const provider = binding.providers.get(name)!;
			expect(provider.api).toBe("remote-models-pi-native");
			expect(provider.authHeader).toBe(true);
			expect(typeof provider.streamSimple).toBe("function");
			expect(typeof provider.fetchDynamicModels).toBe("function");
		}
		expect(binding.providers.get("alpha")!.baseUrl).toBe("http://127.0.0.1:1");
		expect(binding.providers.get("beta")!.baseUrl).toBe("https://gateway.example/gw");

		const view = runtime.statusView();
		expect(view.remotes.map(item => item.provider)).toEqual(["alpha", "beta"]);
	});

	test("registers a root-based remote as a pi-native provider and preserves gateway model ids", async () => {
		const home = tempHome();
		const tokenFile = join(home, "remotes", "pi.token");
		writeFileSync(tokenFile, "pi-token\n");
		writeRemote(home, "pi.json", remote("pi", { baseUrl: "http://127.0.0.1:1", tokenFile }));

		const requests: Array<{ url: string; body: unknown; auth: string | null }> = [];
		const fetchImpl = (async (input: string | URL | Request, init: RequestInit = {}) => {
			const url = String(input);
			requests.push({
				url,
				body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
				auth: new Headers(init.headers).get("authorization"),
			});
			if (url.endsWith("/v1/pi/models")) {
				return Response.json({
					models: [
						{
							id: "gpt-6",
							provider: "openai-codex",
							name: "GPT-6",
							input: ["text"],
							contextWindow: 500_000,
							maxTokens: 128_000,
						},
					],
				});
			}
			return Response.json({ error: { message: "test stop" } }, { status: 401 });
		}) as unknown as typeof fetch;
		const discovery = new ModelDiscovery({ fetchImpl });
		const runtime = makeRuntime(home, { discovery });
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const provider = binding.providers.get("pi")!;
		expect(provider.api).toBe("remote-models-pi-native");
		expect(typeof provider.streamSimple).toBe("function");
		const models = await provider.fetchDynamicModels!("pi-token");
		expect(models.map(model => model.id)).toEqual(["openai-codex/gpt-6"]);
		expect(models[0]!.inFlightKey).toBe("pi/openai-codex");

		const model = {
			id: "openai-codex/gpt-6",
			provider: "pi",
			name: "GPT-6",
			api: "openai-codex-responses",
			baseUrl: "http://127.0.0.1:1",
			headers: {},
			input: ["text"],
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			contextWindow: 128_000,
			maxTokens: 8_192,
		} as any;
		const stream = provider.streamSimple!(
			model,
			{ messages: [] } as any,
			{
				apiKey: "pi-token",
				fetch: fetchImpl,
			} as any,
		);
		await stream.result().catch(() => undefined);
		const streamRequest = requests.find(request => request.url.endsWith("/v1/pi/stream"));
		expect(streamRequest?.url).toBe("http://127.0.0.1:1/v1/pi/stream");
		expect(streamRequest?.auth).toBe("Bearer pi-token");
		expect(streamRequest?.body).toMatchObject({ modelId: "openai-codex/gpt-6" });
	});

	test("routes every remote through its own base URL and makes a removed remote unroutable", async () => {
		const home = tempHome();
		const alphaToken = join(home, "remotes", "alpha.token");
		const betaToken = join(home, "remotes", "beta.token");
		writeFileSync(alphaToken, "alpha-token\n", { mode: 0o600 });
		writeFileSync(betaToken, "beta-token\n", { mode: 0o600 });
		writeRemote(home, "alpha.json", remote("alpha", { baseUrl: "https://alpha.example", tokenFile: alphaToken }));
		writeRemote(home, "beta.json", remote("beta", { baseUrl: "https://beta.example", tokenFile: betaToken }));

		const requests: Array<{ url: string; auth: string | null }> = [];
		const fetchImpl = (async (input: string | URL | Request, init: RequestInit = {}) => {
			requests.push({ url: String(input), auth: new Headers(init.headers).get("authorization") });
			return Response.json({ error: { message: "test stop" } }, { status: 401 });
		}) as unknown as typeof fetch;

		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const alpha = binding.providers.get("alpha")!;
		const beta = binding.providers.get("beta")!;
		// One shared custom-API handler: the registry is keyed by the api id, so
		// per-remote closures would make the last registration serve everybody.
		expect(alpha.streamSimple).toBe(beta.streamSimple);

		const modelFor = (provider: string) =>
			({
				id: "openai-codex/gpt-6",
				provider,
				name: "GPT-6",
				api: "remote-models-pi-native",
				// Deliberately wrong: the dispatcher must use the provider's own
				// effective base URL, not the model's.
				baseUrl: "http://wrong.example",
				headers: {},
				input: ["text"],
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				contextWindow: 128_000,
				maxTokens: 8_192,
			}) as never;
		const streamFor = async (provider: string, config = binding.providers.get(provider)): Promise<void> => {
			const stream = config!.streamSimple!(
				modelFor(provider),
				{ messages: [] } as never,
				{ fetch: fetchImpl } as never,
			);
			await stream.result().catch(() => undefined);
		};

		await streamFor("alpha");
		await streamFor("beta");
		expect(requests.map(request => request.url)).toEqual([
			"https://alpha.example/v1/pi/stream",
			"https://beta.example/v1/pi/stream",
		]);
		expect(requests.map(request => request.auth)).toEqual(["Bearer alpha-token", "Bearer beta-token"]);

		// Removing beta unregisters its provider and leaves no handler that can
		// still reach the removed remote's URL or token.
		const removed = await runtime.remove("beta");
		expect(removed.ok).toBe(true);
		expect(binding.providers.has("beta")).toBe(false);
		const before = requests.length;
		await expect(streamFor("beta", beta)).rejects.toThrow(/provider "beta" is not configured/);
		expect(requests.length).toBe(before);

		// The remaining remote keeps streaming through its own route.
		await streamFor("alpha");
		expect(requests.at(-1)).toEqual({ url: "https://alpha.example/v1/pi/stream", auth: "Bearer alpha-token" });

		// The last removal leaves no routable provider either.
		const cleared = await runtime.remove("alpha");
		expect(cleared.ok).toBe(true);
		await expect(streamFor("alpha", alpha)).rejects.toThrow(/provider "alpha" is not configured/);
		expect(requests.length).toBe(before + 1);
	});
});

describe("RemoteRuntime apply diff", () => {
	test("registers additions, unregisters removals and re-registers changes", async () => {
		const home = tempHome();
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const alpha = remote("alpha") as never;
		await runtime.apply([alpha], "test");
		expect([...binding.providers.keys()]).toEqual(["alpha"]);
		expect(binding.events).toEqual(["register:alpha"]);

		const changed = remote("alpha", { baseUrl: "http://127.0.0.1:2" }) as never;
		const beta = remote("beta") as never;
		const outcome = await runtime.apply([changed, beta], "test");
		expect(outcome.ok).toBe(true);
		expect(outcome.added).toEqual(["beta"]);
		expect(outcome.changed).toEqual(["alpha"]);
		expect(binding.providers.get("alpha")!.baseUrl).toBe("http://127.0.0.1:2");
		expect(binding.events.slice(1).sort()).toEqual(["register:alpha", "register:beta", "unregister:alpha"]);

		const removed = await runtime.apply([beta], "test");
		expect(removed.removed).toEqual(["alpha"]);
		expect([...binding.providers.keys()]).toEqual(["beta"]);
		expect(binding.events.at(-1)).toBe("unregister:alpha");

		// A provider/model set change asks the session to reselect its model.
		const status = formatRuntimeStatus(runtime.statusView());
		expect(status.lines.join("\n")).toContain('provider "alpha" changed; reselect');
	});

	test("rejects an invalid batch as a whole and keeps the old state", async () => {
		const home = tempHome();
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		await runtime.apply([remote("alpha") as never], "test");
		const eventsBefore = [...binding.events];

		const duplicate = await runtime.apply(
			[remote("one", { provider: "alpha" }) as never, remote("two", { provider: "alpha" }) as never],
			"test",
		);
		expect(duplicate.ok).toBe(false);
		expect(duplicate.rejected).toMatch(/duplicate provider "alpha"/);
		expect([...binding.providers.keys()]).toEqual(["alpha"]);
		expect(binding.events).toEqual(eventsBefore);
		expect(runtime.statusView().lastError).toMatch(/duplicate provider/);

		const invalidUrl = await runtime.apply([remote("bad", { baseUrl: "ftp://gateway.example" }) as never], "test");
		expect(invalidUrl.ok).toBe(false);
		expect([...binding.providers.keys()]).toEqual(["alpha"]);

		const legacyOpenAi = await runtime.apply(
			[remote("legacy", { baseUrl: "https://gateway.example/v1" }) as never],
			"test",
		);
		expect(legacyOpenAi.ok).toBe(false);
		expect(legacyOpenAi.rejected).toMatch(/legacy OpenAI/);
		expect([...binding.providers.keys()]).toEqual(["alpha"]);
	});

	test("remove() deletes the inventory file and unregisters its providers", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha"));
		writeRemote(home, "beta.json", remote("beta"));
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const result = await runtime.remove("alpha");
		expect(result.ok).toBe(true);
		expect([...binding.providers.keys()]).toEqual(["beta"]);
		expect(runtime.statusView().remotes.map(item => item.id)).toEqual(["beta"]);
	});
});

describe("RemoteRuntime token files", () => {
	test("re-reads tokenFile on every apply and keeps the old token on failure", async () => {
		const home = tempHome();
		const tokenFile = join(home, "uk", "model.token");
		mkdirSync(join(home, "uk"), { recursive: true });
		writeFileSync(tokenFile, "token-one\n");

		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const entry = remote("uk", { tokenFile }) as never;
		await runtime.apply([entry], "test");
		expect(binding.providers.get("uk")!.apiKey).toBe("token-one");
		expect(runtime.statusView().remotes[0]!.token).toMatchObject({ source: "file", set: true });

		writeFileSync(tokenFile, "token-two\n");
		const changed = await runtime.apply([entry], "test");
		expect(changed.changed).toEqual(["uk"]);
		expect(binding.providers.get("uk")!.apiKey).toBe("token-two");

		rmSync(tokenFile);
		const failed = await runtime.apply([entry], "test");
		expect(failed.ok).toBe(false);
		expect(binding.providers.get("uk")!.apiKey).toBe("token-two");
		expect(runtime.statusView().remotes[0]!.staleError).toMatch(/tokenFile/);
	});
});

describe("RemoteRuntime watcher", () => {
	test("applies file and token changes, rolls back bad batches and stops with the last session", async () => {
		const home = tempHome();
		const tokenFile = join(home, "uk", "model.token");
		mkdirSync(join(home, "uk"), { recursive: true });
		writeFileSync(tokenFile, "token-one\n");

		const runtime = makeRuntime(home, { watch: true, debounceMs: 20 });
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		// Two sessions share one watcher; one shutdown keeps it alive.
		await runtime.sessionStart();
		await runtime.sessionStart();
		expect(runtime.statusView().watcherActive).toBe(true);

		writeRemote(home, "uk.json", remote("uk", { tokenFile }));
		await waitFor(() => binding.providers.has("uk"));
		expect(binding.providers.get("uk")!.apiKey).toBe("token-one");

		// A token rotation is picked up without any command.
		writeFileSync(tokenFile, "token-two\n");
		await waitFor(() => binding.providers.get("uk")?.apiKey === "token-two");

		// A broken file rejects the whole batch; the working state keeps serving.
		writeRemote(home, "broken.json", "{ not json");
		await waitFor(() => runtime.statusView().issues.length > 0);
		expect(binding.providers.get("uk")!.apiKey).toBe("token-two");
		expect(runtime.statusView().lastError).toMatch(/keeping previous configuration/);

		await runtime.sessionShutdown();
		expect(runtime.statusView().watcherActive).toBe(true);
		await runtime.sessionShutdown();
		expect(runtime.statusView().watcherActive).toBe(false);
	}, 30_000);
});

describe("RemoteRuntime TLS proxies", () => {
	test("rebuilds the proxy when certificate contents rotate, keeping the old listener", async () => {
		const home = tempHome();
		const caFile = join(home, "uk", "ca.pem");
		mkdirSync(join(home, "uk"), { recursive: true });
		writeFileSync(caFile, "ca-one");

		const registry = new TlsProxyRegistry();
		registries.push(registry);
		const runtime = new RemoteRuntime({
			env: { HOME: home },
			home,
			watch: false,
			proxies: registry,
			bridgeManager: new BridgeManager(),
			discovery: new ModelDiscovery({ fetchImpl: offlineFetch }),
		});
		runtimes.push(runtime);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const entry = remote("uk", { baseUrl: "https://gateway.example", tls: { caFile } }) as never;
		await runtime.apply([entry], "test");
		const first = binding.providers.get("uk")!.baseUrl!;
		expect(first.startsWith("http://127.0.0.1:")).toBe(true);
		expect(registry.count()).toBe(1);

		writeFileSync(caFile, "ca-two");
		const outcome = await runtime.apply([entry], "test");
		expect(outcome.changed).toEqual(["uk"]);
		const second = binding.providers.get("uk")!.baseUrl!;
		expect(second).not.toBe(first);
		// The old listener is retired but still open for in-flight streams.
		expect(registry.count()).toBe(2);

		await runtime.dispose();
		expect(registry.count()).toBe(0);
	});

	test("does not register a provider when the TLS proxy cannot start", async () => {
		const home = tempHome();
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		const entry = remote("uk", {
			baseUrl: "https://gateway.example",
			tls: { caFile: join(home, "uk", "absent.pem") },
		}) as never;
		const outcome = await runtime.apply([entry], "test");
		expect(outcome.ok).toBe(false);
		expect(binding.providers.size).toBe(0);
		const view = runtime.statusView().remotes[0]!;
		expect(view.providerError).toMatch(/TLS proxy unavailable/);
	});
});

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
	readonly url: string;
	readonly options: Bun.WebSocketOptions;

	constructor(url: string, options?: Bun.WebSocketOptions) {
		this.url = url;
		this.options = options ?? {};
		FakeWebSocket.instances.push(this);
	}

	close(): void {
		this.readyState = FakeWebSocket.CLOSED;
	}

	send(): void {}
}

describe("RemoteRuntime bridge", () => {
	test("auto-starts the default-on bridge on session start and pauses/resumes it", async () => {
		const home = tempHome();
		process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN = "test-bridge-token";
		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				bridge: {
					// `enabled` is omitted: inventory defaults it to true.
					url: "wss://edge.example/v1/tools/bridge",
					tokenEnv: "OMP_RUNTIME_TEST_BRIDGE_TOKEN",
					allowlist: [process.execPath],
					cwdRoot: home,
					safePath: "/usr/bin:/bin",
					auditLog: join(home, "bridge-audit.jsonl"),
				},
			}),
		);

		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager, watch: false });
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		await runtime.sessionStart();
		expect(manager.count()).toBe(1);
		expect(FakeWebSocket.instances).toHaveLength(1);
		expect(FakeWebSocket.instances[0]!.url).toBe("wss://edge.example/v1/tools/bridge");
		const headers = FakeWebSocket.instances[0]!.options.headers as Record<string, string>;
		expect(headers.Authorization).toBe("Bearer test-bridge-token");
		const view = runtime.statusView().remotes[0]!;
		expect(view.bridge.configured).toBe(true);
		expect(view.bridge.paused).toBe(false);
		expect(view.bridge.state).toBe("connecting");

		runtime.pauseBridge("uk");
		expect(runtime.statusView().remotes[0]!.bridge.paused).toBe(true);
		expect(runtime.statusView().remotes[0]!.bridge.state).toBe("stopped");
		// The manager-level hold and the bridge's own pause flag are both set,
		// and the transition is audited by RemoteBridge.pause().
		expect(manager.list()[0]!.paused).toBe(true);
		const auditFile = join(home, "bridge-audit.jsonl");
		await waitFor(() => readFileSafe(auditFile)?.includes('"event":"bridge_paused"') === true);

		runtime.resumeBridge("uk");
		expect(runtime.statusView().remotes[0]!.bridge.paused).toBe(false);
		expect(manager.list()[0]!.paused).toBe(false);
		await waitFor(() => readFileSafe(auditFile)?.includes('"event":"bridge_resumed"') === true);
		expect(FakeWebSocket.instances.length).toBeGreaterThanOrEqual(2);

		// The second session shares the same process-level bridge.
		await runtime.sessionStart();
		expect(manager.count()).toBe(1);
		await runtime.sessionShutdown();
		expect(manager.count()).toBe(1);
		await runtime.sessionShutdown();
		expect(manager.count()).toBe(0);
	});

	test("a bridge parse error is reported without blocking the provider", async () => {
		const home = tempHome();
		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				// A relative allowlist path is still rejected under the permissive
				// policy; the provider must register even though the bridge fails.
				bridge: {
					url: "wss://edge.example/v1/tools/bridge",
					tokenEnv: "OMP_RUNTIME_TEST_BRIDGE_TOKEN",
					allowlist: ["bin/echo"],
				},
			}),
		);

		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);
		await runtime.sessionStart();

		expect(binding.providers.has("uk")).toBe(true);
		const view = runtime.statusView().remotes[0]!;
		expect(view.bridge.error).toMatch(/allowlist/);
		expect(view.bridge.statusText).toBeUndefined();
	});

	test("inherits the top-level tls pin and passes it to the bridge socket", async () => {
		const home = tempHome();
		process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN = "test-bridge-token";
		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const pinFile = join(home, "server.pin");
		writeFileSync(pinFile, `${"ab".repeat(32)}\n`, { mode: 0o600 });
		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				baseUrl: "https://gateway.example",
				tls: { pinFile },
				bridge: {
					url: "wss://edge.example/v1/tools/bridge",
					tokenEnv: "OMP_RUNTIME_TEST_BRIDGE_TOKEN",
					allowlist: [process.execPath],
					cwdRoot: home,
				},
			}),
		);

		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager, watch: false });
		await runtime.ensureLoaded();
		runtime.bind(recordingBinding().api);
		await runtime.sessionStart();

		expect(FakeWebSocket.instances).toHaveLength(1);
		const tls = FakeWebSocket.instances[0]!.options.tls as { checkServerIdentity?: unknown } | boolean | undefined;
		expect(tls).toBeDefined();
		expect(typeof (tls as { checkServerIdentity?: unknown }).checkServerIdentity).toBe("function");
		expect(runtime.statusView().remotes[0]!.bridge.statusText).toContain("tls.pinFile");
	});

	test("a missing bridge pin fails closed without opening a socket", async () => {
		const home = tempHome();
		process.env.OMP_RUNTIME_TEST_BRIDGE_TOKEN = "test-bridge-token";
		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				bridge: {
					url: "wss://edge.example/v1/tools/bridge",
					tokenEnv: "OMP_RUNTIME_TEST_BRIDGE_TOKEN",
					tls: { pinFile: join(home, "absent.pin") },
				},
			}),
		);

		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager, watch: false });
		await runtime.ensureLoaded();
		runtime.bind(recordingBinding().api);
		await runtime.sessionStart();

		expect(FakeWebSocket.instances).toHaveLength(0);
		const view = runtime.statusView().remotes[0]!;
		expect(view.bridge.state).toBe("error");
		expect(view.bridge.statusText).toContain("tls.pinFile");
	});
});

describe("RemoteRuntime status formatting", () => {
	test("startup summary lists every remote and never prints token values", async () => {
		const home = tempHome();
		const token = "status-secret-value";
		writeRemote(home, "alpha.json", remote("alpha", { tokenEnv: "OMP_RUNTIME_TEST_STATUS_TOKEN" }));
		writeRemote(home, "beta.json", remote("beta"));
		const runtime = makeRuntime(home, {
			env: { HOME: home, OMP_RUNTIME_TEST_STATUS_TOKEN: token },
		});
		await runtime.ensureLoaded();

		const { lines, ok } = formatStartupStatus(runtime.statusView());
		const text = lines.join("\n");
		expect(lines[0]).toContain("2 remote(s)");
		expect(text).toContain("alpha: provider alpha");
		expect(text).toContain("beta: provider beta");
		expect(text).toContain("OMP_RUNTIME_TEST_STATUS_TOKEN set");
		expect(text).not.toContain(token);
		expect(ok).toBe(true);
	});

	test("status [remote] expands one remote and reports an unknown id", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha"));
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();

		const detail = formatRuntimeStatus(runtime.statusView(), { remote: "alpha" }).lines.join("\n");
		expect(detail).toContain("remote: alpha");
		expect(detail).toContain("endpoint: http://127.0.0.1:1");
		expect(detail).toContain("models:");
		expect(detail).toContain("bridge:");
		expect(detail).toContain("needs bridge.url and a tools token");

		const missing = formatRuntimeStatus(runtime.statusView(), { remote: "nope" });
		expect(missing.ok).toBe(false);
		expect(missing.lines.join("\n")).toContain('remote "nope" does not exist');
	});
});

describe("RemoteRuntime bridge secrets", () => {
	test("keeps per-remote tokenFiles apart and never synthesizes process.env names", async () => {
		const home = tempHome();
		const tokenA = join(home, "a.tools.token");
		const tokenB = join(home, "b.tools.token");
		writeFileSync(tokenA, "tools-token-aaa\n", { mode: 0o600 });
		writeFileSync(tokenB, "tools-token-bbb\n", { mode: 0o600 });
		const bridge = (tokenFile: string) => ({
			url: "wss://edge.example/v1/tools/bridge",
			tokenFile,
		});
		writeRemote(home, "a.json", remote("a", { bridge: bridge(tokenA) }));
		writeRemote(home, "b.json", remote("b", { bridge: bridge(tokenB) }));

		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager });
		await runtime.ensureLoaded();
		await runtime.sessionStart();

		expect(manager.count()).toBe(2);
		const headers = FakeWebSocket.instances
			.map(instance => (instance.options.headers as Record<string, string>).Authorization)
			.sort();
		expect(headers).toEqual(["Bearer tools-token-aaa", "Bearer tools-token-bbb"]);
		expect(Object.keys(process.env).some(key => key.startsWith("OMP_REMOTE_BRIDGE_TOKEN_"))).toBe(false);

		const status = formatRuntimeStatus(runtime.statusView(), { detail: true }).lines.join("\n");
		expect(status).toMatch(/token: file \(set/);
		expect(status).not.toContain("tools-token-aaa");
		expect(status).not.toContain("tools-token-bbb");

		// Deleting one remote releases only its bridge; no env residue remains.
		const removed = await runtime.remove("a");
		expect(removed.ok).toBe(true);
		expect(manager.count()).toBe(1);
		expect(FakeWebSocket.instances.at(-1)?.options.headers).toMatchObject({
			Authorization: "Bearer tools-token-bbb",
		});

		// Rotating the remaining tokenFile creates a fresh bridge with the new
		// secret, again without touching process.env.
		writeFileSync(tokenB, "tools-token-bbb2\n", { mode: 0o600 });
		const outcome = await runtime.reload("test");
		expect(outcome.ok).toBe(true);
		expect(manager.count()).toBe(1);
		expect(FakeWebSocket.instances.at(-1)?.options.headers).toMatchObject({
			Authorization: "Bearer tools-token-bbb2",
		});
		expect(Object.keys(process.env).some(key => key.startsWith("OMP_REMOTE_BRIDGE_TOKEN_"))).toBe(false);
		expect(status).not.toContain("tools-token-bbb2");
	});

	test("does not share a bridge between remotes with different policies", async () => {
		const home = tempHome();
		const tokenFile = join(home, "tools.token");
		writeFileSync(tokenFile, "tools-token-policy\n", { mode: 0o600 });
		const bridge = (extra: Record<string, unknown>) => ({
			url: "wss://edge.example/v1/tools/bridge",
			tokenFile,
			...extra,
		});
		writeRemote(home, "permissive.json", remote("permissive", { bridge: bridge({}) }));
		writeRemote(
			home,
			"restricted.json",
			remote("restricted", { bridge: bridge({ allowlist: [process.execPath], cwdRoot: home }) }),
		);

		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager });
		await runtime.ensureLoaded();
		await runtime.sessionStart();

		expect(manager.count()).toBe(2);
		const view = runtime.statusView();
		const permissive = view.remotes.find(item => item.id === "permissive")!;
		const restricted = view.remotes.find(item => item.id === "restricted")!;
		expect(permissive.bridge.permissive).toBe(true);
		expect(restricted.bridge.permissive).toBe(false);
		const text = formatRuntimeStatus(view, { detail: true }).lines.join("\n");
		expect(text).toContain("policy: permissive (no allowlist, no cwdRoot)");
	});
});

describe("RemoteRuntime failure reporting", () => {
	test("remove reports that the file is gone but the old runtime state survived a failed reload", async () => {
		const home = tempHome();
		writeRemote(home, "alpha.json", remote("alpha"));
		writeRemote(home, "beta.json", remote("beta"));
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();
		const binding = recordingBinding();
		runtime.bind(binding.api);

		// Break the remaining file after the runtime applied the good batch.
		writeRemote(home, "beta.json", "{ not json");
		const result = await runtime.remove("alpha");
		expect(result.ok).toBe(false);
		expect(result.error).toMatch(/was deleted, but the runtime kept its previous configuration/);
		expect(result.error).toMatch(/keeping previous configuration|not valid JSON/);
		expect([...binding.providers.keys()].sort()).toEqual(["alpha", "beta"]);
	});

	test("warns about insecure token/certificate modes and symlinks without failing", async () => {
		const home = tempHome();
		const tokenFile = join(home, "model.token");
		writeFileSync(tokenFile, "token-value\n", { mode: 0o644 });
		chmodSync(tokenFile, 0o644);
		const caTarget = join(home, "ca-real.pem");
		writeFileSync(caTarget, "ca-pem\n", { mode: 0o600 });
		const caLink = join(home, "ca.pem");
		symlinkSync(caTarget, caLink);

		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				tokenFile,
				bridge: { enabled: false, tls: { caFile: caLink } },
			}),
		);
		const runtime = makeRuntime(home);
		await runtime.ensureLoaded();

		const view = runtime.statusView();
		const warnings = view.remotes[0]!.permissionWarnings ?? [];
		expect(warnings.join("\n")).toMatch(/tokenFile "model.token" has mode 644/);
		expect(warnings.join("\n")).toMatch(/tls.caFile "ca.pem" is a symlink/);
		const report = formatRuntimeStatus(view, { detail: true });
		expect(report.ok).toBe(true);
		expect(report.lines.join("\n")).toContain("WARN permissions");
	});
});

describe("RemoteRuntime bridge status sanitization", () => {
	test("strips relay control characters from live bridge status", async () => {
		const home = tempHome();
		const tokenFile = join(home, "tools.token");
		writeFileSync(tokenFile, "tools-token-sanitize\n", { mode: 0o600 });
		writeRemote(
			home,
			"uk.json",
			remote("uk", {
				bridge: {
					url: "wss://edge.example/v1/tools/bridge",
					tokenFile,
					allowlist: [process.execPath],
					cwdRoot: home,
				},
			}),
		);
		FakeWebSocket.instances = [];
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const manager = new BridgeManager();
		const runtime = makeRuntime(home, { bridgeManager: manager });
		await runtime.ensureLoaded();
		await runtime.sessionStart();

		const socket = FakeWebSocket.instances[0]!;
		socket.readyState = FakeWebSocket.OPEN;
		socket.onopen?.();
		const ack = {
			type: "hello_ack",
			protocol: 1,
			bridgeId: "fake",
			server: { name: "bad\u001b[31mname", version: "1\u0007\u009b" },
			heartbeatMs: 30_000,
			jobTimeoutMs: 30_000,
			maxOutputBytes: 256 * 1024,
		};
		socket.onmessage?.({ data: JSON.stringify(ack) } as MessageEvent);
		socket.onmessage?.({
			data: JSON.stringify({ type: "error", code: "internal_error", message: "boom\u001b[2J\u0007" }),
		} as MessageEvent);

		const detail = formatRuntimeStatus(runtime.statusView(), { detail: true }).lines.join("\n");
		expect(detail).toContain("server: bad");
		expect(detail).toContain("broker error internal_error: boom");
		expect(detail).not.toContain("\u001b");
		expect(detail).not.toContain("\u0007");
		expect(detail).not.toContain("\u009b");
	});
});

describe("RemoteRuntime provider metadata channel", () => {
	interface FakeProviderEventStream {
		options: ProviderEventStreamOptions;
		stopped: boolean;
	}

	function providerEventSeam(): {
		streams: FakeProviderEventStream[];
		start: (options: ProviderEventStreamOptions) => ProviderEventStreamHandle;
	} {
		const streams: FakeProviderEventStream[] = [];
		return {
			streams,
			start(options) {
				const record: FakeProviderEventStream = { options, stopped: false };
				streams.push(record);
				return {
					url: "fake://provider-events",
					done: Promise.resolve(),
					stop: () => {
						record.stopped = true;
					},
					status: () => ({ state: record.stopped ? "stopped" : "open", connections: record.stopped ? 0 : 1 }),
				};
			},
		};
	}

	function writeTlsFiles(home: string): { caFile: string; certFile: string; keyFile: string; pinFile: string } {
		const dir = join(home, "edge-tls");
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		const caFile = join(dir, "ca.pem");
		const certFile = join(dir, "client.crt");
		const keyFile = join(dir, "client.key");
		const pinFile = join(dir, "server.pin");
		writeFileSync(caFile, "test-ca", { mode: 0o600 });
		writeFileSync(certFile, "test-client-cert", { mode: 0o600 });
		writeFileSync(keyFile, "test-client-key", { mode: 0o600 });
		writeFileSync(pinFile, "a".repeat(64), { mode: 0o600 });
		return { caFile, certFile, keyFile, pinFile };
	}

	function usageSnapshot(overrides: Record<string, unknown> = {}): ProviderUsageSnapshotV1 {
		return {
			v: 1,
			event: "usage.snapshot",
			provider: "edge-upstream",
			fetchedAt: 1_700_000_100_000,
			account: { email: "user@example.com", accountId: "acct-1" },
			limits: [
				{
					id: "five-hour",
					label: "5h",
					window: { id: "five-hour", label: "5-hour window", resetsAt: 1_700_003_600_000 },
					usedFraction: 0.42,
					status: "ok",
				},
			],
			...overrides,
		} as ProviderUsageSnapshotV1;
	}

	function edgeRemote(home: string, provider = "host-uk"): Record<string, unknown> {
		const tokenFile = join(home, "remotes", "edge.token");
		writeFileSync(tokenFile, "token-one\n", { mode: 0o600 });
		return remote("edge", { provider, baseUrl: "https://edge.example/gw", tokenFile, tls: writeTlsFiles(home) });
	}

	test("starts one stream per remote and restarts only when token, TLS or base URL changes", async () => {
		const home = tempHome();
		const tokenFile = join(home, "remotes", "edge.token");
		writeFileSync(tokenFile, "token-one\n", { mode: 0o600 });
		const tls = writeTlsFiles(home);
		const entry = {
			...remote("edge", { baseUrl: "https://edge.example/gw", tokenFile, tls }),
		};
		writeRemote(home, "edge.json", entry);

		const seam = providerEventSeam();
		const store = new ProviderEventStore({ dir: join(home, "provider-events") });
		const runtime = makeRuntime(home, { providerEvents: { start: seam.start, store } });
		await runtime.ensureLoaded();

		expect(seam.streams).toHaveLength(1);
		const first = seam.streams[0]!;
		expect(first.options.remote).toBe("https://edge.example/gw");
		expect(first.options.token).toBe("token-one");
		expect(first.options.tls).toEqual(tls);
		// The stream uses the external endpoint, never the loopback TLS proxy.
		expect(first.options.remote).not.toContain("127.0.0.1");
		expect(runtime.statusView().remotes[0]!.providerEvents).toEqual({ active: true });

		// Re-applying an unchanged entry must reuse the running subscriber.
		await runtime.apply([runtime.remoteEntry("edge")!], "test");
		expect(seam.streams).toHaveLength(1);
		expect(first.stopped).toBe(false);

		// Token rotation restarts the stream.
		writeFileSync(tokenFile, "token-two\n", { mode: 0o600 });
		await runtime.apply([runtime.remoteEntry("edge")!], "test");
		expect(seam.streams).toHaveLength(2);
		expect(first.stopped).toBe(true);
		expect(seam.streams[1]!.options.token).toBe("token-two");
		const statusText = JSON.stringify(runtime.statusView());
		expect(statusText).not.toContain("token-one");
		expect(statusText).not.toContain("token-two");

		// TLS contents rotation restarts the stream.
		writeFileSync(tls.certFile, "rotated-client-cert", { mode: 0o600 });
		await runtime.apply([runtime.remoteEntry("edge")!], "test");
		expect(seam.streams).toHaveLength(3);
		expect(seam.streams[1]!.stopped).toBe(true);

		// Base URL rotation restarts the stream and uses the new external URL.
		writeRemote(home, "edge.json", { ...entry, baseUrl: "https://edge.example/gw-two" });
		const outcome = await runtime.reload("test");
		expect(outcome.ok).toBe(true);
		expect(seam.streams).toHaveLength(4);
		expect(seam.streams[3]!.options.remote).toBe("https://edge.example/gw-two");
		expect(seam.streams[2]!.stopped).toBe(true);

		// Connection failures are advisory and sanitized.
		seam.streams[3]!.options.onError?.({ message: "HTTP 401", status: 401, retryable: true });
		const failed = runtime.statusView().remotes[0]!;
		expect(failed.providerEvents).toEqual({ active: true, error: "HTTP 401" });

		// Removing the remote stops its subscriber.
		const removed = await runtime.remove("edge");
		expect(removed.ok).toBe(true);
		expect(seam.streams[3]!.stopped).toBe(true);
		expect(runtime.statusView().remotes).toHaveLength(0);
	});

	test("skips remotes without mTLS or a token and stops/restarts with the session", async () => {
		const home = tempHome();
		const tls = writeTlsFiles(home);
		const tokenFile = join(home, "remotes", "edge.token");
		writeFileSync(tokenFile, "token-one\n", { mode: 0o600 });

		writeRemote(home, "no-tls.json", remote("no-tls", { baseUrl: "https://no-tls.example", tokenFile }));
		writeRemote(home, "no-token.json", remote("no-token", { baseUrl: "https://no-token.example", tls }));
		writeRemote(home, "edge.json", remote("edge", { baseUrl: "https://edge.example", tokenFile, tls }));

		const seam = providerEventSeam();
		const store = new ProviderEventStore({ dir: join(home, "provider-events") });
		const runtime = makeRuntime(home, { providerEvents: { start: seam.start, store } });
		await runtime.ensureLoaded();

		expect(seam.streams).toHaveLength(1);
		expect(seam.streams[0]!.options.remote).toBe("https://edge.example");

		await runtime.sessionStart();
		expect(seam.streams).toHaveLength(1);

		await runtime.sessionShutdown();
		expect(seam.streams[0]!.stopped).toBe(true);
		const stopped = runtime.statusView().remotes.find(remote => remote.provider === "edge")!;
		expect(stopped.providerEvents?.active ?? false).toBe(false);

		// A new session reloads and starts a fresh subscriber.
		await runtime.sessionStart();
		expect(seam.streams).toHaveLength(2);
		expect(seam.streams[1]!.stopped).toBe(false);
		expect(seam.streams[1]!.options.remote).toBe("https://edge.example");
	});

	test("persists usage snapshots under the remote provider id and keeps request sidecars", async () => {
		const home = tempHome();
		writeRemote(home, "edge.json", edgeRemote(home));
		const seam = providerEventSeam();
		const store = new ProviderEventStore({ dir: join(home, "provider-events") });
		const runtime = makeRuntime(home, { providerEvents: { start: seam.start, store } });
		await runtime.ensureLoaded();
		expect(seam.streams).toHaveLength(1);
		expect(runtime.statusView().remotes[0]!.provider).toBe("host-uk");

		const snapshot = usageSnapshot();
		const options = seam.streams[0]!.options;
		const rewritten = { ...snapshot, provider: "host-uk/edge-upstream" };
		const file = join(store.usageDir, providerUsageFileName(rewritten));
		options.onUsageSnapshot?.(snapshot);
		options.onUsageSnapshot?.(snapshot);
		await waitFor(() => readFileSafe(file) !== undefined);

		// Duplicate deliveries from reconnects/processes converge on one file.
		// Poll until both queued writes have renamed their temp files away.
		await waitFor(() => readdirSync(store.usageDir).join(",") === providerUsageFileName(rewritten));
		expect(readdirSync(store.usageDir)).toEqual([providerUsageFileName(rewritten)]);
		const persisted = JSON.parse(readFileSafe(file)!) as ProviderUsageSnapshotV1;
		expect(persisted.provider).toBe("host-uk/edge-upstream");
		expect(persisted.fetchedAt).toBe(snapshot.fetchedAt);
		expect(persisted.account).toEqual(snapshot.account);
		expect(persisted.limits).toEqual(snapshot.limits);
		expect(persisted.limits[0]!.usedFraction).toBe(0.42);
		expect(statSync(file).mode & 0o777).toBe(0o600);
		expect(statSync(store.usageDir).mode & 0o777).toBe(0o700);

		// Request metadata still takes the existing sidecar/merge path.
		const request = {
			v: 1,
			event: "request.start",
			eventId: "event-usage",
			clientRequestId: "client-usage",
			relayRequestId: "relay-usage",
			provider: "edge-upstream",
			model: "model-1",
		} as ProviderMetadataEventV1;
		options.onEvent(request);
		const sidecar = join(store.dir, providerEventFileName(request.clientRequestId));
		await waitFor(() => readFileSafe(sidecar) !== undefined);
		expect(JSON.parse(readFileSafe(sidecar)!)).toEqual({ ...request, provider: "host-uk/edge-upstream" });
		expect(runtime.statusView().remotes[0]!.providerEvents?.error).toBeUndefined();
	});

	test("reports a sanitized status when a usage snapshot cannot be written", async () => {
		const home = tempHome();
		writeRemote(home, "edge.json", edgeRemote(home));
		class FailingUsageStore extends ProviderEventStore {
			override async writeUsage(): Promise<void> {
				throw new Error("EACCES /secret/path");
			}
		}
		const seam = providerEventSeam();
		const store = new FailingUsageStore({ dir: join(home, "provider-events") });
		const runtime = makeRuntime(home, { providerEvents: { start: seam.start, store } });
		await runtime.ensureLoaded();

		seam.streams[0]!.options.onUsageSnapshot?.(usageSnapshot());
		await waitFor(() => runtime.statusView().remotes[0]!.providerEvents?.error !== undefined);
		const view = runtime.statusView().remotes[0]!;
		expect(view.providerEvents?.error).toBe("usage snapshot write failed");
		expect(JSON.stringify(view)).not.toContain("/secret/path");
	});
});
