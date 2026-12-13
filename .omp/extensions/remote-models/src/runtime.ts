/**
 * Process-level runtime for the multi-remote inventory.
 *
 * One `RemoteRuntime` owns the live state for every remote on this machine:
 * the registered pi-native providers, the per-remote loopback TLS proxy
 * (CA + client certificate), model discovery caches, the shared tool bridge,
 * and the status data the commands render.
 *
 * The runtime is shared by every OMP session in the process (subagents
 * included) and keeps the desired state derived from `loadAllRemotes()`.
 * `apply()` diffs provider ids: added providers register, removed ones
 * unregister, changed ones acquire a fresh TLS proxy (the old listener stays
 * alive until shutdown so active streams are not cut) and re-register. A batch
 * that fails validation is rejected as a whole and the previous state keeps
 * serving. The file watcher calls `reload()` on any inventory/token/cert
 * change; failures record an error in the status instead of replacing a
 * working configuration.
 *
 * The runtime itself owns no OMP types beyond `ProviderConfig`; sessions bind
 * a small register/unregister interface in `bind()` and receive the current
 * and future provider specs through it. That keeps one process-wide desired
 * state while every session still has its providers registered in its own
 * model registry.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import type { ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import type { Model } from "@oh-my-pi/pi-ai";
import { streamPiNative } from "@oh-my-pi/pi-ai/providers/pi-native-client";
import { parseBridgeConfig, type BridgeConfig } from "./bridge/config";
import { BridgeManager, bridgeKey, type SharedBridge } from "./bridge/manager";
import { sanitizeRelayText } from "./bridge/sanitize";
import { tlsFilesConfigured, type RemoteTlsConfig } from "./config";
import { inspectSecretFile } from "./file-permissions";
import { ModelDiscovery, resolveDiscoveryKey } from "./discovery";
import {
	loadAllRemotes,
	parseRemoteEntry,
	readTokenFile,
	removeRemoteEntry,
	remotesDir,
	type RemoteEntry,
	type RemoteInventory,
	type RemoteLoadIssue,
} from "./inventory";
import {
	ProviderEventStore,
	startProviderEventStream,
	type ProviderEventStreamHandle,
	type ProviderEventStreamOptions,
} from "./provider-events";
import { tlsProxies, type TlsProxyHandle, type TlsProxyRegistry } from "./tls-proxy";
import { DEFAULT_WATCH_DEBOUNCE_MS, RemoteWatcher } from "./watcher";

/** Local custom API id; built-in API names cannot be registered by extensions. */
export const PI_NATIVE_API = "remote-models-pi-native";

/**
 * Provider label for relay metadata: `<remote provider>/<upstream provider>`
 * (`host-uk/antigravity-cli`). The edge already prefixes an event when a
 * future relay does so; never double-qualify.
 */
export function remoteProviderLabel(remoteProvider: string, upstreamProvider: string): string {
	const prefix = `${remoteProvider}/`;
	if (upstreamProvider === remoteProvider || upstreamProvider.startsWith(prefix)) return upstreamProvider;
	return `${prefix}${upstreamProvider}`;
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export interface RuntimeLogger {
	info(message: string): void;
	error(message: string): void;
}

/** Token provenance shown by the status command; the value is never exposed. */
export type RuntimeTokenSource = "env" | "file" | "none";

export interface RuntimeTokenView {
	source: RuntimeTokenSource;
	/** Environment variable name, when the token comes from the environment. */
	envName?: string;
	set: boolean;
	error?: string;
}

export interface RuntimeProxyView {
	port: number;
	mtls: boolean;
	requests: number;
	failures: number;
	lastFailure?: string;
}

export interface RuntimeModelsView {
	discovery: boolean;
	static: number;
	cached: number;
}

export interface RuntimeBridgeView {
	configured: boolean;
	enabled: boolean;
	paused: boolean;
	state?: string;
	url?: string;
	statusText?: string;
	error?: string;
	/** True when no allowlist and no cwdRoot are set (permissive by design). */
	permissive?: boolean;
	/** Tools-token provenance; the env name/file path/value are never shown. */
	tokenSource?: "env" | "file" | "none";
	tokenSet?: boolean;
}

export interface RuntimeProviderEventsView {
	/** True while a local subscriber loop is running for this remote. */
	active: boolean;
	/** Coarse, sanitized failure (HTTP status or reason); never a body/token. */
	error?: string;
}

export interface RemoteStatusView {
	id: string;
	provider: string;
	/** Configured remote base URL (not necessarily the provider base URL). */
	endpoint: string;
	/** Effective provider base URL (loopback TLS proxy when active). */
	effectiveEndpoint?: string;
	tls: RemoteTlsConfig | undefined;
	proxy?: RuntimeProxyView;
	proxyError?: string;
	token: RuntimeTokenView;
	models: RuntimeModelsView;
	providerError?: string;
	bridge: RuntimeBridgeView;
	/** Advisory file-mode/symlink warnings; never change provider availability. */
	permissionWarnings?: string[];
	/** True when a provider/model set changed and the session should reselect. */
	reselect: boolean;
	/** A reload for this remote failed; the previous configuration still serves. */
	staleError?: string;
	/** Local provider-metadata subscriber state (advisory; never blocks a remote). */
	providerEvents?: RuntimeProviderEventsView;
}

export interface RuntimeStatusView {
	remotes: RemoteStatusView[];
	issues: RemoteLoadIssue[];
	lastError?: string;
	lastReason?: string;
	appliedAt?: number;
	watcherActive: boolean;
	/** Provider names whose model roster changed; reselect a model. */
	reselect: string[];
}

export interface RuntimeApplyOutcome {
	ok: boolean;
	reason: string;
	added: string[];
	removed: string[];
	changed: string[];
	/** Set when the whole batch was rejected and the old state kept. */
	rejected?: string;
	issues: RemoteLoadIssue[];
}

/** Session-side provider sink the runtime registers specs into. */
export interface RuntimeProviderBinding {
	register(name: string, config: ProviderConfig): void;
	unregister(name: string): void;
}

export interface RuntimeBindingHandle {
	dispose(): void;
}

/** Test/embedder seams for the local provider-metadata subscriber. */
export interface ProviderEventSeams {
	/** Defaults to {@link startProviderEventStream}; tests inject a fake. */
	start?: (options: ProviderEventStreamOptions) => ProviderEventStreamHandle;
	/** Defaults to one store for this runtime's agent directory. */
	store?: ProviderEventStore;
}

export interface RemoteRuntimeOptions {
	env?: Record<string, string | undefined>;
	/** Explicit remote home (tests/embedders); defaults to `remoteHome()`. */
	home?: string;
	/** Allow provider names that shadow built-ins (`--force-provider`). */
	forceProvider?: boolean;
	/** File watcher toggle; defaults to enabled. */
	watch?: boolean;
	debounceMs?: number;
	discovery?: ModelDiscovery;
	proxies?: TlsProxyRegistry;
	bridgeManager?: BridgeManager;
	logger?: RuntimeLogger;
	readTokenFile?: (filePath: string) => Promise<string>;
	/** Provider metadata channel seams (runtime tests/embedders). */
	providerEvents?: ProviderEventSeams;
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

interface TokenState {
	source: RuntimeTokenSource;
	envName?: string;
	filePath?: string;
	value?: string;
	set: boolean;
	error?: string;
}

interface ProviderSpec {
	name: string;
	config: ProviderConfig;
	fingerprint: string;
	discovery: boolean;
	cacheKey: string;
	baseUrl: string;
	staticModels: number;
}

interface ProxyState {
	keyTag: string;
	remoteBaseUrl: string;
	handle: TlsProxyHandle;
	release: () => void;
}

interface BridgeState {
	config: BridgeConfig;
	/** Identity of the full config + token material + certificate contents. */
	key: string;
	paused: boolean;
	shared?: SharedBridge;
}

interface ProviderEventsState {
	/** Identity of the remote base URL + token value + TLS contents. */
	key: string;
	handle?: ProviderEventStreamHandle;
	/** Sanitized, status-only failure recorded by the subscriber/store. */
	error?: string;
}

interface RemoteState {
	id: string;
	entry: RemoteEntry;
	token: TokenState;
	tlsSignature: string;
	provider?: ProviderSpec;
	providerError?: string;
	proxy?: ProxyState;
	proxyError?: string;
	bridge?: BridgeState;
	bridgeError?: string;
	permissionWarnings?: string[];
	staleError?: string;
	reselect: boolean;
	providerEvents?: ProviderEventsState;
}

interface SpecOwner {
	spec: ProviderSpec;
	state: RemoteState;
}

interface PreparedBridge {
	bridge?: BridgeState;
	error?: string;
}

interface ApplyContext {
	issues: RemoteLoadIssue[];
}

const silentLogger: RuntimeLogger = { info: () => {}, error: () => {} };

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function homeDirFromEnv(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home && home.length > 0 ? home : os.homedir();
}

function fingerprintParts(parts: unknown): string {
	return createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24);
}

function hashSecret(value: string | undefined): string {
	return createHash("sha256")
		.update(value ?? "")
		.digest("hex")
		.slice(0, 16);
}

function tokenFingerprint(token: TokenState): string {
	if (token.source === "env") return `env:${token.envName ?? ""}`;
	if (token.source === "file") return `file:${hashSecret(token.value)}`;
	return "none";
}

function tokenApiKey(token: TokenState): string | undefined {
	if (token.source === "env") return token.envName;
	if (token.source === "file") return token.value;
	return undefined;
}

function tokenView(token: TokenState): RuntimeTokenView {
	const view: RuntimeTokenView = { source: token.source, set: token.set };
	if (token.source === "env" && token.envName !== undefined) view.envName = token.envName;
	if (token.error !== undefined) view.error = sanitizeRelayText(token.error, 300);
	return view;
}

function proxyView(handle: TlsProxyHandle): RuntimeProxyView {
	const stats = handle.stats();
	const view: RuntimeProxyView = {
		port: handle.port,
		mtls: handle.mtls,
		requests: stats.requests,
		failures: stats.failures,
	};
	if (stats.lastFailure !== undefined) view.lastFailure = stats.lastFailure;
	return view;
}

function addFileDir(dirs: Set<string>, file: string | undefined): void {
	if (file === undefined || !path.isAbsolute(file)) return;
	dirs.add(path.dirname(file));
}

function addEntryWatchDirs(dirs: Set<string>, entry: RemoteEntry): void {
	addFileDir(dirs, entry.tokenFile);
	addFileDir(dirs, entry.tls?.caFile);
	addFileDir(dirs, entry.tls?.certFile);
	addFileDir(dirs, entry.tls?.keyFile);
	addFileDir(dirs, entry.tls?.pinFile);
	addFileDir(dirs, entry.bridge.tokenFile);
	addFileDir(dirs, entry.bridge.tls?.caFile);
	addFileDir(dirs, entry.bridge.tls?.certFile);
	addFileDir(dirs, entry.bridge.tls?.keyFile);
	addFileDir(dirs, entry.bridge.tls?.pinFile);
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/**
 * Process-level multi-remote state machine. Construct one per remote
 * configuration space (the extension keeps a module-level registry keyed by
 * remote home) and share it between sessions.
 */
export class RemoteRuntime {
	readonly #env: Record<string, string | undefined>;
	readonly #home: string | undefined;
	readonly #forceProvider: boolean;
	readonly #homeDir: string;
	readonly #proxies: TlsProxyRegistry;
	readonly #bridgeManager: BridgeManager;
	readonly #discovery: ModelDiscovery;
	readonly #logger: RuntimeLogger;
	readonly #readToken: (filePath: string) => Promise<string>;
	readonly #watchEnabled: boolean;
	readonly #debounceMs: number;
	readonly #startEventStream: (options: ProviderEventStreamOptions) => ProviderEventStreamHandle;
	#eventStore: ProviderEventStore | undefined;
	/**
	 * One custom-API stream handler shared by every remote. The api id is
	 * process-global, so per-remote closures would make the last registration
	 * serve every remote and would keep serving a removed remote after its
	 * provider is unregistered. Routing by `model.provider` against the live
	 * state keeps each remote on its own proxy URL/token and makes a removed
	 * remote unroutable instead of leaving its handler behind.
	 */
	readonly #streamSimple: NonNullable<ProviderConfig["streamSimple"]> = (model, context, options) => {
		const state = this.#stateForProvider(model.provider);
		if (state?.provider === undefined) {
			throw new Error(`remote-models: provider "${model.provider}" is not configured`);
		}
		const optionKey = typeof options?.apiKey === "string" ? options.apiKey : undefined;
		const key = this.#resolveModelKey(state.token, optionKey);
		return streamPiNative(this.#piNativeWireModel(model, state.provider.baseUrl), context, {
			...options,
			apiKey: key,
		});
	};

	#states = new Map<string, RemoteState>();
	readonly #bindings = new Set<{ api: RuntimeProviderBinding }>();
	/** Proxy references retired by config changes but kept for active streams. */
	readonly #retired: Array<() => void> = [];
	#issues: RemoteLoadIssue[] = [];
	#lastError: string | undefined;
	#lastReason: string | undefined;
	#appliedAt: number | undefined;
	#reselect = new Map<string, string>();
	#loaded = false;
	#refs = 0;
	#watcher: RemoteWatcher | undefined;
	#watchTargets: string[] = [];
	#queue: Promise<unknown> = Promise.resolve();
	#startupReported = false;

	constructor(options: RemoteRuntimeOptions = {}) {
		this.#env = options.env ?? process.env;
		this.#home = options.home;
		this.#forceProvider = options.forceProvider === true;
		this.#homeDir = options.home ?? homeDirFromEnv(this.#env);
		this.#proxies = options.proxies ?? tlsProxies;
		this.#bridgeManager = options.bridgeManager ?? new BridgeManager();
		this.#discovery = options.discovery ?? new ModelDiscovery();
		this.#logger = options.logger ?? silentLogger;
		this.#readToken = options.readTokenFile ?? (filePath => readTokenFile(filePath));
		this.#watchEnabled = options.watch !== false;
		this.#debounceMs = options.debounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS;
		this.#startEventStream = options.providerEvents?.start ?? startProviderEventStream;
		this.#eventStore = options.providerEvents?.store;
	}

	// -----------------------------------------------------------------------
	// Session lifecycle
	// -----------------------------------------------------------------------

	/**
	 * First live session loads/reloads the inventory, starts the watcher and
	 * connects the default-on bridges. Later sessions share all of it.
	 */
	sessionStart(): Promise<void> {
		return this.#enqueue(async () => {
			this.#refs++;
			if (this.#refs === 1) {
				// Sidecar retention runs at startup, off the critical path.
				this.#startProviderEventStore();
				await this.#reloadNow("session-start");
				void this.#qualifyLegacyProviderSidecars().catch(() => undefined);
				this.#startWatcher();
			}
			this.#startBridges();
		});
	}

	/**
	 * Last session releases the watcher, bridge references and proxy
	 * listeners; provider specs stay in memory and are re-registered by the
	 * next session's bind/reload.
	 */
	sessionShutdown(): Promise<void> {
		return this.#enqueue(async () => {
			this.#refs = Math.max(0, this.#refs - 1);
			if (this.#refs > 0) return;
			this.#stopWatcher();
			this.#stopBridges();
			this.#stopProviderEvents();
			this.#releaseProxies();
		});
	}

	/** Test/embedder teardown: force-release everything regardless of refs. */
	dispose(): Promise<void> {
		return this.#enqueue(async () => {
			this.#refs = 0;
			this.#stopWatcher();
			this.#stopBridges();
			for (const state of this.#states.values()) {
				if (state.bridge !== undefined) this.#bridgeManager.clearPause(state.bridge.key);
			}
			this.#stopProviderEvents();
			this.#releaseProxies();
			this.#bindings.clear();
		});
	}

	// -----------------------------------------------------------------------
	// Providers
	// -----------------------------------------------------------------------

	/**
	 * Register the current provider specs into one session's model registry and
	 * keep it updated on every later apply. Dispose on session shutdown.
	 */
	bind(api: RuntimeProviderBinding): RuntimeBindingHandle {
		const binding = { api };
		this.#bindings.add(binding);
		for (const owner of this.#specIndex(this.#states).values()) this.#safeRegister(api, owner);
		return {
			dispose: () => {
				this.#bindings.delete(binding);
			},
		};
	}

	// -----------------------------------------------------------------------
	// Loading and applying
	// -----------------------------------------------------------------------

	/** Initial load, at most once; later reloads are watcher/command driven. */
	ensureLoaded(): Promise<void> {
		return this.#enqueue(async () => {
			if (this.#loaded) return;
			await this.#reloadNow("load");
		});
	}

	/** Re-scan the inventory and apply it (watcher / commands). */
	reload(reason: string): Promise<RuntimeApplyOutcome> {
		return this.#enqueue(() => this.#reloadNow(reason));
	}

	/**
	 * Apply one explicit entry batch. Invalid batches are rejected as a whole
	 * and the previous state is kept untouched.
	 */
	apply(entries: readonly RemoteEntry[], reason: string): Promise<RuntimeApplyOutcome> {
		return this.#enqueue(async () => {
			const validation = this.#validateBatch(entries);
			if (!validation.ok) {
				this.#lastError = validation.error;
				this.#lastReason = reason;
				return {
					ok: false,
					reason,
					added: [],
					removed: [],
					changed: [],
					rejected: validation.error,
					issues: [],
				};
			}
			return this.#applyNow(validation.entries, reason, { issues: [] });
		});
	}

	/** Force-refresh model discovery for one remote (or all). Never rejects. */
	refreshModels(remoteId?: string, options: { force?: boolean } = {}): Promise<void> {
		return this.#enqueue(async () => {
			const tasks: Promise<unknown>[] = [];
			for (const state of this.#states.values()) {
				if (remoteId !== undefined && state.id !== remoteId) continue;
				if (state.provider) tasks.push(this.#refreshSpec(state.provider, state.token, options.force === true));
			}
			await Promise.allSettled(tasks);
		});
	}

	/** Delete one inventory file and apply the result. */
	remove(remoteId: string): Promise<{ ok: boolean; error?: string }> {
		return this.#enqueue(async () => {
			if (!this.#loaded) await this.#reloadNow("remove");
			try {
				const removed = await removeRemoteEntry(remoteId, { env: this.#env, home: this.#home });
				if (!removed) return { ok: false, error: `remote "${remoteId}" does not exist` };
			} catch (error) {
				return { ok: false, error: errorMessage(error) };
			}
			let outcome: RuntimeApplyOutcome;
			try {
				outcome = await this.#reloadNow("remove");
			} catch (error) {
				return {
					ok: false,
					error: `remote file "${remoteId}" was deleted, but the reload failed: ${errorMessage(error)}`,
				};
			}
			if (!outcome.ok) {
				const detail = outcome.rejected ?? outcome.issues[0]?.error ?? "inventory reload failed";
				return {
					ok: false,
					error: `remote file "${remoteId}" was deleted, but the runtime kept its previous configuration: ${detail}`,
				};
			}
			return { ok: true };
		});
	}

	// -----------------------------------------------------------------------
	// Bridge commands
	// -----------------------------------------------------------------------

	pauseBridge(remoteId?: string): string[] {
		const lines: string[] = [];
		const states = this.#selected(remoteId, lines);
		for (const state of states) {
			if (!state.bridge) {
				lines.push(`${state.id}: bridge ${state.bridgeError ?? "not configured"}`);
				continue;
			}
			state.bridge.paused = true;
			// Manager-level hold: RemoteBridge.pause() closes the live socket,
			// records the audit event and keeps acquire/start from reconnecting
			// until resume.
			this.#bridgeManager.pause(state.bridge.key);
			lines.push(`${state.id}: bridge paused (new jobs blocked)`);
		}
		return lines;
	}

	resumeBridge(remoteId?: string): string[] {
		const lines: string[] = [];
		const states = this.#selected(remoteId, lines);
		for (const state of states) {
			if (!state.bridge) {
				lines.push(`${state.id}: bridge ${state.bridgeError ?? "not configured"}`);
				continue;
			}
			state.bridge.paused = false;
			// Clears the manager hold and reconnects a live instance through
			// RemoteBridge.resume() (which records bridge_resumed).
			this.#bridgeManager.resume(state.bridge.key);
			if (this.#refs > 0) {
				this.#ensureBridge(state);
				lines.push(`${state.id}: bridge ${state.bridge.shared?.bridge.state ?? "resuming"}`);
			} else {
				lines.push(`${state.id}: bridge will connect on the next session start`);
			}
		}
		return lines;
	}

	bridgeStatus(remoteId?: string): string[] {
		const lines: string[] = [];
		const states = this.#selected(remoteId, lines);
		for (const state of states) {
			const live = state.bridge?.shared?.bridge;
			if (live) {
				lines.push(live.statusText());
			} else if (state.bridgeError) {
				lines.push(`${state.id}: bridge error: ${state.bridgeError}`);
			} else if (!state.bridge) {
				lines.push(`${state.id}: bridge not configured`);
			} else {
				lines.push(`${state.id}: bridge stopped${state.bridge.paused ? " (paused)" : ""}`);
			}
		}
		return lines;
	}

	// -----------------------------------------------------------------------
	// Status
	// -----------------------------------------------------------------------

	/** Applied inventory entries, for commands that need more than the view. */
	remoteEntries(): RemoteEntry[] {
		return [...this.#states.values()].map(state => state.entry);
	}

	/** One applied remote entry (connect/login/status lookups). */
	remoteEntry(remoteId: string): RemoteEntry | undefined {
		return this.#states.get(remoteId)?.entry;
	}

	statusView(): RuntimeStatusView {
		const remotes = [...this.#states.values()].map(state => this.#remoteView(state));
		return {
			remotes,
			issues: [...this.#issues],
			lastError: this.#lastError,
			lastReason: this.#lastReason,
			appliedAt: this.#appliedAt,
			watcherActive: this.#watcher?.active ?? false,
			reselect: [...this.#reselect.keys()],
		};
	}

	/** One-shot claim for the opt-in `OMP_REMOTE_STATUS` startup report. */
	claimStartupReport(): boolean {
		if (this.#startupReported) return false;
		this.#startupReported = true;
		return true;
	}

	// -----------------------------------------------------------------------
	// Internals: queueing
	// -----------------------------------------------------------------------

	#enqueue<T>(fn: () => Promise<T>): Promise<T> {
		const run = this.#queue.then(fn, fn);
		this.#queue = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	#loadOptions(): {
		env: Record<string, string | undefined>;
		home?: string;
		forceProvider: boolean;
	} {
		const options: {
			env: Record<string, string | undefined>;
			home?: string;
			forceProvider: boolean;
		} = {
			env: this.#env,
			forceProvider: this.#forceProvider,
		};
		if (this.#home !== undefined) options.home = this.#home;
		return options;
	}

	async #reloadNow(reason: string): Promise<RuntimeApplyOutcome> {
		let inventory: RemoteInventory;
		try {
			inventory = await loadAllRemotes(this.#loadOptions());
		} catch (error) {
			const message = errorMessage(error);
			this.#lastError = message;
			this.#lastReason = reason;
			this.#loaded = true;
			return { ok: false, reason, added: [], removed: [], changed: [], rejected: message, issues: [] };
		}
		this.#updateWatchTargets(inventory);
		if (!inventory.ok) {
			const issue = inventory.issues[0];
			const message = issue ? `${issue.file}: ${issue.error}` : "remote inventory is invalid";
			this.#issues = inventory.issues;
			this.#lastError = `${message} (keeping previous configuration)`;
			this.#lastReason = reason;
			this.#loaded = true;
			return {
				ok: false,
				reason,
				added: [],
				removed: [],
				changed: [],
				rejected: this.#lastError,
				issues: inventory.issues,
			};
		}
		this.#loaded = true;
		return this.#applyNow(inventory.entries, reason, { issues: inventory.issues });
	}

	#validateBatch(raw: readonly RemoteEntry[]): { ok: true; entries: RemoteEntry[] } | { ok: false; error: string } {
		const entries: RemoteEntry[] = [];
		const seen = new Set<string>();
		for (const candidate of raw) {
			let entry: RemoteEntry;
			try {
				entry = parseRemoteEntry(candidate, { forceProvider: this.#forceProvider, homeDir: this.#homeDir });
			} catch (error) {
				const label = typeof candidate?.id === "string" && candidate.id.length > 0 ? candidate.id : "?";
				return { ok: false, error: `invalid remote entry "${label}": ${errorMessage(error)}` };
			}
			const idKey = `id:${entry.id.toLowerCase()}`;
			if (seen.has(idKey)) return { ok: false, error: `duplicate remote id "${entry.id}"` };
			seen.add(idKey);
			const providerKey = `provider:${entry.provider.toLowerCase()}`;
			if (seen.has(providerKey)) return { ok: false, error: `duplicate provider "${entry.provider}"` };
			seen.add(providerKey);
			entries.push(entry);
		}
		return { ok: true, entries };
	}

	async #applyNow(
		entries: readonly RemoteEntry[],
		reason: string,
		context: ApplyContext,
	): Promise<RuntimeApplyOutcome> {
		const next = new Map<string, RemoteState>();
		for (const entry of entries) {
			const old = this.#states.get(entry.id);
			next.set(entry.id, await this.#prepareRemote(entry, old));
		}

		const previous = this.#states;
		const oldSpecs = this.#specIndex(previous);
		const newSpecs = this.#specIndex(next);

		const added: string[] = [];
		const removed: string[] = [];
		const changed: string[] = [];
		for (const [name, owner] of newSpecs) {
			const before = oldSpecs.get(name);
			if (!before) added.push(name);
			else if (before.spec.fingerprint !== owner.spec.fingerprint) changed.push(name);
		}
		for (const name of oldSpecs.keys()) {
			if (!newSpecs.has(name)) removed.push(name);
		}

		// Remotes that disappeared: retire their proxies (active streams keep
		// running until shutdown) and stop their bridges now.
		for (const [id, old] of previous) {
			if (next.has(id)) continue;
			if (old.proxy !== undefined) this.#retired.push(old.proxy.release);
			if (old.bridge !== undefined) this.#bridgeManager.clearPause(old.bridge.key);
			old.bridge?.shared?.release();
		}

		this.#states = next;

		for (const name of changed) this.#reselect.set(name, "provider configuration changed; reselect model");
		for (const name of removed) this.#reselect.set(name, "provider removed; reselect model if it was selected");
		for (const state of next.values()) {
			state.reselect = state.provider !== undefined && this.#reselect.has(state.provider.name);
		}

		this.#reconcileBridges(previous, next);
		this.#reconcileProviderEvents(previous, next);
		this.#applyToBindings(added, removed, changed, newSpecs);
		// apply() may be driven by a future connect/login module (not the file
		// watcher); keep the watcher targets in step with the new state.
		this.#refreshWatchTargetsFromStates(entries);

		this.#issues = context.issues;
		this.#lastReason = reason;
		this.#appliedAt = Date.now();
		const stale = [...next.values()].flatMap(state => (state.staleError !== undefined ? [state.staleError] : []));
		const errorIssues = context.issues.filter(issue => issue.severity !== "warning");
		this.#lastError = stale[0] ?? errorIssues[0]?.error;
		return {
			ok: stale.length === 0 && errorIssues.length === 0,
			reason,
			added,
			removed,
			changed,
			issues: context.issues,
		};
	}

	async #prepareRemote(entry: RemoteEntry, old: RemoteState | undefined): Promise<RemoteState> {
		const token = await this.#tokenState(entry.tokenEnv, entry.tokenFile);
		const tlsSignature = await this.#signature([
			entry.tls?.caFile,
			entry.tls?.certFile,
			entry.tls?.keyFile,
			entry.tls?.pinFile,
		]);
		const needProxy = tlsFilesConfigured(entry.tls);
		// Advisory: insecure modes or symlinked token/cert files never block
		// the provider; they are surfaced in status and connect warnings.
		const permissionWarnings = await this.#permissionWarnings(entry);

		// A remote whose credentials or TLS material cannot be prepared keeps
		// its previous configuration (when one exists) and records why.
		const keepOld = (why: string): RemoteState => {
			if (old !== undefined) {
				return {
					...old,
					staleError: why,
					...(permissionWarnings.length === 0 ? {} : { permissionWarnings }),
				};
			}
			return {
				id: entry.id,
				entry,
				token,
				tlsSignature,
				providerError: why,
				staleError: why,
				...(permissionWarnings.length === 0 ? {} : { permissionWarnings }),
				reselect: false,
			};
		};

		if (token.error !== undefined) return keepOld(`model ${token.error}`);

		let proxy =
			needProxy &&
			old?.proxy !== undefined &&
			old.proxy.keyTag === tlsSignature &&
			old.proxy.remoteBaseUrl === entry.baseUrl
				? old?.proxy
				: undefined;

		try {
			if (needProxy && proxy === undefined) {
				const result = await this.#acquireProxy(entry.baseUrl, entry.tls, tlsSignature);
				if (result.proxy === undefined) {
					return keepOld(
						`TLS proxy unavailable (${result.error ?? "unknown error"}); provider not registered to avoid connecting without the configured CA/client certificate`,
					);
				}
				proxy = result.proxy;
			}
		} catch (error) {
			return keepOld(`TLS proxy unavailable (${errorMessage(error)})`);
		}

		// New listeners are up. The old ones keep serving in-flight streams
		// until shutdown rather than being killed by the reload.
		if (old?.proxy !== undefined && old.proxy !== proxy) this.#retired.push(old.proxy.release);

		const openBase = needProxy ? proxy?.handle.baseUrl : entry.baseUrl;
		const state: RemoteState = {
			id: entry.id,
			entry,
			token,
			tlsSignature,
			...(proxy === undefined ? {} : { proxy }),
			...(permissionWarnings.length === 0 ? {} : { permissionWarnings }),
			// Keep the running metadata subscriber across apply batches; the
			// reconcile step below restarts it only when its key changes.
			...(old?.providerEvents === undefined ? {} : { providerEvents: old.providerEvents }),
			reselect: false,
		};

		if (openBase !== undefined) {
			try {
				state.provider = this.#buildPiNative(entry, token, openBase);
			} catch (error) {
				state.providerError = errorMessage(error);
			}
		} else {
			state.proxyError = "TLS proxy is not running";
			state.providerError = state.proxyError;
		}

		const preparedBridge = await this.#prepareBridge(entry, old);
		if (preparedBridge.bridge !== undefined) state.bridge = preparedBridge.bridge;
		else if (preparedBridge.error !== undefined) {
			state.bridgeError = preparedBridge.error;
			// A bridge that was working keeps its socket until the next
			// successful apply; a broken token/config must not drop it.
			if (old?.bridge !== undefined) state.bridge = old.bridge;
		}

		return state;
	}

	// -----------------------------------------------------------------------
	// Internals: provider specs
	// -----------------------------------------------------------------------

	#buildPiNative(entry: RemoteEntry, token: TokenState, baseUrl: string): ProviderSpec {
		const cacheKey = `${entry.baseUrl}\n${entry.tokenEnv ?? entry.tokenFile ?? ""}\npi-native`;
		const fingerprint = fingerprintParts({
			name: entry.provider,
			baseUrl,
			remote: entry.baseUrl,
			api: PI_NATIVE_API,
			authHeader: true,
			token: tokenFingerprint(token),
		});
		const config: ProviderConfig = {
			baseUrl,
			apiKey: tokenApiKey(token),
			api: PI_NATIVE_API,
			authHeader: true,
			// Shared across every remote: the custom API registry is keyed by
			// the process-global api id, so one dispatcher must serve them all.
			streamSimple: this.#streamSimple,
			fetchDynamicModels: async apiKey => {
				try {
					const key = this.#resolveModelKey(token, apiKey);
					const result = await this.#discovery.fetch({ baseUrl, apiKey: key, cacheKey });
					return result.models.map(model => {
						// Remote ids are `<upstream>/<model>`: give each upstream its
						// own seat pool/label (`host-uk/antigravity-cli`).
						const slash = model.id.indexOf("/");
						return slash > 0 ? { ...model, inFlightKey: `${entry.provider}/${model.id.slice(0, slash)}` } : model;
					});
				} catch {
					return [];
				}
			},
		};
		return {
			name: entry.provider,
			config,
			fingerprint,
			discovery: true,
			cacheKey,
			baseUrl,
			staticModels: 0,
		};
	}

	/**
	 * Core streamPiNative qualifies the model as `${model.provider}/${model.id}`.
	 * Local ids are already gateway-qualified (`provider/id`); split them for
	 * the wire so the relay sees exactly the gateway id, not the local alias.
	 */
	#piNativeWireModel(model: Model, baseUrl: string): Model {
		const slash = model.id.indexOf("/");
		const provider = slash > 0 ? model.id.slice(0, slash) : model.provider;
		const id = slash > 0 ? model.id.slice(slash + 1) : model.id;
		return { ...model, provider, id, baseUrl } as Model;
	}

	#stateForProvider(name: string): RemoteState | undefined {
		for (const state of this.#states.values()) {
			if (state.provider?.name === name) return state;
		}
		return undefined;
	}

	#resolveModelKey(token: TokenState, apiKey: string | undefined): string | undefined {
		if (token.source === "env" && token.envName !== undefined) {
			return resolveDiscoveryKey(apiKey, token.envName, this.#env);
		}
		const resolved = apiKey?.trim();
		return resolved && resolved.length > 0 ? resolved : token.value;
	}

	#refreshSpec(spec: ProviderSpec, token: TokenState, force: boolean): Promise<unknown> {
		const tokenValue =
			token.source === "env" && token.envName !== undefined ? this.#env[token.envName]?.trim() : token.value;
		return this.#discovery
			.fetch({ baseUrl: spec.baseUrl, apiKey: tokenValue, cacheKey: spec.cacheKey, force })
			.catch(() => undefined);
	}

	// -----------------------------------------------------------------------
	// Internals: provider metadata channel
	// -----------------------------------------------------------------------

	/**
	 * One subscriber per applied remote. The channel is mTLS-only, so a remote
	 * without a client certificate pair is skipped; the token value comes from
	 * the resolved TokenState and is only used in the Authorization header.
	 */
	#providerEventPlan(state: RemoteState): { key: string; token: string } | undefined {
		const tls = state.entry.tls;
		if (tls?.certFile === undefined || tls.keyFile === undefined) return undefined;
		const token = this.#providerEventToken(state.token);
		if (token === undefined) return undefined;
		return {
			key: fingerprintParts({
				remote: state.entry.baseUrl,
				token: hashSecret(token),
				tls: state.tlsSignature,
			}),
			token,
		};
	}

	#providerEventToken(token: TokenState): string | undefined {
		if (token.error !== undefined) return undefined;
		if (token.source === "env" && token.envName !== undefined) {
			const value = this.#env[token.envName]?.trim();
			return value !== undefined && value.length > 0 ? value : undefined;
		}
		if (token.source === "file") {
			const value = token.value?.trim();
			return value !== undefined && value.length > 0 ? value : undefined;
		}
		return undefined;
	}

	/**
	 * Keep the local subscriber in step with the applied state. A stream key
	 * covers the external base URL, the token value and the TLS file contents,
	 * so any rotation restarts the stream; unchanged remotes reuse the running
	 * handle (no duplicate stream per remote). Network work stays in the
	 * background: a failure is recorded in status and never fails the remote.
	 */
	#reconcileProviderEvents(previous: Map<string, RemoteState>, next: Map<string, RemoteState>): void {
		const keep = new Set<ProviderEventsState>();
		for (const state of next.values()) {
			const existing = state.providerEvents;
			if (existing === undefined) continue;
			const plan = this.#providerEventPlan(state);
			if (plan !== undefined && plan.key === existing.key && existing.handle !== undefined) {
				keep.add(existing);
			} else {
				state.providerEvents = undefined;
			}
		}
		for (const state of previous.values()) {
			const events = state.providerEvents;
			if (events !== undefined && !keep.has(events)) this.#stopProviderEvent(events);
		}
		for (const state of next.values()) {
			const plan = this.#providerEventPlan(state);
			if (plan === undefined) continue;
			const existing = state.providerEvents;
			if (existing !== undefined && existing.key === plan.key && existing.handle !== undefined) continue;
			const holder: ProviderEventsState = { key: plan.key };
			state.providerEvents = holder;
			try {
				holder.handle = this.#startEventStream({
					remote: state.entry.baseUrl,
					token: plan.token,
					tls: state.entry.tls,
					onEvent: event => {
						void this.#providerEventStore()
							.write({ ...event, provider: remoteProviderLabel(state.entry.provider, event.provider) })
							.catch(() => {
								holder.error = "sidecar write failed";
							});
					},
					onUsageSnapshot: event => {
						// Keep the upstream identity visible in stats: one account
						// card per `host-uk/<provider>`, not one merged `host-uk`.
						void this.#providerEventStore()
							.writeUsage({ ...event, provider: remoteProviderLabel(state.entry.provider, event.provider) })
							.catch(() => {
								holder.error = "usage snapshot write failed";
							});
					},
					onError: error => {
						holder.error = sanitizeRelayText(error.message, 200);
					},
				});
			} catch (error) {
				holder.error = sanitizeRelayText(errorMessage(error), 200);
			}
		}
	}

	#stopProviderEvent(events: ProviderEventsState): void {
		try {
			events.handle?.stop();
		} catch {
			// Already stopped.
		}
	}

	#stopProviderEvents(): void {
		for (const state of this.#states.values()) {
			const events = state.providerEvents;
			if (events === undefined) continue;
			this.#stopProviderEvent(events);
			state.providerEvents = undefined;
		}
	}

	#providerEventStore(): ProviderEventStore {
		if (this.#eventStore === undefined) this.#eventStore = new ProviderEventStore({ env: this.#env });
		return this.#eventStore;
	}

	/** Kick off directory creation and 7-day retention without blocking startup. */
	/**
	 * One-time repair of request sidecars written before provider labels became
	 * `<remote>/<upstream>`. Only a single remote is unambiguous; with several
	 * configured remotes the bare upstream id cannot be attributed safely.
	 */
	async #qualifyLegacyProviderSidecars(): Promise<void> {
		// Explicit homes are tests/embedders: their fake remotes must never
		// rewrite the real agent sidecar directory.
		if (this.#home !== undefined) return;
		const providers = new Set([...this.#states.values()].map(state => state.entry.provider));
		if (providers.size !== 1) return;
		const [remoteProvider] = providers;
		if (remoteProvider === undefined) return;
		await this.#providerEventStore().qualifyBareProviders(remoteProvider);
	}

	#startProviderEventStore(): void {
		try {
			void this.#providerEventStore()
				.start()
				.catch(() => {
					// Advisory only: an unusable sidecar never affects remotes.
				});
		} catch {
			// Path resolution failure is surfaced if an event is actually written.
		}
	}

	// -----------------------------------------------------------------------
	// Internals: bindings
	// -----------------------------------------------------------------------

	#specIndex(states: Map<string, RemoteState>): Map<string, SpecOwner> {
		const index = new Map<string, SpecOwner>();
		for (const state of states.values()) {
			if (state.provider !== undefined) index.set(state.provider.name, { spec: state.provider, state });
		}
		return index;
	}

	#applyToBindings(
		added: readonly string[],
		removed: readonly string[],
		changed: readonly string[],
		specs: Map<string, SpecOwner>,
	): void {
		for (const binding of this.#bindings) {
			for (const name of removed) this.#safeUnregister(binding.api, name);
			for (const name of changed) this.#safeUnregister(binding.api, name);
			for (const name of added) this.#safeRegisterByName(binding.api, name, specs);
			for (const name of changed) this.#safeRegisterByName(binding.api, name, specs);
		}
	}

	#safeRegisterByName(api: RuntimeProviderBinding, name: string, specs: Map<string, SpecOwner>): void {
		const owner = specs.get(name);
		if (owner === undefined) return;
		this.#safeRegister(api, owner);
	}

	#safeRegister(api: RuntimeProviderBinding, owner: SpecOwner): void {
		try {
			api.register(owner.spec.name, owner.spec.config);
		} catch (error) {
			owner.state.providerError = `provider registration failed: ${errorMessage(error)}`;
		}
	}

	#safeUnregister(api: RuntimeProviderBinding, name: string): void {
		try {
			api.unregister(name);
		} catch {
			// The provider may not have been registered in this session.
		}
	}

	// -----------------------------------------------------------------------
	// Internals: bridges
	// -----------------------------------------------------------------------

	async #prepareBridge(entry: RemoteEntry, old: RemoteState | undefined): Promise<PreparedBridge> {
		const section = entry.bridge;
		if (section === undefined || section.enabled === false) return {};
		if (section.url === undefined) return {};

		if (section.tokenEnv === undefined && section.tokenFile === undefined) {
			return { error: "bridge.tokenEnv or bridge.tokenFile is required" };
		}
		// Resolve the tools token here and hand it to the bridge as an internal
		// config field. Nothing is synthesized into process.env, so two remotes
		// with different token files can never overwrite each other and a
		// removed/changed remote leaves no environment residue.
		let resolvedToken: string | undefined;
		if (section.tokenFile !== undefined) {
			try {
				resolvedToken = await this.#readToken(section.tokenFile);
			} catch (error) {
				return { error: `bridge tokenFile is not usable (${errorMessage(error)})` };
			}
		} else if (section.tokenEnv !== undefined) {
			resolvedToken = this.#env[section.tokenEnv]?.trim() || undefined;
		}

		let config: BridgeConfig;
		try {
			config = parseBridgeConfig({ ...section }, entry.tls);
		} catch (error) {
			return { error: `bridge: ${errorMessage(error)}` };
		}
		if (resolvedToken !== undefined) {
			// Internal, non-enumerable: JSON.stringify/spreads/status never
			// carry the tools token.
			Object.defineProperty(config, "resolvedToken", {
				value: resolvedToken,
				enumerable: false,
				configurable: true,
				writable: false,
			});
		}

		const tlsSignature = await this.#signature([
			config.tls?.caFile,
			config.tls?.certFile,
			config.tls?.keyFile,
			config.tls?.pinFile,
		]);
		const tokenValue =
			resolvedToken ?? (section.tokenEnv === undefined ? undefined : this.#env[section.tokenEnv]?.trim());
		// Full identity: remote id + complete config digest (policy included)
		// + hashed token value + certificate contents.
		const key = fingerprintParts({
			remote: entry.id,
			config: bridgeKey(config),
			token: hashSecret(tokenValue),
			tls: tlsSignature,
		});
		return { bridge: { config, key, paused: old?.bridge?.paused ?? false } };
	}

	#reconcileBridges(previous: Map<string, RemoteState>, next: Map<string, RemoteState>): void {
		for (const state of next.values()) {
			const before = previous.get(state.id);
			if (state.bridge === undefined) {
				if (before?.bridge !== undefined) this.#bridgeManager.clearPause(before.bridge.key);
				if (before?.bridge?.shared !== undefined) before.bridge.shared.release();
				continue;
			}
			if (before?.bridge !== undefined && before.bridge.key === state.bridge.key) {
				state.bridge.shared = before.bridge.shared;
			}
			if (before?.bridge !== undefined && before.bridge.key !== state.bridge.key) {
				this.#bridgeManager.clearPause(before.bridge.key);
			}
			if (before?.bridge?.shared !== undefined && before.bridge.shared !== state.bridge.shared) {
				before.bridge.shared.release();
			}
			if (this.#refs > 0 && !state.bridge.paused) this.#ensureBridge(state);
		}
	}

	#ensureBridge(state: RemoteState): void {
		const bridge = state.bridge;
		if (bridge === undefined) return;
		try {
			if (bridge.shared === undefined) {
				bridge.shared = this.#bridgeManager.acquire(bridge.config, this.#logger, bridge.key);
			}
			bridge.shared.bridge.start();
		} catch (error) {
			state.bridgeError = `bridge: ${errorMessage(error)}`;
		}
	}

	#startBridges(): void {
		for (const state of this.#states.values()) {
			if (state.bridge !== undefined && !state.bridge.paused) this.#ensureBridge(state);
		}
	}

	#stopBridges(): void {
		for (const state of this.#states.values()) {
			state.bridge?.shared?.release();
			if (state.bridge !== undefined) state.bridge.shared = undefined;
		}
	}

	/** Advisory permission/symlink warnings for the remote's token and TLS files. */
	async #permissionWarnings(entry: RemoteEntry): Promise<string[]> {
		const checks: Array<[string | undefined, string]> = [
			[entry.tokenFile, "tokenFile"],
			[entry.bridge.tokenFile, "bridge.tokenFile"],
			[entry.tls?.caFile, "tls.caFile"],
			[entry.tls?.certFile, "tls.certFile"],
			[entry.tls?.keyFile, "tls.keyFile"],
			[entry.tls?.pinFile, "tls.pinFile"],
			[entry.bridge.tls?.caFile, "bridge.tls.caFile"],
			[entry.bridge.tls?.certFile, "bridge.tls.certFile"],
			[entry.bridge.tls?.keyFile, "bridge.tls.keyFile"],
			[entry.bridge.tls?.pinFile, "bridge.tls.pinFile"],
		];
		const warnings: string[] = [];
		const seen = new Set<string>();
		for (const [file, label] of checks) {
			if (file === undefined || seen.has(file)) continue;
			seen.add(file);
			const warning = await inspectSecretFile(file, label);
			if (warning !== undefined) warnings.push(warning);
		}
		return warnings;
	}

	// -----------------------------------------------------------------------
	// Internals: proxies and tokens
	// -----------------------------------------------------------------------

	async #acquireProxy(
		remoteBaseUrl: string,
		tls: RemoteTlsConfig | undefined,
		keyTag: string,
	): Promise<{ proxy?: ProxyState; error?: string }> {
		try {
			const acquired = await this.#proxies.acquire({
				remoteBaseUrl,
				caFile: tls?.caFile,
				certFile: tls?.certFile,
				keyFile: tls?.keyFile,
				pinFile: tls?.pinFile,
				keyTag,
			});
			return { proxy: { keyTag, remoteBaseUrl, handle: acquired.handle, release: acquired.release } };
		} catch (error) {
			return { error: errorMessage(error) };
		}
	}

	#releaseProxies(): void {
		for (const state of this.#states.values()) {
			state.proxy?.release();
			state.proxy = undefined;
			// The provider spec points at the released loopback listener; the
			// next session re-acquires the proxy in its session-start reload.
			state.provider = undefined;
		}
		for (const release of this.#retired.splice(0)) release();
	}

	async #tokenState(envName: string | undefined, tokenFile: string | undefined): Promise<TokenState> {
		if (envName !== undefined) {
			return { source: "env", envName, set: Boolean(this.#env[envName]?.trim()) };
		}
		if (tokenFile !== undefined) {
			try {
				const value = await this.#readToken(tokenFile);
				return { source: "file", filePath: tokenFile, value, set: value.length > 0 };
			} catch (error) {
				return {
					source: "file",
					filePath: tokenFile,
					set: false,
					error: `tokenFile is not usable (${errorMessage(error)})`,
				};
			}
		}
		return { source: "none", set: false };
	}

	/** Content digest of the TLS files; rotated material changes the proxy key. */
	async #signature(files: ReadonlyArray<string | undefined>): Promise<string> {
		const parts: string[] = [];
		for (const file of files) {
			if (file === undefined) {
				parts.push("-");
				continue;
			}
			try {
				parts.push(
					createHash("sha256")
						.update(await fs.readFile(file))
						.digest("hex"),
				);
			} catch {
				parts.push("missing");
			}
		}
		return createHash("sha256").update(parts.join("\n")).digest("hex").slice(0, 16);
	}

	// -----------------------------------------------------------------------
	// Internals: watcher
	// -----------------------------------------------------------------------

	#startWatcher(): void {
		if (!this.#watchEnabled) return;
		if (this.#watcher === undefined) {
			this.#watcher = new RemoteWatcher({
				debounceMs: this.#debounceMs,
				onReload: async () => {
					await this.reload("watch");
				},
				onError: message => {
					this.#lastError = message;
					this.#logger.error(`[remote-models] ${message}`);
				},
			});
			this.#watcher.setDirs(this.#watchTargets);
		}
		this.#watcher.start();
	}

	#stopWatcher(): void {
		this.#watcher?.stop();
		this.#watcher = undefined;
	}

	#updateWatchTargets(inventory: RemoteInventory): void {
		const dirs = new Set<string>();
		dirs.add(inventory.dir);
		for (const entry of inventory.entries) addEntryWatchDirs(dirs, entry);
		for (const state of this.#states.values()) addEntryWatchDirs(dirs, state.entry);
		this.#watchTargets = [...dirs];
		this.#watcher?.setDirs(this.#watchTargets);
	}

	/** Watch targets computed from the applied entries and the live state. */
	#refreshWatchTargetsFromStates(entries: readonly RemoteEntry[] = []): void {
		const dirs = new Set<string>();
		try {
			dirs.add(this.#home !== undefined ? path.join(this.#home, "remotes") : remotesDir(this.#env));
		} catch {
			// Invalid remote home: keep the previous targets.
		}
		for (const entry of entries) addEntryWatchDirs(dirs, entry);
		for (const state of this.#states.values()) addEntryWatchDirs(dirs, state.entry);
		if (dirs.size === 0) return;
		this.#watchTargets = [...dirs];
		this.#watcher?.setDirs(this.#watchTargets);
	}

	// -----------------------------------------------------------------------
	// Internals: status views
	// -----------------------------------------------------------------------

	#remoteView(state: RemoteState): RemoteStatusView {
		const view: RemoteStatusView = {
			id: state.id,
			provider: state.entry.provider,
			endpoint: state.entry.baseUrl,
			tls: state.entry.tls,
			token: tokenView(state.token),
			models: this.#modelsView(state.provider),
			bridge: this.#bridgeView(state),
			reselect: state.reselect,
		};
		if (state.provider !== undefined) view.effectiveEndpoint = state.provider.baseUrl;
		if (state.proxy !== undefined) view.proxy = proxyView(state.proxy.handle);
		if (state.proxyError !== undefined) view.proxyError = sanitizeRelayText(state.proxyError, 500);
		if (state.providerError !== undefined) view.providerError = sanitizeRelayText(state.providerError, 500);
		if (state.staleError !== undefined) view.staleError = sanitizeRelayText(state.staleError, 500);
		if (state.permissionWarnings !== undefined && state.permissionWarnings.length > 0) {
			view.permissionWarnings = state.permissionWarnings;
		}
		if (state.providerEvents !== undefined) {
			view.providerEvents = {
				active: state.providerEvents.handle !== undefined,
				...(state.providerEvents.error === undefined
					? {}
					: { error: sanitizeRelayText(state.providerEvents.error, 200) }),
			};
		}
		return view;
	}

	#modelsView(spec: ProviderSpec | undefined): RuntimeModelsView {
		if (spec === undefined) return { discovery: false, static: 0, cached: 0 };
		return {
			discovery: spec.discovery,
			static: spec.staticModels,
			cached: this.#discovery.cached(spec.cacheKey).length,
		};
	}

	#bridgeView(state: RemoteState): RuntimeBridgeView {
		const section = state.entry.bridge;
		const config = state.bridge?.config;
		const live = state.bridge?.shared?.bridge;
		const view: RuntimeBridgeView = {
			configured: section !== undefined && section.url !== undefined,
			enabled: section !== undefined && section.enabled !== false,
			paused: state.bridge?.paused ?? false,
		};
		if (section?.url !== undefined) view.url = sanitizeRelayText(section.url, 512);
		if (config !== undefined) {
			view.permissive = config.allowlist.length === 0 && config.cwdRoot === undefined;
			view.tokenSource = config.tokenEnv !== undefined ? "env" : config.tokenFile !== undefined ? "file" : "none";
			view.tokenSet =
				live?.status().tokenSet ??
				(config.resolvedToken !== undefined
					? config.resolvedToken.length > 0
					: config.tokenEnv !== undefined
						? Boolean(this.#env[config.tokenEnv]?.trim())
						: false);
		}
		if (live !== undefined) {
			view.state = live.state;
			// Preserve the line structure; sanitize each line so relay-provided
			// text cannot inject escapes or extra lines into status output.
			view.statusText = live
				.statusText()
				.split("\n")
				.map(line => sanitizeRelayText(line, 500))
				.join("\n");
		}
		if (state.bridgeError !== undefined) view.error = sanitizeRelayText(state.bridgeError, 500);
		return view;
	}

	#selected(remoteId: string | undefined, lines: string[]): RemoteState[] {
		if (remoteId === undefined) return [...this.#states.values()];
		const state = this.#states.get(remoteId);
		if (state === undefined) {
			lines.push(`remote "${remoteId}" does not exist`);
			return [];
		}
		return [state];
	}
}
