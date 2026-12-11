/**
 * Process-level runtime for the multi-remote inventory.
 *
 * One `RemoteRuntime` owns the live state for every remote on this machine:
 * the registered OpenAI-compatible and native Gemini providers, the per-remote
 * loopback TLS proxy (CA + client certificate), model discovery caches, the
 * shared tool bridge, and the status data the commands render.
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
import { GEMINI_API, loadRemoteConfig, tlsFilesConfigured, type RemoteConfig, type RemoteTlsConfig } from "./config";
import { inspectSecretFile } from "./file-permissions";
import { fetchGeminiModelCatalog, ModelDiscovery, resolveDiscoveryKey } from "./discovery";
import {
	loadAllRemotes,
	parseRemoteEntry,
	readTokenFile,
	removeRemoteEntry,
	remotesDir,
	type RemoteEntry,
	type RemoteGeminiEntry,
	type RemoteInventory,
	type RemoteLoadIssue,
} from "./inventory";
import { tlsProxies, type TlsProxyHandle, type TlsProxyRegistry } from "./tls-proxy";
import { DEFAULT_WATCH_DEBOUNCE_MS, RemoteWatcher } from "./watcher";

/** Local custom API id; built-in API names cannot be registered by extensions. */
export const PI_NATIVE_API = "remote-models-pi-native";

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

export interface RemoteStatusView {
	id: string;
	source: "inventory" | "legacy";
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
	gemini?: {
		provider: string;
		endpoint: string;
		effectiveEndpoint?: string;
		proxy?: RuntimeProxyView;
		proxyError?: string;
		token: RuntimeTokenView;
		models: RuntimeModelsView;
		error?: string;
	};
	bridge: RuntimeBridgeView;
	/** Advisory file-mode/symlink warnings; never change provider availability. */
	permissionWarnings?: string[];
	/** True when a provider/model set changed and the session should reselect. */
	reselect: boolean;
	/** A reload for this remote failed; the previous configuration still serves. */
	staleError?: string;
}

export interface RuntimeStatusView {
	legacy: boolean;
	/** Set when remotes/*.json exists and the legacy OMP_REMOTE_CONFIG is ignored. */
	legacyIgnoredPath?: string;
	/** Set when the last inventory file disappeared and the legacy file is serving again. */
	legacyFallbackWarning?: string;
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

export interface RemoteRuntimeOptions {
	env?: Record<string, string | undefined>;
	/** Explicit remote home (tests/embedders); defaults to `remoteHome()`. */
	home?: string;
	/** Explicit legacy single-remote config path; defaults to `OMP_REMOTE_CONFIG`. */
	configPath?: string;
	/** Allow provider names that shadow built-ins (`--force-provider`). */
	forceProvider?: boolean;
	/** File watcher toggle; defaults to enabled. */
	watch?: boolean;
	debounceMs?: number;
	discovery?: ModelDiscovery;
	geminiDiscovery?: ModelDiscovery;
	piNativeDiscovery?: ModelDiscovery;
	proxies?: TlsProxyRegistry;
	bridgeManager?: BridgeManager;
	logger?: RuntimeLogger;
	readTokenFile?: (filePath: string) => Promise<string>;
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
	kind: "openai" | "gemini" | "pi-native";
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

interface RemoteState {
	id: string;
	entry: RemoteEntry;
	source: "inventory" | "legacy";
	token: TokenState;
	geminiToken?: TokenState;
	tlsSignature: string;
	provider?: ProviderSpec;
	gemini?: ProviderSpec;
	providerError?: string;
	geminiError?: string;
	proxy?: ProxyState;
	geminiProxy?: ProxyState;
	proxyError?: string;
	geminiProxyError?: string;
	bridge?: BridgeState;
	bridgeError?: string;
	permissionWarnings?: string[];
	staleError?: string;
	reselect: boolean;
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
	legacy: boolean;
	issues: RemoteLoadIssue[];
	/** Parsed legacy config, used to preserve its discovery/static model flags. */
	legacyConfig?: RemoteConfig;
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

function endsWithV1(baseUrl: string): boolean {
	try {
		return new URL(baseUrl).pathname.replace(/\/+$/, "").endsWith("/v1");
	} catch {
		return false;
	}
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
	addFileDir(dirs, entry.gemini?.tokenFile);
	addFileDir(dirs, entry.tls?.caFile);
	addFileDir(dirs, entry.tls?.certFile);
	addFileDir(dirs, entry.tls?.keyFile);
	addFileDir(dirs, entry.bridge.tokenFile);
	addFileDir(dirs, entry.bridge.tls?.caFile);
	addFileDir(dirs, entry.bridge.tls?.certFile);
	addFileDir(dirs, entry.bridge.tls?.keyFile);
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/**
 * Process-level multi-remote state machine. Construct one per remote
 * configuration space (the extension keeps a module-level registry keyed by
 * remote home + legacy config path) and share it between sessions.
 */
export class RemoteRuntime {
	readonly #env: Record<string, string | undefined>;
	readonly #home: string | undefined;
	readonly #configPath: string | undefined;
	readonly #forceProvider: boolean;
	readonly #homeDir: string;
	readonly #proxies: TlsProxyRegistry;
	readonly #bridgeManager: BridgeManager;
	readonly #discovery: ModelDiscovery;
	readonly #geminiDiscovery: ModelDiscovery;
	readonly #piNativeDiscovery: ModelDiscovery;
	readonly #logger: RuntimeLogger;
	readonly #readToken: (filePath: string) => Promise<string>;
	readonly #watchEnabled: boolean;
	readonly #debounceMs: number;

	#states = new Map<string, RemoteState>();
	readonly #bindings = new Set<{ api: RuntimeProviderBinding }>();
	/** Proxy references retired by config changes but kept for active streams. */
	readonly #retired: Array<() => void> = [];
	#issues: RemoteLoadIssue[] = [];
	#lastError: string | undefined;
	#lastReason: string | undefined;
	#appliedAt: number | undefined;
	#reselect = new Map<string, string>();
	#legacy = false;
	#legacyIgnoredPath: string | undefined;
	#legacyIgnoredLogged: string | undefined;
	#legacyFallbackWarning: string | undefined;
	#legacyFallbackLogged: string | undefined;
	#loaded = false;
	#refs = 0;
	#watcher: RemoteWatcher | undefined;
	#watchTargets: string[] = [];
	#queue: Promise<unknown> = Promise.resolve();
	#startupReported = false;

	constructor(options: RemoteRuntimeOptions = {}) {
		this.#env = options.env ?? process.env;
		this.#home = options.home;
		this.#configPath = options.configPath;
		this.#forceProvider = options.forceProvider === true;
		this.#homeDir = options.home ?? homeDirFromEnv(this.#env);
		this.#proxies = options.proxies ?? tlsProxies;
		this.#bridgeManager = options.bridgeManager ?? new BridgeManager();
		this.#discovery = options.discovery ?? new ModelDiscovery();
		this.#geminiDiscovery = options.geminiDiscovery ?? new ModelDiscovery({ flavor: "gemini" });
		this.#piNativeDiscovery = options.piNativeDiscovery ?? new ModelDiscovery({ flavor: "pi-native" });
		this.#logger = options.logger ?? silentLogger;
		this.#readToken = options.readTokenFile ?? (filePath => readTokenFile(filePath));
		this.#watchEnabled = options.watch !== false;
		this.#debounceMs = options.debounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS;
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
				await this.#reloadNow("session-start");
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
			this.#releaseProxies();
		});
	}

	/** Test/embedder teardown: force-release everything regardless of refs. */
	dispose(): Promise<void> {
		return this.#enqueue(async () => {
			this.#refs = 0;
			this.#stopWatcher();
			this.#stopBridges();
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
			return this.#applyNow(validation.entries, reason, { legacy: false, issues: [] });
		});
	}

	/** Force-refresh model discovery for one remote (or all). Never rejects. */
	refreshModels(remoteId?: string, options: { force?: boolean } = {}): Promise<void> {
		return this.#enqueue(async () => {
			const tasks: Promise<unknown>[] = [];
			for (const state of this.#states.values()) {
				if (remoteId !== undefined && state.id !== remoteId) continue;
				if (state.provider) tasks.push(this.#refreshSpec(state.provider, state.token, options.force === true));
				if (state.gemini) {
					tasks.push(this.#refreshSpec(state.gemini, state.geminiToken ?? state.token, options.force === true));
				}
			}
			await Promise.allSettled(tasks);
		});
	}

	/**
	 * Delete one inventory file and apply the result. The legacy single
	 * config is not removable from here.
	 */
	remove(remoteId: string): Promise<{ ok: boolean; error?: string; warning?: string }> {
		return this.#enqueue(async () => {
			if (!this.#loaded) await this.#reloadNow("remove");
			if (this.#legacy) {
				return {
					ok: false,
					error: "this remote comes from the legacy OMP_REMOTE_CONFIG file; edit or delete that file instead",
				};
			}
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
			return this.#legacyFallbackWarning === undefined
				? { ok: true }
				: { ok: true, warning: this.#legacyFallbackWarning };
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
			state.bridge.shared?.bridge.stop();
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
			legacy: this.#legacy,
			...(this.#legacyIgnoredPath === undefined ? {} : { legacyIgnoredPath: this.#legacyIgnoredPath }),
			...(this.#legacyFallbackWarning === undefined
				? {}
				: { legacyFallbackWarning: this.#legacyFallbackWarning }),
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
		configPath?: string;
		forceProvider: boolean;
	} {
		const options: {
			env: Record<string, string | undefined>;
			home?: string;
			configPath?: string;
			forceProvider: boolean;
		} = {
			env: this.#env,
			forceProvider: this.#forceProvider,
		};
		if (this.#home !== undefined) options.home = this.#home;
		if (this.#configPath !== undefined) options.configPath = this.#configPath;
		return options;
	}

	async #reloadNow(reason: string): Promise<RuntimeApplyOutcome> {
		// Captured before this reload flips #loaded, so an initial legacy load
		// is not mistaken for a fallback after deleting the last remote file.
		const wasInventory = this.#loaded && !this.#legacy;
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
		this.#legacyIgnoredPath = inventory.legacyIgnoredPath;
		if (this.#legacyIgnoredPath === undefined) {
			this.#legacyIgnoredLogged = undefined;
		} else if (this.#legacyIgnoredLogged !== this.#legacyIgnoredPath) {
			this.#legacyIgnoredLogged = this.#legacyIgnoredPath;
			this.#logger.info(
				`[remote-models] legacy OMP_REMOTE_CONFIG is ignored because remotes/*.json exists; migrate it to remotes/<id>.json or delete it`,
			);
		}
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
		let legacyConfig: RemoteConfig | undefined;
		if (inventory.legacy && inventory.legacyConfigPath !== undefined) {
			// The legacy entry loses `discovery`/top-level `models` in the
			// inventory adapter; read them back so a discovery-off static
			// roster keeps working exactly as before.
			try {
				legacyConfig = await loadRemoteConfig(inventory.legacyConfigPath);
			} catch {
				legacyConfig = undefined;
			}
		}
		const context: ApplyContext = { legacy: inventory.legacy, issues: inventory.issues };
		if (legacyConfig !== undefined) context.legacyConfig = legacyConfig;
		// Removing the last remotes/*.json file silently resurrects the
		// legacy single config. Keep serving it, but say so loudly.
		const outcome = await this.#applyNow(inventory.entries, reason, context);
		this.#legacyFallbackWarning =
			inventory.legacy && wasInventory && this.#legacy
				? `all remotes/*.json entries are gone; falling back to the legacy OMP_REMOTE_CONFIG${
						inventory.legacyConfigPath === undefined ? "" : ` (${inventory.legacyConfigPath})`
					}. Migrate it to remotes/<id>.json or delete it to avoid a silent resurgence.`
				: undefined;
		if (this.#legacyFallbackWarning === undefined) {
			this.#legacyFallbackLogged = undefined;
		} else if (this.#legacyFallbackLogged !== this.#legacyFallbackWarning) {
			this.#legacyFallbackLogged = this.#legacyFallbackWarning;
			this.#logger.info(`[remote-models] ${this.#legacyFallbackWarning}`);
		}
		return outcome;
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
			const providers: string[] = [entry.provider];
			if (entry.gemini !== undefined) providers.push(entry.gemini.provider);
			for (const provider of providers) {
				const key = `provider:${provider.toLowerCase()}`;
				if (seen.has(key)) return { ok: false, error: `duplicate provider "${provider}"` };
				seen.add(key);
			}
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
			next.set(
				entry.id,
				await this.#prepareRemote(entry, old, context.legacy ? "legacy" : "inventory", context.legacyConfig),
			);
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
			if (old.geminiProxy !== undefined) this.#retired.push(old.geminiProxy.release);
			old.bridge?.shared?.release();
		}

		this.#states = next;

		for (const name of changed) this.#reselect.set(name, "provider configuration changed; reselect model");
		for (const name of removed) this.#reselect.set(name, "provider removed; reselect model if it was selected");
		for (const state of next.values()) {
			state.reselect = [state.provider?.name, state.gemini?.name].some(
				name => name !== undefined && this.#reselect.has(name),
			);
		}

		this.#reconcileBridges(previous, next);
		this.#applyToBindings(added, removed, changed, newSpecs);
		// apply() may be driven by a future connect/login module (not the file
		// watcher); keep the watcher targets in step with the new state.
		this.#refreshWatchTargetsFromStates(entries);

		this.#legacy = context.legacy;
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

	async #prepareRemote(
		entry: RemoteEntry,
		old: RemoteState | undefined,
		source: "inventory" | "legacy",
		legacyConfig: RemoteConfig | undefined,
	): Promise<RemoteState> {
		const token = await this.#tokenState(entry.tokenEnv, entry.tokenFile);
		const geminiEntry = entry.gemini;
		const geminiEnabled = geminiEntry?.enabled === true;
		const geminiToken = geminiEnabled
			? await this.#tokenState(geminiEntry.tokenEnv, geminiEntry.tokenFile)
			: undefined;
		const tlsSignature = await this.#signature([entry.tls?.caFile, entry.tls?.certFile, entry.tls?.keyFile]);
		const needProxy = tlsFilesConfigured(entry.tls);
		const needGeminiProxy = geminiEnabled && needProxy;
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
				source,
				token,
				...(geminiToken === undefined ? {} : { geminiToken }),
				tlsSignature,
				providerError: why,
				staleError: why,
				...(permissionWarnings.length === 0 ? {} : { permissionWarnings }),
				reselect: false,
			};
		};

		if (token.error !== undefined) return keepOld(`model ${token.error}`);
		if (geminiToken?.error !== undefined) return keepOld(`gemini ${geminiToken.error}`);

		const reuseOpen =
			needProxy &&
			old?.proxy !== undefined &&
			old.proxy.keyTag === tlsSignature &&
			old.proxy.remoteBaseUrl === entry.baseUrl;
		const reuseGemini =
			needGeminiProxy &&
			geminiEntry !== undefined &&
			old?.geminiProxy !== undefined &&
			old.geminiProxy.keyTag === tlsSignature &&
			old.geminiProxy.remoteBaseUrl === geminiEntry.baseUrl;

		let proxy = reuseOpen ? old?.proxy : undefined;
		let geminiProxy = reuseGemini ? old?.geminiProxy : undefined;
		const acquired: ProxyState[] = [];

		try {
			if (needProxy && proxy === undefined) {
				const result = await this.#acquireProxy(entry.baseUrl, entry.tls, tlsSignature);
				if (result.proxy === undefined) {
					return keepOld(
						`TLS proxy unavailable (${result.error ?? "unknown error"}); provider not registered to avoid connecting without the configured CA/client certificate`,
					);
				}
				proxy = result.proxy;
				acquired.push(result.proxy);
			}
			if (needGeminiProxy && geminiProxy === undefined && geminiEntry !== undefined) {
				const result = await this.#acquireProxy(geminiEntry.baseUrl, entry.tls, tlsSignature);
				if (result.proxy === undefined) {
					for (const item of acquired) item.release();
					return keepOld(
						`TLS proxy unavailable (${result.error ?? "unknown error"}); Gemini provider not registered`,
					);
				}
				geminiProxy = result.proxy;
				acquired.push(result.proxy);
			}
		} catch (error) {
			for (const item of acquired) item.release();
			return keepOld(`TLS proxy unavailable (${errorMessage(error)})`);
		}

		// New listeners are up. The old ones keep serving in-flight streams
		// until shutdown rather than being killed by the reload.
		if (old?.proxy !== undefined && old.proxy !== proxy) this.#retired.push(old.proxy.release);
		if (old?.geminiProxy !== undefined && old.geminiProxy !== geminiProxy) {
			this.#retired.push(old.geminiProxy.release);
		}

		const openBase = needProxy ? proxy?.handle.baseUrl : entry.baseUrl;
		const geminiBase =
			geminiEnabled && geminiEntry !== undefined
				? needGeminiProxy
					? geminiProxy?.handle.baseUrl
					: geminiEntry.baseUrl
				: undefined;

		const state: RemoteState = {
			id: entry.id,
			entry,
			source,
			token,
			...(geminiToken === undefined ? {} : { geminiToken }),
			tlsSignature,
			...(proxy === undefined ? {} : { proxy }),
			...(geminiProxy === undefined ? {} : { geminiProxy }),
			...(permissionWarnings.length === 0 ? {} : { permissionWarnings }),
			reselect: false,
		};

		if (openBase !== undefined) {
			try {
				const legacy = source === "legacy" ? legacyConfig : undefined;
				// v6 inventory entries use the relay root and the pi-native face.
				// Older v5 files ended in `/v1`; keep them on the OpenAI face so
				// they keep working until connect rewrites them.
				state.provider =
					legacy === undefined && !endsWithV1(entry.baseUrl)
						? this.#buildPiNative(entry, token, openBase)
						: this.#buildOpenAI(entry, token, openBase, legacy);
			} catch (error) {
				state.providerError = errorMessage(error);
			}
		} else {
			state.proxyError = "TLS proxy is not running";
			state.providerError = state.proxyError;
		}

		if (geminiEnabled && geminiEntry !== undefined && geminiToken !== undefined && geminiBase !== undefined) {
			try {
				state.gemini = this.#buildGemini(geminiEntry, geminiToken, geminiBase);
			} catch (error) {
				state.geminiError = errorMessage(error);
			}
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

	#buildOpenAI(
		entry: RemoteEntry,
		token: TokenState,
		baseUrl: string,
		legacy: RemoteConfig | undefined,
	): ProviderSpec {
		const cacheKey = `${entry.baseUrl}\n${entry.tokenEnv ?? entry.tokenFile ?? ""}\nopenai`;
		// Inventory remotes always refresh their roster from `/v1/models`. The
		// legacy single config keeps its `discovery` flag and static `models`
		// exactly as before.
		const discovery = legacy === undefined || legacy.discovery;
		const staticModels = legacy?.models ?? [];
		const fingerprint = fingerprintParts({
			name: entry.provider,
			kind: "openai",
			baseUrl,
			remote: entry.baseUrl,
			api: "openai-completions",
			authHeader: true,
			token: tokenFingerprint(token),
			discovery,
			models: staticModels,
		});
		const config: ProviderConfig = {
			baseUrl,
			apiKey: tokenApiKey(token),
			api: "openai-completions",
			authHeader: true,
		};
		if (staticModels.length > 0) config.models = staticModels;
		if (discovery) {
			config.fetchDynamicModels = async apiKey => {
				// Never reject: OMP treats a rejection as a failed refresh; the
				// discovery layer already falls back to its cache or an empty list.
				try {
					const key = this.#resolveModelKey(token, apiKey);
					const result = await this.#discovery.fetch({ baseUrl, apiKey: key, cacheKey });
					return result.models;
				} catch {
					return [];
				}
			};
		}
		return {
			name: entry.provider,
			kind: "openai",
			config,
			fingerprint,
			discovery,
			cacheKey,
			baseUrl,
			staticModels: staticModels.length,
		};
	}

	#buildPiNative(entry: RemoteEntry, token: TokenState, baseUrl: string): ProviderSpec {
		const staticModels: [] = [];
		const cacheKey = `${entry.baseUrl}\n${entry.tokenEnv ?? entry.tokenFile ?? ""}\npi-native`;
		const fingerprint = fingerprintParts({
			name: entry.provider,
			kind: "pi-native",
			baseUrl,
			remote: entry.baseUrl,
			api: PI_NATIVE_API,
			authHeader: true,
			token: tokenFingerprint(token),
			models: staticModels,
		});
		const config: ProviderConfig = {
			baseUrl,
			apiKey: tokenApiKey(token),
			api: PI_NATIVE_API,
			authHeader: true,
			streamSimple: (model, context, options) => {
				const optionKey = typeof options?.apiKey === "string" ? options.apiKey : undefined;
				const key = this.#resolveModelKey(token, optionKey);
				return streamPiNative(this.#piNativeWireModel(model, baseUrl), context, { ...options, apiKey: key });
			},
			fetchDynamicModels: async apiKey => {
				try {
					const key = this.#resolveModelKey(token, apiKey);
					const result = await this.#piNativeDiscovery.fetch({ baseUrl, apiKey: key, cacheKey });
					return result.models;
				} catch {
					return [];
				}
			},
		};
		if (staticModels.length > 0) config.models = staticModels;
		return {
			name: entry.provider,
			kind: "pi-native",
			config,
			fingerprint,
			discovery: true,
			cacheKey,
			baseUrl,
			staticModels: staticModels.length,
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

	#buildGemini(entry: RemoteGeminiEntry, token: TokenState, baseUrl: string): ProviderSpec {
		const staticModels = entry.models ?? [];
		const cacheKey = `${entry.baseUrl}\n${entry.tokenEnv ?? entry.tokenFile ?? ""}\ngemini`;
		const fingerprint = fingerprintParts({
			name: entry.provider,
			kind: "gemini",
			baseUrl,
			remote: entry.baseUrl,
			api: GEMINI_API,
			authHeader: false,
			token: tokenFingerprint(token),
			models: staticModels,
		});
		const config: ProviderConfig = {
			baseUrl,
			apiKey: tokenApiKey(token),
			api: GEMINI_API,
			authHeader: false,
			fetchDynamicModels: async apiKey => {
				const key = this.#resolveModelKey(token, apiKey);
				return fetchGeminiModelCatalog({
					discovery: this.#geminiDiscovery,
					baseUrl,
					apiKey: key,
					cacheKey,
					fallback: staticModels,
				});
			},
		};
		if (staticModels.length > 0) config.models = staticModels;
		return {
			name: entry.provider,
			kind: "gemini",
			config,
			fingerprint,
			discovery: true,
			cacheKey,
			baseUrl,
			staticModels: staticModels.length,
		};
	}

	#resolveModelKey(token: TokenState, apiKey: string | undefined): string | undefined {
		if (token.source === "env" && token.envName !== undefined) {
			return resolveDiscoveryKey(apiKey, token.envName, this.#env);
		}
		const resolved = apiKey?.trim();
		return resolved && resolved.length > 0 ? resolved : token.value;
	}

	#refreshSpec(spec: ProviderSpec, token: TokenState, force: boolean): Promise<unknown> {
		const discovery =
			spec.kind === "gemini"
				? this.#geminiDiscovery
				: spec.kind === "pi-native"
					? this.#piNativeDiscovery
					: this.#discovery;
		const tokenValue =
			token.source === "env" && token.envName !== undefined ? this.#env[token.envName]?.trim() : token.value;
		return discovery
			.fetch({ baseUrl: spec.baseUrl, apiKey: tokenValue, cacheKey: spec.cacheKey, force })
			.catch(() => undefined);
	}

	// -----------------------------------------------------------------------
	// Internals: bindings
	// -----------------------------------------------------------------------

	#specIndex(states: Map<string, RemoteState>): Map<string, SpecOwner> {
		const index = new Map<string, SpecOwner>();
		for (const state of states.values()) {
			if (state.provider !== undefined) index.set(state.provider.name, { spec: state.provider, state });
			if (state.gemini !== undefined) index.set(state.gemini.name, { spec: state.gemini, state });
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
			const message = `provider registration failed: ${errorMessage(error)}`;
			if (owner.spec.kind === "gemini") owner.state.geminiError = message;
			else owner.state.providerError = message;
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

		const tlsSignature = await this.#signature([config.tls?.caFile, config.tls?.certFile, config.tls?.keyFile]);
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
				if (before?.bridge?.shared !== undefined) before.bridge.shared.release();
				continue;
			}
			if (before?.bridge !== undefined && before.bridge.key === state.bridge.key) {
				state.bridge.shared = before.bridge.shared;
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
			[entry.gemini?.tokenFile, "gemini.tokenFile"],
			[entry.bridge.tokenFile, "bridge.tokenFile"],
			[entry.tls?.caFile, "tls.caFile"],
			[entry.tls?.certFile, "tls.certFile"],
			[entry.tls?.keyFile, "tls.keyFile"],
			[entry.bridge.tls?.caFile, "bridge.tls.caFile"],
			[entry.bridge.tls?.certFile, "bridge.tls.certFile"],
			[entry.bridge.tls?.keyFile, "bridge.tls.keyFile"],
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
			state.geminiProxy?.release();
			state.proxy = undefined;
			state.geminiProxy = undefined;
			// The provider specs point at the released loopback listener; the
			// next session re-acquires proxies in its session-start reload.
			state.provider = undefined;
			state.gemini = undefined;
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
		if (inventory.legacyConfigPath !== undefined) dirs.add(path.dirname(inventory.legacyConfigPath));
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
		const legacyPath = this.#configPath ?? this.#env.OMP_REMOTE_CONFIG?.trim();
		if (legacyPath !== undefined && legacyPath.length > 0) dirs.add(path.dirname(legacyPath));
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
		const geminiEntry = state.entry.gemini;
		const geminiView =
			geminiEntry !== undefined && geminiEntry.enabled
				? {
						provider: geminiEntry.provider,
						endpoint: geminiEntry.baseUrl,
						...(state.gemini === undefined ? {} : { effectiveEndpoint: state.gemini.baseUrl }),
						...(state.geminiProxy === undefined ? {} : { proxy: proxyView(state.geminiProxy.handle) }),
						...(state.geminiProxyError === undefined ? {} : { proxyError: state.geminiProxyError }),
						token: tokenView(state.geminiToken ?? { source: "none", set: false }),
						models: this.#modelsView(state.gemini),
						...(state.geminiError === undefined
							? {}
							: { error: sanitizeRelayText(state.geminiError, 500) }),
					}
				: undefined;

		const view: RemoteStatusView = {
			id: state.id,
			source: state.source,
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
		if (geminiView !== undefined) view.gemini = geminiView;
		if (state.staleError !== undefined) view.staleError = sanitizeRelayText(state.staleError, 500);
		if (state.permissionWarnings !== undefined && state.permissionWarnings.length > 0) {
			view.permissionWarnings = state.permissionWarnings;
		}
		return view;
	}

	#modelsView(spec: ProviderSpec | undefined): RuntimeModelsView {
		if (spec === undefined) return { discovery: false, static: 0, cached: 0 };
		const discovery =
			spec.kind === "gemini"
				? this.#geminiDiscovery
				: spec.kind === "pi-native"
					? this.#piNativeDiscovery
					: this.#discovery;
		return {
			discovery: spec.discovery,
			static: spec.staticModels,
			cached: discovery.cached(spec.cacheKey).length,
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
