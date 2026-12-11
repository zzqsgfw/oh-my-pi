/**
 * Multi-remote inventory for the remote-models client extension.
 *
 * One JSON file per remote lives under `<remote-home>/remotes/<id>.json`; the
 * extension scans that directory instead of asking users to maintain an array.
 * `OMP_REMOTE_HOME` overrides the remote home; otherwise it is derived from
 * the parent of `PI_CODING_AGENT_DIR` (agent dir `~/.omp/agent` ⇒ `~/.omp`)
 * and finally from `$HOME/.omp/remote-models`. When no `remotes/*.json` file
 * exists, the legacy single-file `OMP_REMOTE_CONFIG` is loaded as one entry so
 * existing single-gateway setups keep working.
 *
 * Everything here is local: files are mode 600 and written atomically (temp
 * file + rename) so a watcher never observes a half-written entry. Token
 * values never live in the JSON — `tokenEnv` names an environment variable and
 * `tokenFile` points at a local file; `readTokenFile` is the only reader.
 *
 * Provider names are user-defined namespaces (`<provider>/<model-id>`); they
 * must be unique across every remote and must not shadow a built-in provider
 * unless the caller explicitly passes `forceProvider` (the `--force-provider`
 * CLI flag). Gemini defaults to `<provider>-gemini`, and its native `/v1beta`
 * base URL is normalized like the legacy config parser does.
 *
 * SSH data (`ssh.alias/host/user/port`) is used only by connect/login and is
 * never part of a model endpoint or the base URL.
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import type { ProviderModelConfig } from "@oh-my-pi/pi-coding-agent";
import {
	assertBaseUrlTransport,
	isLoopbackHostname,
	isRecord,
	loadRemoteConfig,
	normalizeBaseUrl,
	normalizeGeminiBaseUrl,
	type RemoteConfig,
	type RemoteTlsConfig,
} from "./config";
import { normalizeModelEntry } from "./discovery";

/** File mode for one remote JSON entry. */
export const REMOTE_FILE_MODE = 0o600;
/** Directory mode for the remote home and `remotes/`. */
export const REMOTE_DIR_MODE = 0o700;

/** `remote.id` doubles as the file stem, so it is restricted to path-safe characters. */
const REMOTE_ID = /^[A-Za-z0-9._-]{1,128}$/;
const PROVIDER_NAME = /^[A-Za-z0-9._-]+$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;

/**
 * Provider ids OMP registers itself. Reusing one would shadow or be shadowed
 * by the built-in provider, so inventory rejects these unless the caller
 * passes `forceProvider` explicitly. Lowercased; the check is
 * case-insensitive.
 */
export const BUILTIN_PROVIDER_NAMES: ReadonlySet<string> = new Set([
	"amazon-bedrock",
	"anthropic",
	"azure",
	"cerebras",
	"cloudflare-ai-gateway",
	"cloudflare-workers-ai",
	"cursor",
	"deepinfra",
	"deepseek",
	"fireworks",
	"github-copilot",
	"google",
	"google-vertex",
	"groq",
	"huggingface",
	"koboldcpp",
	"litellm",
	"llama.cpp",
	"lm-studio",
	"lmdeploy",
	"local",
	"localai",
	"mistral",
	"mistral.rs",
	"mlx-lm",
	"moonshot",
	"novita",
	"nvidia",
	"ollama",
	"ollama-cloud",
	"openai",
	"openai-codex",
	"openai-codex-device",
	"openrouter",
	"perplexity",
	"sglang",
	"tabbyapi",
	"tensorrt-llm",
	"together",
	"venice",
	"vercel-ai-gateway",
	"vllm",
	"xai",
	"xinference",
	"zai",
	"zhipu-coding-plan",
]);

/** One optional native Gemini provider served by the same relay. */
export interface RemoteGeminiEntry {
	enabled: boolean;
	/** Defaults to `<provider>-gemini`. */
	provider: string;
	/** Normalized `<origin>[/path]/v1beta`. */
	baseUrl: string;
	tokenEnv?: string;
	tokenFile?: string;
	/** Optional static roster; live discovery may extend it at runtime. */
	models?: ProviderModelConfig[];
}

/** Bridge TLS files plus the development-only certificate check toggle. */
export interface RemoteBridgeTls extends RemoteTlsConfig {
	rejectUnauthorized?: boolean;
}

/**
 * Per-remote bridge section. Only transport fields are validated here;
 * policy fields (allowlist, cwdRoot, safePath, timeouts, ...) are preserved
 * verbatim for the runtime, which decides how permissive it wants to be.
 */
export interface RemoteBridgeEntry {
	/** Auto-connect on session start. Defaults to true (always-on bridge). */
	enabled: boolean;
	url?: string;
	tokenEnv?: string;
	tokenFile?: string;
	/** Inherited from the top-level `tls` files when omitted. */
	tls?: RemoteBridgeTls;
	[key: string]: unknown;
}

/** SSH connection data for `connect`/`login`; never used for model traffic. */
export interface RemoteSshEntry {
	alias?: string;
	host?: string;
	user?: string;
	port?: number;
}

/** One remote in the inventory, as stored in `remotes/<id>.json`. */
export interface RemoteEntry {
	id: string;
	provider: string;
	baseUrl: string;
	tokenEnv?: string;
	tokenFile?: string;
	tls?: RemoteTlsConfig;
	gemini?: RemoteGeminiEntry;
	bridge: RemoteBridgeEntry;
	ssh?: RemoteSshEntry;
}

export class RemoteInventoryError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "RemoteInventoryError";
	}
}

export interface ParseRemoteEntryOptions {
	/** Allow a provider name that collides with a built-in provider. */
	forceProvider?: boolean;
	/** Home directory used to expand a leading `~/` in file paths. */
	homeDir?: string;
}

export interface LoadAllRemotesOptions {
	env?: Record<string, string | undefined>;
	/** Explicit remote home (tests/embedders); defaults to {@link remoteHome}. */
	home?: string;
	/** Legacy single config; defaults to `env.OMP_REMOTE_CONFIG`. */
	configPath?: string;
	forceProvider?: boolean;
}

export interface RemoteLoadIssue {
	/** File (or directory) the issue belongs to. */
	file: string;
	error: string;
	/**
	 * `warning` for an optional section that was ignored (for example a broken
	 * legacy gemini/bridge block); the rest of the remote still applies.
	 * Omitted means `error`.
	 */
	severity?: "error" | "warning";
}

/** Result of scanning the inventory. Never throws for per-file problems. */
export interface RemoteInventory {
	home: string;
	dir: string;
	entries: RemoteEntry[];
	issues: RemoteLoadIssue[];
	/** True when the entries came from the legacy `OMP_REMOTE_CONFIG` file. */
	legacy: boolean;
	legacyConfigPath?: string;
	/** Set when remotes/*.json exists and the legacy config is being ignored. */
	legacyIgnoredPath?: string;
	/** True when every discovered file parsed and cross-file checks passed. */
	ok: boolean;
}

export interface RemoteFileOptions {
	env?: Record<string, string | undefined>;
	home?: string;
}

export interface WriteRemoteEntryOptions extends RemoteFileOptions {
	forceProvider?: boolean;
}

export interface LegacyEntryOptions {
	/** Entry id; defaults to the legacy provider name. */
	id?: string;
	forceProvider?: boolean;
	homeDir?: string;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** Home directory used for `~/` expansion and the default remote home. */
function homeFromEnv(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home && home.length > 0 ? home : os.homedir();
}

function expandHomePath(value: string, home: string): string {
	if (value === "~") return home;
	if (value.startsWith("~/")) return path.join(home, value.slice(2));
	return value;
}

/** Expand `~/`, require an absolute path and normalize it. */
function resolveUserPath(value: string, label: string, home: string): string {
	const expanded = expandHomePath(value, home);
	if (!path.isAbsolute(expanded)) throw new RemoteInventoryError(`${label} must be an absolute path`);
	return path.normalize(expanded);
}

/**
 * Remote home: `OMP_REMOTE_HOME` wins; otherwise the parent of
 * `PI_CODING_AGENT_DIR` plus `remote-models`; otherwise
 * `$HOME/.omp/remote-models`.
 */
export function remoteHome(env: Record<string, string | undefined> = process.env): string {
	const home = homeFromEnv(env);
	const override = env.OMP_REMOTE_HOME?.trim();
	if (override) return resolveUserPath(override, "OMP_REMOTE_HOME", home);

	const agentDir = env.PI_CODING_AGENT_DIR?.trim();
	if (agentDir) {
		const expanded = expandHomePath(agentDir, home);
		const absolute = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(expanded);
		return path.join(path.dirname(absolute), "remote-models");
	}

	return path.join(home, ".omp", "remote-models");
}

/** `<remoteHome>/remotes`, where one `*.json` file per remote lives. */
export function remotesDir(env: Record<string, string | undefined> = process.env): string {
	return path.join(remoteHome(env), "remotes");
}

function resolveRemoteHome(options: RemoteFileOptions): string {
	if (options.home !== undefined) {
		return resolveUserPath(options.home, "remote home", homeFromEnv(options.env ?? process.env));
	}
	return remoteHome(options.env ?? process.env);
}

function resolveRemotesDir(options: RemoteFileOptions): string {
	return path.join(resolveRemoteHome(options), "remotes");
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function isBuiltinProviderName(name: string): boolean {
	return BUILTIN_PROVIDER_NAMES.has(name.trim().toLowerCase());
}

function assertRemoteId(id: string): void {
	if (!REMOTE_ID.test(id) || id === "." || id === "..") {
		throw new RemoteInventoryError("id must match [A-Za-z0-9._-]+ and be path-safe");
	}
}

function assertProviderName(provider: string, label: string, forceProvider: boolean): void {
	if (!PROVIDER_NAME.test(provider)) {
		throw new RemoteInventoryError(`${label} must match [A-Za-z0-9._-]+`);
	}
	if (!forceProvider && isBuiltinProviderName(provider)) {
		throw new RemoteInventoryError(
			`${label} "${provider}" is a built-in provider name; set forceProvider to override`,
		);
	}
}

function requireString(record: Record<string, unknown>, key: string, label = key): string {
	const value = record[key];
	if (typeof value !== "string" || value.trim().length === 0) {
		throw new RemoteInventoryError(`${label} must be a non-empty string`);
	}
	return value.trim();
}

function optionalString(record: Record<string, unknown>, key: string, label = key): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.trim().length === 0) {
		throw new RemoteInventoryError(`${label} must be a non-empty string`);
	}
	return value.trim();
}

function optionalBool(record: Record<string, unknown>, key: string, fallback: boolean, label = key): boolean {
	const value = record[key];
	if (value === undefined) return fallback;
	if (typeof value !== "boolean") throw new RemoteInventoryError(`${label} must be a boolean`);
	return value;
}

/** Parse the `tokenEnv` / `tokenFile` pair; both at once is ambiguous. */
function parseTokenSource(
	record: Record<string, unknown>,
	prefix: string,
	home: string,
): { tokenEnv?: string; tokenFile?: string } {
	const tokenEnv = optionalString(record, "tokenEnv", `${prefix}tokenEnv`);
	if (tokenEnv !== undefined && !ENV_NAME.test(tokenEnv)) {
		throw new RemoteInventoryError(`${prefix}tokenEnv must be an environment variable name`);
	}

	const rawFile = optionalString(record, "tokenFile", `${prefix}tokenFile`);
	const tokenFile = rawFile === undefined ? undefined : resolveUserPath(rawFile, `${prefix}tokenFile`, home);

	if (tokenEnv !== undefined && tokenFile !== undefined) {
		throw new RemoteInventoryError(`${prefix}tokenEnv and ${prefix}tokenFile cannot both be set`);
	}
	return tokenEnv === undefined && tokenFile === undefined ? {} : { tokenEnv, tokenFile };
}

interface TlsFallbackContext {
	home: string;
	fallback?: RemoteTlsConfig;
}

/**
 * Parse one `tls` object. certFile/keyFile stay paired, every path must be
 * absolute (a leading `~/` is expanded first), and an omitted bridge `tls`
 * can inherit the top-level device files. `scope` is `""` for the top-level
 * object and `"bridge."` for the bridge section.
 */
function parseTlsValue(raw: unknown, scope: string, context: TlsFallbackContext): RemoteTlsConfig | undefined {
	if (raw === undefined && context.fallback === undefined) return undefined;
	if (raw !== undefined && !isRecord(raw)) {
		throw new RemoteInventoryError(`${scope}tls must be a JSON object`);
	}

	const tlsPrefix = `${scope}tls.`;
	const record = raw === undefined ? {} : (raw as Record<string, unknown>);
	const readPath = (key: string): string | undefined => {
		const value = optionalString(record, key, `${tlsPrefix}${key}`);
		return value === undefined ? undefined : resolveUserPath(value, `${tlsPrefix}${key}`, context.home);
	};

	const caFile = readPath("caFile") ?? context.fallback?.caFile;
	const certFile = readPath("certFile") ?? context.fallback?.certFile;
	const keyFile = readPath("keyFile") ?? context.fallback?.keyFile;
	if ((certFile === undefined) !== (keyFile === undefined)) {
		throw new RemoteInventoryError(`${tlsPrefix}certFile and ${tlsPrefix}keyFile must be provided together`);
	}

	if (raw === undefined && caFile === undefined && certFile === undefined && keyFile === undefined) return undefined;

	// Always return a fresh object: callers may attach bridge-only fields.
	const tls: RemoteTlsConfig = {};
	if (caFile !== undefined) tls.caFile = caFile;
	if (certFile !== undefined) tls.certFile = certFile;
	if (keyFile !== undefined) tls.keyFile = keyFile;
	return tls;
}

/** Normalize a ws/wss bridge URL: no credentials, query, fragment or trailing slash. */
function normalizeWsUrl(raw: string, label: string): string {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new RemoteInventoryError(`${label} is not an absolute URL`);
	}
	if (url.protocol !== "wss:" && url.protocol !== "ws:") {
		throw new RemoteInventoryError(`${label} must use wss or ws`);
	}
	if (url.username || url.password) throw new RemoteInventoryError(`${label} must not embed credentials`);
	if (url.search || url.hash) throw new RemoteInventoryError(`${label} must not carry a query or fragment`);
	return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, "")}`;
}

/** Transport floor for the bridge socket: wss, or loopback ws with an explicit opt-in. */
function assertBridgeTransport(url: string, tls: RemoteTlsConfig | undefined, allowInsecureWs: boolean): void {
	const parsed = new URL(url);
	if (tlsConfigured(tls) && parsed.protocol !== "wss:") {
		throw new RemoteInventoryError("bridge.url must use wss when bridge.tls files are configured");
	}
	if (parsed.protocol === "ws:") {
		if (!allowInsecureWs) {
			throw new RemoteInventoryError("bridge.url must use wss (ws requires allowInsecureWs: true)");
		}
		if (!isLoopbackHostname(parsed.hostname)) {
			throw new RemoteInventoryError("allowInsecureWs is only allowed for a loopback host");
		}
	}
}

function tlsConfigured(tls: RemoteTlsConfig | undefined): boolean {
	return tls !== undefined && (tls.caFile !== undefined || tls.certFile !== undefined || tls.keyFile !== undefined);
}

function parseModelArray(raw: unknown, label: string): ProviderModelConfig[] {
	if (!Array.isArray(raw)) throw new RemoteInventoryError(`${label} must be an array`);
	const models: ProviderModelConfig[] = [];
	for (let index = 0; index < raw.length; index++) {
		const model = normalizeModelEntry(raw[index]);
		if (!model) throw new RemoteInventoryError(`${label}[${index}] must be an object with a non-empty string id`);
		models.push(model);
	}
	return models;
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/**
 * Parse and validate one raw entry object. Throws {@link RemoteInventoryError}
 * on invalid input. Cross-file checks (id/provider uniqueness) happen in
 * {@link loadAllRemotes}.
 */
export function parseRemoteEntry(raw: unknown, options: ParseRemoteEntryOptions = {}): RemoteEntry {
	if (!isRecord(raw)) throw new RemoteInventoryError("remote entry must be a JSON object");
	const home = options.homeDir ?? os.homedir();
	const forceProvider = options.forceProvider === true;

	const id = requireString(raw, "id");
	assertRemoteId(id);

	const provider = raw.provider === undefined ? id : requireString(raw, "provider");
	assertProviderName(provider, "provider", forceProvider);

	const baseUrl = normalizeBaseUrl(requireString(raw, "baseUrl", "baseUrl"));

	const tls = parseTlsValue(raw.tls, "", { home });
	assertBaseUrlTransport(baseUrl, tls);

	const tokens = parseTokenSource(raw, "", home);
	const gemini = parseGeminiEntry(raw.gemini, {
		parentProvider: provider,
		parentTls: tls,
		home,
		forceProvider,
	});
	const bridge = parseBridgeEntry(raw.bridge, { home, fallbackTls: tls });
	const ssh = parseSshEntry(raw.ssh);

	const entry: RemoteEntry = { id, provider, baseUrl, bridge };
	if (tokens.tokenEnv !== undefined) entry.tokenEnv = tokens.tokenEnv;
	if (tokens.tokenFile !== undefined) entry.tokenFile = tokens.tokenFile;
	if (tls !== undefined) entry.tls = tls;
	if (gemini !== undefined) entry.gemini = gemini;
	if (ssh !== undefined) entry.ssh = ssh;
	return entry;
}

interface GeminiContext {
	parentProvider: string;
	parentTls?: RemoteTlsConfig;
	home: string;
	forceProvider: boolean;
}

function parseGeminiEntry(raw: unknown, context: GeminiContext): RemoteGeminiEntry | undefined {
	if (raw === undefined) return undefined;
	if (!isRecord(raw)) throw new RemoteInventoryError("gemini must be a JSON object");

	const enabled = optionalBool(raw, "enabled", false, "gemini.enabled");
	const hasSettings = ["baseUrl", "provider", "tokenEnv", "tokenFile", "models"].some(key => raw[key] !== undefined);
	if (!hasSettings) {
		// A bare `{ "enabled": false }` marker is a clean disabled state.
		if (enabled) throw new RemoteInventoryError("gemini.enabled is true but gemini.baseUrl is missing");
		return undefined;
	}

	const baseUrl = normalizeGeminiBaseUrl(requireString(raw, "baseUrl", "gemini.baseUrl"));
	assertBaseUrlTransport(baseUrl, context.parentTls, "gemini.baseUrl");

	let provider = `${context.parentProvider}-gemini`;
	if (raw.provider !== undefined) provider = requireString(raw, "provider", "gemini.provider");
	assertProviderName(provider, "gemini.provider", context.forceProvider);
	if (provider.toLowerCase() === context.parentProvider.toLowerCase()) {
		throw new RemoteInventoryError("gemini.provider must differ from provider");
	}

	const tokens = parseTokenSource(raw, "gemini.", context.home);
	const models = raw.models === undefined ? undefined : parseModelArray(raw.models, "gemini.models");

	const entry: RemoteGeminiEntry = { enabled, provider, baseUrl };
	if (tokens.tokenEnv !== undefined) entry.tokenEnv = tokens.tokenEnv;
	if (tokens.tokenFile !== undefined) entry.tokenFile = tokens.tokenFile;
	if (models !== undefined) entry.models = models;
	return entry;
}

interface BridgeContext {
	home: string;
	fallbackTls?: RemoteTlsConfig;
}

function parseBridgeEntry(raw: unknown, context: BridgeContext): RemoteBridgeEntry {
	// The bridge is always-on by design; a remote without a bridge section
	// still carries `enabled: true` so the runtime can decide what to do.
	if (raw === undefined) return { enabled: true };
	if (!isRecord(raw)) throw new RemoteInventoryError("bridge must be a JSON object");

	const enabled = optionalBool(raw, "enabled", true, "bridge.enabled");
	const allowInsecureWs = optionalBool(raw, "allowInsecureWs", false, "bridge.allowInsecureWs");
	const bridgeConfigured = raw.url !== undefined || raw.tokenEnv !== undefined || raw.tokenFile !== undefined;
	const tls = parseTlsValue(raw.tls, "bridge.", {
		home: context.home,
		fallback: bridgeConfigured ? context.fallbackTls : undefined,
	});
	if (tls !== undefined && isRecord(raw.tls) && raw.tls.rejectUnauthorized !== undefined) {
		if (typeof raw.tls.rejectUnauthorized !== "boolean") {
			throw new RemoteInventoryError("bridge.tls.rejectUnauthorized must be a boolean");
		}
		(tls as RemoteBridgeTls).rejectUnauthorized = raw.tls.rejectUnauthorized;
	}

	const tokens = parseTokenSource(raw, "bridge.", context.home);

	let url: string | undefined;
	if (raw.url !== undefined) {
		url = normalizeWsUrl(requireString(raw, "url", "bridge.url"), "bridge.url");
		assertBridgeTransport(url, tls, allowInsecureWs);
	}

	const entry: RemoteBridgeEntry = { enabled };
	if (url !== undefined) entry.url = url;
	if (tokens.tokenEnv !== undefined) entry.tokenEnv = tokens.tokenEnv;
	if (tokens.tokenFile !== undefined) entry.tokenFile = tokens.tokenFile;
	if (tls !== undefined) entry.tls = tls;
	if (allowInsecureWs) entry.allowInsecureWs = true;

	// Keep policy and forward-compatible fields (allowlist, cwdRoot, safePath,
	// timeouts, auditLog, ...) untouched; the runtime parses them later.
	for (const key of Object.keys(raw)) {
		if (key === "enabled" || key === "url" || key === "tokenEnv" || key === "tokenFile") continue;
		if (key === "tls" || key === "allowInsecureWs") continue;
		entry[key] = raw[key];
	}
	return entry;
}

function parseSshEntry(raw: unknown): RemoteSshEntry | undefined {
	if (raw === undefined) return undefined;
	if (!isRecord(raw)) throw new RemoteInventoryError("ssh must be a JSON object");

	const alias = optionalSshToken(raw, "alias");
	const host = optionalSshToken(raw, "host");
	const user = optionalSshToken(raw, "user");
	let port: number | undefined;
	if (raw.port !== undefined) {
		if (typeof raw.port !== "number" || !Number.isInteger(raw.port) || raw.port < 1 || raw.port > 65535) {
			throw new RemoteInventoryError("ssh.port must be an integer between 1 and 65535");
		}
		port = raw.port;
	}
	if (alias === undefined && host === undefined) {
		throw new RemoteInventoryError("ssh must define alias or host");
	}

	const entry: RemoteSshEntry = {};
	if (alias !== undefined) entry.alias = alias;
	if (host !== undefined) entry.host = host;
	if (user !== undefined) entry.user = user;
	if (port !== undefined) entry.port = port;
	return entry;
}

function optionalSshToken(record: Record<string, unknown>, key: string): string | undefined {
	const value = optionalString(record, key, `ssh.${key}`);
	if (value === undefined) return undefined;
	if (CONTROL_CHARS.test(value) || /\s/.test(value)) {
		throw new RemoteInventoryError(`ssh.${key} must not contain whitespace or control characters`);
	}
	if (value.startsWith("-")) throw new RemoteInventoryError(`ssh.${key} must not start with "-"`);
	return value;
}

// ---------------------------------------------------------------------------
// Inventory loading
// ---------------------------------------------------------------------------

/** Read and validate one `remotes/*.json` file. */
export async function readRemoteEntry(filePath: string, options: ParseRemoteEntryOptions = {}): Promise<RemoteEntry> {
	const name = path.basename(filePath);
	let text: string;
	try {
		text = await fs.readFile(filePath, "utf8");
	} catch {
		throw new RemoteInventoryError(`cannot read remote file ${name}`);
	}
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch {
		throw new RemoteInventoryError(`remote file ${name} is not valid JSON`);
	}
	try {
		return parseRemoteEntry(raw, options);
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		throw new RemoteInventoryError(`${name}: ${message}`);
	}
}

async function listRemoteFiles(dir: string): Promise<{ files: string[]; readable: boolean }> {
	let dirents;
	try {
		dirents = await fs.readdir(dir, { withFileTypes: true });
	} catch (error) {
		const code = (error as { code?: string }).code;
		if (code === "ENOENT" || code === "ENOTDIR") return { files: [], readable: true };
		return { files: [], readable: false };
	}
	const files = dirents
		.filter(dirent => dirent.isFile() && dirent.name.endsWith(".json"))
		.map(dirent => dirent.name)
		.sort();
	return { files: files.map(name => path.join(dir, name)), readable: true };
}

/**
 * Scan `remotes/*.json` (or fall back to the legacy `OMP_REMOTE_CONFIG` when
 * no remote file exists). Per-file parse failures and cross-file duplicate
 * ids/providers become `issues`; the first definition wins and `ok` is false,
 * leaving the caller free to reject the whole batch (watcher rollback).
 */
export async function loadAllRemotes(options: LoadAllRemotesOptions = {}): Promise<RemoteInventory> {
	const env = options.env ?? process.env;
	const home = resolveRemoteHome({ env, home: options.home });
	const dir = path.join(home, "remotes");
	const issues: RemoteLoadIssue[] = [];
	const entries: RemoteEntry[] = [];
	const legacyConfigPath = options.configPath?.trim() || env.OMP_REMOTE_CONFIG?.trim();
	const ignored = legacyConfigPath === undefined ? {} : { legacyIgnoredPath: legacyConfigPath };

	const listing = await listRemoteFiles(dir);
	if (!listing.readable) {
		issues.push({ file: dir, error: "cannot read remotes directory" });
		return { home, dir, entries, issues, legacy: false, ok: false };
	}

	if (listing.files.length === 0) {
		if (!legacyConfigPath) return { home, dir, entries, issues, legacy: false, ok: true };
		try {
			const config = await loadRemoteConfig(legacyConfigPath);
			const legacy = legacyEntryFromConfig(config, {
				forceProvider: options.forceProvider,
				homeDir: homeFromEnv(env),
			});
			entries.push(legacy.entry);
			// A broken optional gemini/bridge section is a warning: the main
			// OpenAI provider still registers and the issue stays visible.
			for (const error of legacy.issues) {
				issues.push({ file: legacyConfigPath, error, severity: "warning" });
			}
			return {
				home,
				dir,
				entries,
				issues,
				legacy: true,
				legacyConfigPath,
				ok: true,
			};
		} catch (error) {
			issues.push({ file: legacyConfigPath, error: errorMessage(error) });
			return {
				home,
				dir,
				entries,
				issues,
				legacy: true,
				legacyConfigPath,
				ok: false,
			};
		}
	}

	const seenIds = new Map<string, string>();
	const seenProviders = new Map<string, string>();
	for (const file of listing.files) {
		const source = path.basename(file);
		let entry: RemoteEntry;
		try {
			entry = await readRemoteEntry(file, {
				forceProvider: options.forceProvider,
				homeDir: homeFromEnv(env),
			});
		} catch (error) {
			issues.push({ file, error: errorMessage(error) });
			continue;
		}

		const idKey = entry.id.toLowerCase();
		const idOwner = seenIds.get(idKey);
		if (idOwner !== undefined) {
			issues.push({ file, error: `duplicate id "${entry.id}" (also defined by ${idOwner})` });
			continue;
		}

		const providers = entry.gemini === undefined ? [entry.provider] : [entry.provider, entry.gemini.provider];
		const duplicate = providers.find(provider => seenProviders.has(provider.toLowerCase()));
		if (duplicate !== undefined) {
			issues.push({
				file,
				error: `duplicate provider "${duplicate}" (also defined by ${seenProviders.get(duplicate.toLowerCase())})`,
			});
			continue;
		}

		seenIds.set(idKey, source);
		for (const provider of providers) seenProviders.set(provider.toLowerCase(), source);
		entries.push(entry);
	}

	return {
		home,
		dir,
		entries,
		issues,
		legacy: false,
		...ignored,
		ok: !issues.some(issue => issue.severity !== "warning"),
	};
}

/**
 * Convert one legacy `OMP_REMOTE_CONFIG` config into a {@link RemoteEntry}.
 * An absent bridge section stays off (nothing to connect); a configured
 * section follows the same default-on rule as inventory entries and opts out
 * with an explicit `bridge.enabled: false`.
 */
export interface LegacyEntryResult {
	entry: RemoteEntry;
	/** Warnings for optional sections that were ignored (not fatal). */
	issues: string[];
}

/**
 * Convert one legacy `OMP_REMOTE_CONFIG` config into a {@link RemoteEntry}.
 * An absent bridge section stays off (nothing to connect); a configured
 * section follows the same default-on rule as inventory entries and opts out
 * with an explicit `bridge.enabled: false`.
 *
 * A malformed optional gemini/bridge section is downgraded to a warning: the
 * main OpenAI provider is still registered (with that optional face omitted)
 * instead of failing the whole legacy batch.
 */
export function legacyEntryFromConfig(config: RemoteConfig, options: LegacyEntryOptions = {}): LegacyEntryResult {
	const issues: string[] = [];
	const gemini = config.gemini;
	let geminiRaw: Record<string, unknown> | undefined;
	if (gemini.present) {
		if (gemini.error) {
			issues.push(gemini.error.startsWith("gemini") ? gemini.error : `gemini: ${gemini.error}`);
		} else if (gemini.config) {
			geminiRaw = {
				enabled: gemini.enabled,
				provider: gemini.config.provider,
				baseUrl: gemini.config.baseUrl,
				tokenEnv: gemini.config.tokenEnv,
				models: gemini.config.models,
			};
		} else if (gemini.enabled) {
			issues.push("gemini: gemini.enabled is true but gemini.baseUrl is missing");
		}
	}

	let bridgeRaw: Record<string, unknown> = { enabled: false };
	if (config.bridge.present) {
		if (config.bridge.error) {
			issues.push(
				config.bridge.error.startsWith("bridge") ? config.bridge.error : `bridge: ${config.bridge.error}`,
			);
		} else if (config.bridge.config) {
			bridgeRaw = { ...config.bridge.config };
		} else {
			bridgeRaw = { enabled: config.bridge.enabled };
		}
	}

	const entry = parseRemoteEntry(
		{
			id: options.id ?? config.provider,
			provider: config.provider,
			baseUrl: config.baseUrl,
			tokenEnv: config.tokenEnv,
			...(config.tls === undefined ? {} : { tls: config.tls }),
			...(geminiRaw === undefined ? {} : { gemini: geminiRaw }),
			bridge: bridgeRaw,
		},
		{ forceProvider: options.forceProvider, homeDir: options.homeDir },
	);
	return { entry, issues };
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/**
 * Validate `entry` and write it atomically to `<remotes>/<id>.json` (mode
 * 600). The temp file lives in the same directory so rename is atomic.
 * Returns the final file path.
 */
export async function writeRemoteEntryAtomic(
	entry: RemoteEntry,
	options: WriteRemoteEntryOptions = {},
): Promise<string> {
	const env = options.env ?? process.env;
	const normalized = parseRemoteEntry(entry, {
		forceProvider: options.forceProvider,
		homeDir: homeFromEnv(env),
	});
	const dir = resolveRemotesDir({ env, home: options.home });
	const file = path.join(dir, `${normalized.id}.json`);
	const data = `${JSON.stringify(normalized, null, 2)}\n`;
	const temp = path.join(dir, `.${normalized.id}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);

	try {
		await fs.mkdir(dir, { recursive: true, mode: REMOTE_DIR_MODE });
		await fs.writeFile(temp, data, { encoding: "utf8", mode: REMOTE_FILE_MODE, flag: "wx" });
		// writeFile mode is filtered by umask; chmod pins the 600 contract.
		await fs.chmod(temp, REMOTE_FILE_MODE);
		await fs.rename(temp, file);
		return file;
	} catch (error) {
		await fs.rm(temp, { force: true }).catch(() => {});
		throw new RemoteInventoryError(`cannot write remote ${normalized.id}: ${errorMessage(error)}`);
	}
}

/** Delete `<remotes>/<id>.json`. Returns false when it did not exist. */
export async function removeRemoteEntry(id: string, options: RemoteFileOptions = {}): Promise<boolean> {
	assertRemoteId(id);
	const file = path.join(resolveRemotesDir(options), `${id}.json`);
	try {
		await fs.unlink(file);
		return true;
	} catch (error) {
		if ((error as { code?: string }).code === "ENOENT") return false;
		throw new RemoteInventoryError(`cannot remove remote ${id}: ${errorMessage(error)}`);
	}
}

/**
 * Read a token file and return its trimmed contents. Rejects an empty file
 * or one containing control characters (a multi-line file is a mistake, not
 * a token). The value is never logged.
 */
export async function readTokenFile(filePath: string, options: { homeDir?: string } = {}): Promise<string> {
	const resolved = resolveUserPath(filePath, "tokenFile", options.homeDir ?? os.homedir());
	let text: string;
	try {
		text = await fs.readFile(resolved, "utf8");
	} catch {
		throw new RemoteInventoryError(`cannot read tokenFile ${path.basename(resolved)}`);
	}
	const token = text.trim();
	if (token.length === 0) throw new RemoteInventoryError("tokenFile is empty");
	if (CONTROL_CHARS.test(token)) throw new RemoteInventoryError("tokenFile contains control characters");
	return token;
}

// ---------------------------------------------------------------------------
// Watcher hash
// ---------------------------------------------------------------------------

/**
 * Stable sha256 of an inventory snapshot, independent of file order. Used by
 * the file watcher to skip unchanged batches. Token file *contents* are not
 * hashed (they are rotated separately); this covers the declarative entry.
 */
export function configHash(entries: readonly RemoteEntry[]): string {
	const canonical = [...entries].sort((a, b) => a.id.localeCompare(b.id)).map(entry => canonicalize(entry));
	return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function canonicalize(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(item => canonicalize(item));
	if (isRecord(value)) {
		const sorted: Record<string, unknown> = {};
		for (const key of Object.keys(value).sort()) sorted[key] = canonicalize(value[key]);
		return sorted;
	}
	return value;
}
