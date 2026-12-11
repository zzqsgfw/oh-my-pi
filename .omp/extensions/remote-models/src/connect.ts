/**
 * Connect/onboard a remote-models relay from the client side.
 *
 * Two target shapes are supported:
 *
 * - `https://host` — attach to an already installed relay. Nothing remote is
 *   changed; the module verifies `/healthz` and an mTLS + bearer
 *   `/v1/models` call with the supplied `certFiles`/`tokenFile`, then writes
 *   one `remotes/<id>.json` through the inventory writer.
 * - `alias` / `user@host` — install or upgrade over the system SSH client.
 *   SSH config (HostName/User/Port/IdentityFile/ProxyJump) is inherited by
 *   running `ssh`/`rsync` themselves; this module never parses
 *   `~/.ssh/config`. Host-key prompts stay inside ssh: an unknown or changed
 *   key is never auto-accepted. Password authentication is only a fallback
 *   through a controlled PTY; no password ever reaches argv, the result, or
 *   a log.
 *
 * The install pipeline mirrors docs/custom/uk-relay.md §5:
 *
 *   ssh (OS/arch/sudo checks) → upload (compressed rsync of the binaries +
 *   profile templates, sha256; an installed binary whose hash already
 *   matches is reused instead of uploaded) → certs (local offline CA,
 *   remote server CSR, client cert,
 *   bearer token) → install (sudo/systemd, drop-in env file) → health
 *   (`/healthz` + mTLS `/v1/models`) → local (inventory write).
 *
 * Upgrades reuse the local CA and bearer token, preserve the existing
 * entry's bridge/Gemini/ssh sections, and converge the same files. A failure
 * after mutation rolls the remote files back from a staging backup and
 * restores every local file this run touched; the inventory entry is only
 * written after health passes.
 *
 * Everything is injectable for tests: `runner` (spawn/exec seam), `fetchImpl`
 * (no real network), remote home, dist binary and template paths. Tests use
 * fake hosts, fake credentials and a fake fetch; no relay is contacted.
 *
 * Known gaps are deliberate and reported in {@link ConnectResult.warnings}:
 * a first install cannot invent upstream/model settings, so it requires
 * `serverConfigFile` (upgrades reuse the existing remote config); the remote
 * host must be Linux x86_64 with openssl, systemd and passwordless sudo; the
 * optional tools broker and fail2ban profile are not installed; a new entry's
 * tool bridge stays disabled and a Gemini provider section must be added by
 * hand; pre-provisioned PKI is attach-only; the public
 * HTTPS host defaults to the `ssh -G` HostName (pass `publicHost` when SSH and
 * the public endpoint use different names).
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs/promises";
import { createConnection, isIP } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { inspectSecretFile } from "./file-permissions";
import {
	loadAllRemotes,
	parseRemoteEntry,
	readRemoteEntry,
	readTokenFile,
	remoteHome,
	writeRemoteEntryAtomic,
	type RemoteEntry,
	type RemoteSshEntry,
} from "./inventory";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Local ssh client; inherits `~/.ssh/config` because it is the real ssh. */
export const DEFAULT_SSH_PATH = "ssh";
/** Local rsync client; dials through the same system ssh. */
export const DEFAULT_RSYNC_PATH = "rsync";
/** util-linux `script(1)`, used only to give ssh a controlled PTY for passwords. */
export const DEFAULT_SCRIPT_PATH = "script";
/** Local openssl used for the CA and (offline) certificate signing. */
export const DEFAULT_OPENSSL_PATH = "openssl";

/** Installed server binary path (uk-forward profile convention). */
export const DEFAULT_REMOTE_BINARY = "/usr/local/bin/omp-remote";
/** Server configuration; never overwritten on upgrade unless supplied again. */
export const DEFAULT_REMOTE_CONFIG = "/etc/omp-remote/config.yaml";
/** systemd unit path from the uk-forward profile. */
export const DEFAULT_REMOTE_UNIT = "/etc/systemd/system/omp-remote.service";
/** Drop-in that points the unit at the per-remote env file. */
export const DEFAULT_REMOTE_DROPIN = "/etc/systemd/system/omp-remote.service.d/omp-connect.conf";
/** Server TLS directory from the profile. */
export const DEFAULT_REMOTE_TLS_DIR = "/etc/omp-remote/tls";
/** systemd service name shared by install/rollback. */
export const REMOTE_SERVICE = "omp-remote";
/** Optional loopback auth sidecars installed on a first connect. */
export const SIDECAR_BROKER_SERVICE = "omp-sidecar-broker";
export const SIDECAR_GATEWAY_SERVICE = "omp-sidecar-gateway";
export const SIDECAR_BINARY = "/usr/local/bin/omp-remote-sidecar";
export const SIDECAR_BROKER_UNIT = `/etc/systemd/system/${SIDECAR_BROKER_SERVICE}.service`;
export const SIDECAR_GATEWAY_UNIT = `/etc/systemd/system/${SIDECAR_GATEWAY_SERVICE}.service`;
export const SIDECAR_ENV = "/etc/omp-remote/sidecar.env";
export const TOOLS_SERVICE = "omp-remote-tools";
export const TOOLS_BINARY = "/usr/local/bin/omp-remote-tools";
export const TOOLS_UNIT = `/etc/systemd/system/${TOOLS_SERVICE}.service`;
export const TOOLS_CONFIG = "/etc/omp-remote/tools.json";
export const TOOLS_ENV = "/etc/omp-remote/tools.env";

/** Mode for local secret files (token, private keys). */
const SECRET_MODE = 0o600;
/** Mode for every local certificate/CA file generated by connect (0600). */
const PUBLIC_MODE = 0o600;
/** Default per-command timeout. */
const DEFAULT_EXEC_TIMEOUT_MS = 180_000;
/**
 * Default per-file upload timeout. Compiled ~100 MB binaries over a slow
 * uplink need far more than the generic 180 s command timeout; rsync also
 * runs with SSH keepalives so a dead link fails long before this deadline.
 */
const DEFAULT_UPLOAD_TIMEOUT_MS = 20 * 60_000;
/** Default HTTP probe timeout. */
const DEFAULT_HEALTH_TIMEOUT_MS = 15_000;
/**
 * Documented fallback egress probe, used only when the relay has no gate
 * config with its own `egress.probeUrls`. Mirrors packages/gate's
 * `BOOTSTRAP_TRACE_URLS`: both endpoints answer with a Cloudflare
 * `cdn-cgi/trace` body, requested directly from the relay over the required
 * openssl client. A third-party URL is never invented per install; the
 * generated config records the endpoint that actually answered.
 */
export const DEFAULT_EGRESS_PROBE_URLS = [
	"https://chatgpt.com/cdn-cgi/trace",
	"https://1.1.1.1/cdn-cgi/trace",
] as const;
/** Cap for a probe response body (health/model list JSON). */
const MAX_PROBE_BYTES = 1_048_576;
/** Cap for stderr text embedded in an error message. */
const MAX_ERROR_DETAIL = 400;

const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const SSH_WORD = /^[A-Za-z0-9._-]+$/;
const SCHEME_PREFIX = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;
const SHELL_SAFE = /^[A-Za-z0-9_@%+=:,./-]+$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

// ---------------------------------------------------------------------------
// Errors and result types
// ---------------------------------------------------------------------------

export type ConnectErrorCode =
	| "invalid-target"
	| "existing-remote"
	| "provider-conflict"
	| "host-key"
	| "auth"
	| "ssh"
	| "unsupported-host"
	| "missing-config"
	| "upload"
	| "cert"
	| "install"
	| "health"
	| "ingress"
	| "rollback"
	| "cancelled";

/** Typed operational failure; `connectRemote` turns it into an `ok: false` result. */
export class ConnectError extends Error {
	readonly code: ConnectErrorCode;

	constructor(message: string, code: ConnectErrorCode, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ConnectError";
		this.code = code;
	}
}

export type ConnectMode = "install" | "attach";
export type ConnectStageName = "ssh" | "upload" | "certs" | "install" | "health" | "local";
export type ConnectStageStatus = "start" | "done" | "error";

/** One staged progress event. Messages never contain tokens or certificate material. */
export interface ConnectProgress {
	stage: ConnectStageName;
	status: ConnectStageStatus;
	message: string;
}

/** Local mTLS files supplied by the caller (attach; install generates its own). */
export interface ConnectCertFiles {
	caFile?: string;
	certFile?: string;
	keyFile?: string;
}

/** Callbacks used while connect runs. */
export interface ConnectCallbacks {
	/** Staged progress: ssh → upload → certs → install → health → local. */
	onProgress?: (event: ConnectProgress) => void;
	/**
	 * Password fallback. Called only after public-key authentication failed
	 * and only when the host key is already trusted by ssh. Returning
	 * `undefined` aborts the connect; the password is held in memory, sent to
	 * the controlled PTY, and never written to argv, logs or the result.
	 */
	requestPassword?: (request: { target: string; attempt: number; reason: "ssh" }) => Promise<string | undefined>;
}

/** Health summary reported by a successful connect. */
export interface ConnectHealth {
	/** `/healthz` answered with `{ ok: true }`. */
	healthz: boolean;
	/** Every upstream reported ready (a false value is a warning, not a failure). */
	ready: boolean;
	/** `/v1/models` authenticated over mTLS and returned this many models. */
	models: number;
	/** Version reported by `/healthz`, when present. */
	serverVersion?: string;
}

export interface ConnectResult {
	ok: boolean;
	mode: ConnectMode;
	remoteId: string;
	provider: string;
	baseUrl: string;
	/** Absolute path of the written `remotes/<id>.json`, when written. */
	remoteFile?: string;
	/** Full progress history, including the failing stage event. */
	stages: ConnectProgress[];
	/** True when this run produced a plan and changed nothing. */
	dryRun?: boolean;
	/** Human-readable plan for a dry run (empty otherwise). */
	plan?: string[];
	health?: ConnectHealth;
	/** A failure after mutation restored the previous local/remote state. */
	rolledBack?: boolean;
	/** Non-fatal notes (for example an unready upstream or a reported gap). */
	warnings: string[];
	error?: string;
	errorCode?: ConnectErrorCode;
}

// ---------------------------------------------------------------------------
// Runner / fetch seams
// ---------------------------------------------------------------------------

export interface ConnectExecOptions {
	/** Data written to the child's stdin. Secrets are allowed; never logged. */
	stdin?: string;
	timeoutMs?: number;
	/** Allocate a controlled PTY (password fallback only). */
	pty?: boolean;
}

export interface ConnectExecResult {
	command: string;
	exitCode: number;
	stdout: string;
	stderr: string;
}

/** Spawn/exec seam; tests inject a fake that records and answers commands. */
export interface ConnectRunner {
	exec(command: string, args: readonly string[], options?: ConnectExecOptions): Promise<ConnectExecResult>;
}

/** The `tls` extension Bun's fetch accepts for a CA-pinned/mTLS request. */
export interface ConnectTlsFetchOptions {
	ca?: unknown;
	cert?: unknown;
	key?: unknown;
}

export type ConnectFetch = (input: string, init?: RequestInit & { tls?: ConnectTlsFetchOptions }) => Promise<Response>;

/** Local TCP reachability probe used by the public-ingress preflight. */
export type ConnectTcpProbe = (input: {
	hostname: string;
	port: number;
	timeoutMs: number;
	signal?: AbortSignal;
}) => Promise<void>;

// ---------------------------------------------------------------------------
// Public options
// ---------------------------------------------------------------------------

export interface ConnectOptions {
	/** `ssh-alias` | `user@host` | `https://host` (https may include `/v1`). */
	target: string;
	/** Provider namespace; defaults to the existing remote's provider or the remote id. */
	provider?: string;
	/** Local bearer-token file (read for mTLS checks; generated on install when absent). */
	tokenFile?: string;
	/** Local CA/client certificate files (attach requires all three). */
	certFiles?: ConnectCertFiles;
	/** Allow a provider name that shadows a built-in provider. */
	forceProvider?: boolean;
	/** Cancels between stages and is forwarded to the runner/fetch. */
	signal?: AbortSignal;

	// -- Embedder/test seams -------------------------------------------------
	env?: Record<string, string | undefined>;
	/** Remote home override (`OMP_REMOTE_HOME` equivalent). */
	home?: string;
	/** Local compiled server binary; defaults to packages/remote-models/dist/omp-remote. */
	distBinary?: string;
	/** uk-forward profile directory; defaults to packages/remote-models/deploy/profiles/uk-forward. */
	templatesDir?: string;
	sshPath?: string;
	rsyncPath?: string;
	opensslPath?: string;
	scriptPath?: string;
	runner?: ConnectRunner;
	fetchImpl?: ConnectFetch;
	/** TCP probe seam; tests inject success/failure without opening sockets. */
	probeTcp?: ConnectTcpProbe;
	/** Skip the public TCP preflight (tests/embedders only). */
	skipIngressProbe?: boolean;
	timeoutMs?: number;
	healthTimeoutMs?: number;
	/**
	 * Per-file upload timeout for the rsync calls that ship the ~100 MB
	 * binaries. Defaults to 20 minutes and is deliberately separate from
	 * `timeoutMs`, which stays short for interactive ssh probes.
	 */
	uploadTimeoutMs?: number;
	/** Health poll attempts after a restart; defaults to 12. */
	healthRetries?: number;
	/** Delay between health attempts; defaults to 1000 ms. */
	healthRetryDelayMs?: number;

	// -- Install-only inputs -------------------------------------------------
	/**
	 * Filled server config.yaml. On upgrade an existing remote config is
	 * reused when this is omitted; a first install fails without it because
	 * upstream and model settings cannot be inferred.
	 */
	serverConfigFile?: string;
	/** Extra server environment values (secrets) written to the 600 env file. */
	serverEnv?: Record<string, string>;
	/** Env var name the server config uses for this device's bearer token. */
	serverTokenEnv?: string;
	/** systemd service user; defaults to the SSH login user. */
	serviceUser?: string;
	/** Public HTTPS authority for the base URL; defaults to `ssh -G`'s HostName. */
	publicHost?: string;
	/** Remote binary path; defaults to /usr/local/bin/omp-remote. */
	remoteBinary?: string;
	/** Install loopback auth-broker/auth-gateway sidecars on a first install. */
	installSidecar?: boolean;
	/** Local OMP executable used as the sidecar; defaults to process.execPath. */
	sidecarBinary?: string;
	/** Install the loopback tools broker and enable the bridge on a first install. */
	installTools?: boolean;
	/** Local omp-remote-tools binary; defaults beside distBinary. */
	toolsBinary?: string;

	// -- Egress / plan-only ---------------------------------------------------
	/**
	 * Egress gate for a generated first-install config. `monitor` (the
	 * default) reports drift without blocking; `pin` probes the relay's
	 * public egress IP and generates an enforce + failClosed allow-list,
	 * falling back to monitor with a warning when discovery fails.
	 */
	egress?: "pin" | "monitor";
	/**
	 * Plan-only connect: run the SSH/443 preflight, egress discovery and
	 * certificate/config planning, then stop before any upload, install,
	 * service change, PKI/token generation or local inventory write.
	 */
	dryRun?: boolean;
}

// ---------------------------------------------------------------------------
// Target parsing
// ---------------------------------------------------------------------------

interface AttachTarget {
	kind: "attach";
	raw: string;
	/** host[:port] as written/normalized; used for display and identity checks. */
	hostLabel: string;
	hostname: string;
	port: number;
	origin: string;
	baseUrl: string;
}

interface SshTarget {
	kind: "ssh";
	raw: string;
	/** Argument handed to ssh/rsync. Never starts with "-". */
	destination: string;
	alias?: string;
	host?: string;
	user?: string;
}

export type ConnectTarget = AttachTarget | SshTarget;

function invalidTarget(message: string): ConnectError {
	return new ConnectError(message, "invalid-target");
}

/**
 * Classify a connect target. `https://host` is the attach form; anything else
 * is an ssh destination handed verbatim to the system ssh client. SSH config
 * is never read here: an alias stays an alias.
 */
export function parseConnectTarget(rawTarget: string): ConnectTarget {
	const raw = rawTarget.trim();
	if (raw.length === 0) throw invalidTarget("connect target is required");
	if (CONTROL_CHARS.test(raw) || /\s/.test(raw)) {
		throw invalidTarget("connect target must not contain whitespace or control characters");
	}

	if (SCHEME_PREFIX.test(raw)) {
		let url: URL;
		try {
			url = new URL(raw);
		} catch {
			throw invalidTarget("attach target is not a valid URL");
		}
		if (url.protocol !== "https:") {
			throw invalidTarget("attach target must use https:// (use an ssh alias or user@host for installation)");
		}
		if (url.username.length > 0 || url.password.length > 0) {
			throw invalidTarget("attach URL must not embed credentials");
		}
		if (url.search.length > 0 || url.hash.length > 0) {
			throw invalidTarget("attach URL must not carry a query or fragment");
		}
		const pathname = url.pathname.replace(/\/+$/, "");
		if (pathname !== "" && pathname !== "/v1") {
			throw invalidTarget("attach URL must be an origin, optionally with a /v1 suffix");
		}
		if (url.hostname.length === 0) throw invalidTarget("attach URL has no hostname");
		const port = url.port === "" ? 443 : Number(url.port);
		return {
			kind: "attach",
			raw,
			hostLabel: url.host.toLowerCase(),
			hostname: url.hostname.toLowerCase(),
			port,
			origin: url.origin,
			baseUrl: url.origin,
		};
	}

	if (raw.startsWith("-")) throw invalidTarget('ssh target must not start with "-"');
	const at = raw.indexOf("@");
	if (at === -1) {
		if (!SSH_WORD.test(raw)) {
			throw invalidTarget('ssh target must be an alias or user@host using letters, digits, ".", "_" or "-"');
		}
		return { kind: "ssh", raw, destination: raw, alias: raw };
	}
	const user = raw.slice(0, at);
	const host = raw.slice(at + 1);
	if (
		user.length === 0 ||
		host.length === 0 ||
		user.includes("@") ||
		!SSH_WORD.test(user) ||
		!SSH_WORD.test(host) ||
		host.startsWith("-")
	) {
		throw invalidTarget("ssh target must look like user@host");
	}
	return { kind: "ssh", raw, destination: raw, host, user };
}

/** Derive a path-safe inventory id from a host/alias/provider seed. */
export function sanitizeRemoteId(seed: string): string {
	let id = seed
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-")
		.replace(/^[.-]+|[.-]+$/g, "");
	if (id.length > 128) id = id.slice(0, 128).replace(/[.-]+$/g, "");
	if (id.length === 0 || id === "." || id === "..") {
		throw invalidTarget(`cannot derive a path-safe remote id from ${JSON.stringify(seed)}`);
	}
	return id;
}

/** Seed used when no provider override is given. */
function targetSeed(target: ConnectTarget): string {
	if (target.kind === "attach") return target.hostname;
	return target.alias ?? target.host ?? target.destination;
}

// ---------------------------------------------------------------------------
// Shell quoting / redaction
// ---------------------------------------------------------------------------

/** Quote one word for a POSIX shell. */
export function quoteShellWord(word: string): string {
	if (word.length > 0 && SHELL_SAFE.test(word)) return word;
	return `'${word.replace(/'/g, `'\\''`)}'`;
}

/** Wrap a script in `sh -c` so a non-POSIX login shell cannot reinterpret it. */
function remoteScript(script: string): string {
	return `sh -c ${quoteShellWord(script)}`;
}

/** Removes known secret values from anything that may be surfaced. */
class Redactor {
	#secrets: string[] = [];

	add(secret: string | undefined): void {
		if (secret === undefined || secret.length < 4) return;
		if (!this.#secrets.includes(secret)) {
			this.#secrets.push(secret);
			this.#secrets.sort((a, b) => b.length - a.length);
		}
	}

	redact(text: string): string {
		let output = text;
		for (const secret of this.#secrets) output = output.split(secret).join("[redacted]");
		return output;
	}
}

function errorText(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function detailOf(text: string): string {
	const trimmed = text.trim();
	if (trimmed.length === 0) return "";
	return trimmed.length > MAX_ERROR_DETAIL ? `${trimmed.slice(0, MAX_ERROR_DETAIL)}…` : trimmed;
}

// ---------------------------------------------------------------------------
// Paths / small fs helpers
// ---------------------------------------------------------------------------

function homeDirFromEnv(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home !== undefined && home.length > 0 ? home : os.homedir();
}

function expandHome(value: string, env: Record<string, string | undefined>): string {
	const home = homeDirFromEnv(env);
	if (value === "~") return home;
	if (value.startsWith("~/")) return path.join(home, value.slice(2));
	return value;
}

/** Resolve a user path (expanding `~/`) to an absolute normalized path. */
function resolveLocalPath(value: string, label: string, env: Record<string, string | undefined>): string {
	const expanded = expandHome(value, env);
	if (!path.isAbsolute(expanded)) {
		throw new ConnectError(`${label} must be an absolute path`, "invalid-target");
	}
	return path.normalize(expanded);
}

async function requireLocalFile(file: string, label: string): Promise<void> {
	let stat;
	try {
		stat = await fs.stat(file);
	} catch {
		throw new ConnectError(`${label} is missing: ${file}`, "invalid-target");
	}
	if (!stat.isFile()) throw new ConnectError(`${label} is not a regular file: ${file}`, "invalid-target");
}

async function requireLocalDir(dir: string, label: string): Promise<void> {
	let stat;
	try {
		stat = await fs.stat(dir);
	} catch {
		throw new ConnectError(`${label} is missing: ${dir}`, "invalid-target");
	}
	if (!stat.isDirectory()) throw new ConnectError(`${label} is not a directory: ${dir}`, "invalid-target");
}

async function readFileIfExists(file: string): Promise<Buffer | undefined> {
	try {
		return await fs.readFile(file);
	} catch (error) {
		if ((error as { code?: string }).code === "ENOENT") return undefined;
		throw error;
	}
}

async function fileExists(file: string): Promise<boolean> {
	try {
		await fs.access(file);
		return true;
	} catch {
		return false;
	}
}

/** Write a local secret/public file with a pinned mode (temp + rename). */
async function writeLocalFile(file: string, data: string | Buffer, mode: number): Promise<void> {
	const dir = path.dirname(file);
	await fs.mkdir(dir, { recursive: true, mode: 0o700 });
	const temp = path.join(dir, `.${path.basename(file)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
	try {
		await fs.writeFile(temp, data, { mode });
		await fs.chmod(temp, mode);
		await fs.rename(temp, file);
	} catch (error) {
		await fs.rm(temp, { force: true }).catch(() => {});
		throw error;
	}
}

async function hashFile(file: string): Promise<string> {
	const hash = createHash("sha256");
	const stream = (await import("node:fs")).createReadStream(file);
	await new Promise<void>((resolve, reject) => {
		stream.on("data", chunk => hash.update(chunk));
		stream.on("error", reject);
		stream.on("end", resolve);
	});
	return hash.digest("hex");
}

/** Repository-relative default binary and template locations. */
function defaultSidecarBinary(): string | undefined {
	const exec = process.execPath;
	const base = path.basename(exec).toLowerCase();
	if (base === "bun" || base === "bun.exe") {
		// Running from source: process.execPath is Bun, not the OMP CLI. Use the
		// installed `omp` when available; otherwise skip the sidecar install
		// and reuse an existing relay gateway/token.
		return Bun.which("omp") ?? undefined;
	}
	return exec;
}

function defaultDistBinary(): string {
	return path.resolve(import.meta.dir, "../../../../packages/remote-models/dist/omp-remote");
}

function defaultTemplatesDir(): string {
	return path.resolve(import.meta.dir, "../../../../packages/remote-models/deploy/profiles/uk-forward");
}

function remoteHomeFor(options: ConnectOptions): string {
	const env = options.env ?? process.env;
	if (options.home !== undefined) {
		return resolveLocalPath(options.home, "remote home", env);
	}
	try {
		return remoteHome(env);
	} catch (error) {
		throw new ConnectError(errorText(error), "invalid-target");
	}
}

function sleep(ms: number): Promise<void> {
	return new Promise(resolve => setTimeout(resolve, ms));
}

function throwIfAborted(signal: AbortSignal | undefined): void {
	if (signal?.aborted === true) throw new ConnectError("connect was cancelled", "cancelled");
}

// ---------------------------------------------------------------------------
// Default runner / fetch
// ---------------------------------------------------------------------------

interface RunnerConfig {
	scriptPath: string;
	signal?: AbortSignal;
}

/** Real child-process runner. Secrets in `stdin` are redacted from captures. */
function defaultRunner(config: RunnerConfig): ConnectRunner {
	return {
		async exec(command, args, options = {}) {
			let cmd = [command, ...args];
			let stdin = options.stdin;
			if (options.pty === true) {
				// `script -e` returns the command's exit code; the PTY is only
				// used for ssh's password prompt. The password travels on stdin.
				const shellCommand = cmd.map(quoteShellWord).join(" ");
				cmd = [config.scriptPath, "-qefc", shellCommand, "/dev/null"];
			}
			let proc;
			try {
				proc = Bun.spawn({
					cmd,
					stdin: stdin === undefined ? "ignore" : "pipe",
					stdout: "pipe",
					stderr: "pipe",
					...(config.signal === undefined ? {} : { signal: config.signal }),
				});
			} catch (error) {
				if (config.signal?.aborted === true) {
					throw new ConnectError("connect was cancelled", "cancelled", { cause: error });
				}
				const hint = options.pty === true ? " (controlled PTY fallback requires util-linux script(1))" : "";
				throw new ConnectError(`cannot start ${command}${hint}: ${errorText(error)}`, "install");
			}

			const timeoutMs = options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS;
			let timedOut = false;
			const timer = setTimeout(() => {
				timedOut = true;
				try {
					proc.kill("SIGKILL");
				} catch {
					// Already gone.
				}
			}, timeoutMs);

			if (stdin !== undefined && proc.stdin !== undefined) {
				try {
					proc.stdin.write(stdin);
					await proc.stdin.end();
				} catch {
					// The child may have exited before reading stdin.
				}
			}

			try {
				const [stdout, stderr] = await Promise.all([
					new Response(proc.stdout).text(),
					new Response(proc.stderr).text(),
				]);
				const exitCode = await proc.exited;
				const secrets =
					stdin === undefined ? [] : [stdin, stdin.replace(/\r?\n$/, "")].filter(secret => secret.length > 0);
				const redact = (text: string): string => {
					let output = text;
					for (const secret of secrets) output = output.split(secret).join("[redacted]");
					return output;
				};
				return {
					command,
					exitCode,
					stdout: redact(stdout),
					stderr: timedOut ? `${redact(stderr)}\n[timed out after ${timeoutMs}ms]` : redact(stderr),
				};
			} finally {
				clearTimeout(timer);
			}
		},
	};
}

function defaultFetch(input: string, init?: RequestInit & { tls?: ConnectTlsFetchOptions }): Promise<Response> {
	// Connect talks directly to the user's relay. OMP may install a global
	// PI_PROXY wrapper for provider traffic; an explicit empty `proxy` is
	// Bun's "direct" switch and must not be overridden by that wrapper.
	return fetch(input, { ...init, proxy: "" } as RequestInit & { proxy: string });
}

function defaultTcpProbe(input: {
	hostname: string;
	port: number;
	timeoutMs: number;
	signal?: AbortSignal;
}): Promise<void> {
	return new Promise((resolve, reject) => {
		const socket = createConnection({ host: input.hostname, port: input.port });
		let settled = false;
		const finish = (error?: Error): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			input.signal?.removeEventListener("abort", onAbort);
			socket.destroy();
			if (error === undefined) resolve();
			else reject(error);
		};
		const timer = setTimeout(() => finish(new Error("TCP probe timed out")), input.timeoutMs);
		const onAbort = () => finish(new Error("TCP probe aborted"));
		input.signal?.addEventListener("abort", onAbort, { once: true });
		socket.once("connect", () => finish());
		socket.once("error", error => finish(error));
	});
}

/** Bind 443 briefly on the relay and dial it from this machine. */
async function probePublicIngress(input: {
	context: ConnectContext;
	conn: SshConnection;
	publicHost: string;
}): Promise<void> {
	if (input.context.options.skipIngressProbe === true) return;
	const target = new URL(`https://${input.publicHost}`);
	const port = target.port === "" ? 443 : Number(target.port);
	const logFile = `/tmp/omp-ingress-probe-${randomBytes(6).toString("hex")}.log`;
	const script = `setsid openssl s_server -accept 443 -nocert -quiet >${quoteShellWord(logFile)} 2>&1 </dev/null & echo $!`;
	const started = await input.conn.sudoExec(
		`sh -c ${quoteShellWord(script)}`,
		"cannot start the public-ingress probe listener",
		"ingress",
	);
	const pid = started.stdout.trim().split(/\s+/)[0] ?? "";
	if (!/^[0-9]+$/.test(pid)) {
		await input.conn.exec(`${input.conn.sudo}rm -f ${quoteShellWord(logFile)}`);
		throw new ConnectError("public-ingress probe did not return a listener pid", "ingress");
	}
	try {
		const wait = await input.conn.exec(
			`i=0; while [ $i -lt 100 ]; do if ss -ltn 2>/dev/null | grep -Eq '[.:]443[[:space:]]'; then exit 0; fi; i=$((i+1)); sleep 0.1; done; exit 1`,
		);
		if (wait.exitCode !== 0) throw new ConnectError("public-ingress probe listener did not bind 443", "ingress");
		const probe = input.context.options.probeTcp ?? defaultTcpProbe;
		try {
			await probe({
				hostname: target.hostname,
				port,
				timeoutMs: input.context.options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS,
				signal: input.context.options.signal,
			});
		} catch (error) {
			throw new ConnectError(
				`public TCP ${target.hostname}:${port} did not reach the relay: ${errorText(error)}; check host firewall, cloud security group, NAT and DNS`,
				"ingress",
				{ cause: error },
			);
		}
	} finally {
		await input.conn
			.exec(`${input.conn.sudo}kill ${quoteShellWord(pid)} >/dev/null 2>&1 || true; ${input.conn.sudo}rm -f ${quoteShellWord(logFile)}`)
			.catch(() => undefined);
	}
}

/**
 * Read-only public 443 probe for an existing relay listener. Unlike a first
 * install this starts nothing on the relay; it only dials the already-bound
 * public endpoint. Used by `--dry-run` upgrades, where the temporary
 * listener of {@link probePublicIngress} would be a mutation.
 */
async function probeExistingPublicIngress(input: { context: ConnectContext; publicHost: string }): Promise<void> {
	if (input.context.options.skipIngressProbe === true) return;
	const target = new URL(`https://${input.publicHost}`);
	const port = target.port === "" ? 443 : Number(target.port);
	const probe = input.context.options.probeTcp ?? defaultTcpProbe;
	try {
		await probe({
			hostname: target.hostname,
			port,
			timeoutMs: input.context.options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS,
			signal: input.context.options.signal,
		});
	} catch (error) {
		throw new ConnectError(
			`public TCP ${target.hostname}:${port} did not reach the relay: ${errorText(error)}; ` +
				"check host firewall, cloud security group, NAT and DNS",
			"ingress",
			{ cause: error },
		);
	}
}

function buildTlsFetchOptions(files: { caFile: string; certFile: string; keyFile: string }): ConnectTlsFetchOptions {
	return {
		ca: Bun.file(files.caFile),
		cert: Bun.file(files.certFile),
		key: Bun.file(files.keyFile),
	};
}

// ---------------------------------------------------------------------------
// Progress
// ---------------------------------------------------------------------------

class StageReporter {
	readonly events: ConnectProgress[] = [];
	#current: ConnectStageName | undefined;
	readonly #callback: ((event: ConnectProgress) => void) | undefined;

	constructor(callback: ((event: ConnectProgress) => void) | undefined) {
		this.#callback = callback;
	}

	emit(stage: ConnectStageName, status: ConnectStageStatus, message: string): void {
		const event: ConnectProgress = { stage, status, message };
		this.events.push(event);
		try {
			this.#callback?.(event);
		} catch {
			// A broken UI callback must not abort the install.
		}
	}

	start(stage: ConnectStageName, message: string): void {
		this.#current = stage;
		this.emit(stage, "start", message);
	}

	done(stage: ConnectStageName, message: string): void {
		if (this.#current === stage) this.#current = undefined;
		this.emit(stage, "done", message);
	}

	fail(message: string): void {
		if (this.#current === undefined) return;
		this.emit(this.#current, "error", message);
		this.#current = undefined;
	}
}

// ---------------------------------------------------------------------------
// Health / mTLS probe
// ---------------------------------------------------------------------------

interface ProbeResult {
	healthz: true;
	ready: boolean;
	models: number;
	serverVersion?: string;
}

async function readBodyLimited(response: Response): Promise<string> {
	const text = await response.text();
	if (text.length > MAX_PROBE_BYTES) throw new ConnectError("relay response is too large", "health");
	return text;
}

function parseJsonObject(text: string): Record<string, unknown> | undefined {
	try {
		const value = JSON.parse(text) as unknown;
		return typeof value === "object" && value !== null && !Array.isArray(value)
			? (value as Record<string, unknown>)
			: undefined;
	} catch {
		return undefined;
	}
}

/**
 * Verify a relay: public `/healthz` plus an mTLS + bearer `/v1/models` call.
 * Failures are reduced to coarse status codes; bodies are never surfaced.
 */
async function probeRelay(input: {
	baseUrl: string;
	certs: { caFile: string; certFile: string; keyFile: string };
	token: string;
	fetchImpl: ConnectFetch;
	timeoutMs: number;
	signal?: AbortSignal;
}): Promise<ProbeResult> {
	const origin = new URL(input.baseUrl).origin;
	const tls = buildTlsFetchOptions(input.certs);
	const timeoutSignal = typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(input.timeoutMs) : undefined;
	const signal =
		input.signal !== undefined && timeoutSignal !== undefined && typeof AbortSignal.any === "function"
			? AbortSignal.any([input.signal, timeoutSignal])
			: (input.signal ?? timeoutSignal);

	let healthResponse: Response;
	try {
		healthResponse = await input.fetchImpl(`${origin}/healthz`, {
			method: "GET",
			redirect: "error",
			tls,
			...(signal === undefined ? {} : { signal }),
		});
	} catch (error) {
		throw new ConnectError(`cannot reach ${origin}/healthz: ${errorText(error)}`, "health", { cause: error });
	}
	if (!healthResponse.ok) {
		throw new ConnectError(`relay /healthz answered ${healthResponse.status}`, "health");
	}
	const health = parseJsonObject(await readBodyLimited(healthResponse));
	if (health === undefined || health.ok !== true) {
		throw new ConnectError("relay /healthz did not report ok: true", "health");
	}
	const ready = health.ready === true;
	const serverVersion = typeof health.version === "string" ? health.version : undefined;

	let modelsResponse: Response;
	try {
		modelsResponse = await input.fetchImpl(`${origin}/v1/pi/models`, {
			method: "GET",
			redirect: "error",
			tls,
			headers: { authorization: `Bearer ${input.token}` },
			...(signal === undefined ? {} : { signal }),
		});
	} catch (error) {
		throw new ConnectError(`mTLS /v1/pi/models failed: ${errorText(error)}`, "health", { cause: error });
	}
	if (!modelsResponse.ok) {
		const hint =
			modelsResponse.status === 401 || modelsResponse.status === 403 ? " (mTLS or bearer token rejected)" : "";
		throw new ConnectError(`relay /v1/pi/models answered ${modelsResponse.status}${hint}`, "health");
	}
	const models = parseJsonObject(await readBodyLimited(modelsResponse));
	const data = models?.models;
	if (!Array.isArray(data)) throw new ConnectError("relay /v1/pi/models did not return a models array", "health");

	return {
		healthz: true,
		ready,
		models: data.length,
		...(serverVersion === undefined ? {} : { serverVersion }),
	};
}

// ---------------------------------------------------------------------------
// Local transaction (rollback for files this run creates or replaces)
// ---------------------------------------------------------------------------

interface FileSnapshot {
	exists: boolean;
	content?: Buffer;
	mode?: number;
}

/** Remembers pre-images of local files so a failed connect can restore them. */
class LocalTransaction {
	readonly #snapshots = new Map<string, FileSnapshot>();

	async track(file: string): Promise<void> {
		if (this.#snapshots.has(file)) return;
		const content = await readFileIfExists(file);
		if (content === undefined) {
			this.#snapshots.set(file, { exists: false });
			return;
		}
		let mode = SECRET_MODE;
		try {
			mode = (await fs.stat(file)).mode & 0o777;
		} catch {
			// Keep the conservative default.
		}
		this.#snapshots.set(file, { exists: true, content, mode });
	}

	async rollback(): Promise<void> {
		for (const [file, snapshot] of [...this.#snapshots].reverse()) {
			try {
				if (!snapshot.exists) {
					await fs.rm(file, { force: true });
				} else if (snapshot.content !== undefined) {
					await writeLocalFile(file, snapshot.content, snapshot.mode ?? SECRET_MODE);
				}
			} catch {
				// Best effort: report through the caller's rollback flag.
			}
		}
		this.#snapshots.clear();
	}

	commit(): void {
		this.#snapshots.clear();
	}
}

// ---------------------------------------------------------------------------
// Credential normalization
// ---------------------------------------------------------------------------

interface ResolvedCertFiles {
	caFile: string;
	certFile: string;
	keyFile: string;
}

async function resolveCertFiles(
	raw: ConnectCertFiles | undefined,
	env: Record<string, string | undefined>,
): Promise<ResolvedCertFiles> {
	if (raw === undefined)
		throw invalidTarget("certFiles.caFile, certFiles.certFile and certFiles.keyFile are required");
	const caFile = raw.caFile === undefined ? undefined : resolveLocalPath(raw.caFile, "certFiles.caFile", env);
	const certFile = raw.certFile === undefined ? undefined : resolveLocalPath(raw.certFile, "certFiles.certFile", env);
	const keyFile = raw.keyFile === undefined ? undefined : resolveLocalPath(raw.keyFile, "certFiles.keyFile", env);
	if (caFile === undefined || certFile === undefined || keyFile === undefined) {
		throw invalidTarget("certFiles must provide caFile, certFile and keyFile together");
	}
	await requireLocalFile(caFile, "certFiles.caFile");
	await requireLocalFile(certFile, "certFiles.certFile");
	await requireLocalFile(keyFile, "certFiles.keyFile");
	return { caFile, certFile, keyFile };
}

/** Advisory permission/symlink warnings for caller-supplied secret files. */
async function addPermissionWarnings(
	context: ConnectContext,
	files: ReadonlyArray<[string, string]>,
): Promise<void> {
	for (const [file, label] of files) {
		const warning = await inspectSecretFile(file, label);
		if (warning !== undefined) context.warnings.push(warning);
	}
}

async function resolveToken(
	tokenFile: string,
	env: Record<string, string | undefined>,
	homeDir: string,
): Promise<{ file: string; token: string }> {
	const file = resolveLocalPath(tokenFile, "tokenFile", env);
	try {
		const token = await readTokenFile(file, { homeDir });
		return { file, token };
	} catch (error) {
		throw new ConnectError(errorText(error), "invalid-target", { cause: error });
	}
}

// ---------------------------------------------------------------------------
// Inventory preparation
// ---------------------------------------------------------------------------

interface ExistingRemote {
	entry: RemoteEntry;
	file: string;
}

interface ConnectContext {
	options: ConnectOptions;
	env: Record<string, string | undefined>;
	homeDir: string;
	remoteHome: string;
	target: ConnectTarget;
	id: string;
	provider: string;
	baseUrl: string;
	reporter: StageReporter;
	redactor: Redactor;
	runner: ConnectRunner;
	fetchImpl: ConnectFetch;
	tx: LocalTransaction;
	tempDir: string;
	warnings: string[];
	/** Set by the install path when a failure restored the mutated state. */
	rolledBack?: boolean;
}

/** Load `remotes/<id>.json` when it exists; a malformed file is never overwritten. */
async function loadExistingRemote(context: ConnectContext): Promise<ExistingRemote | undefined> {
	const file = path.join(context.remoteHome, "remotes", `${context.id}.json`);
	if (!(await fileExists(file))) return undefined;
	try {
		const entry = await readRemoteEntry(file, {
			forceProvider: context.options.forceProvider === true,
			homeDir: context.homeDir,
		});
		return { entry, file };
	} catch (error) {
		throw new ConnectError(
			`existing remote file ${path.basename(file)} is invalid: ${errorText(error)}`,
			"existing-remote",
			{ cause: error },
		);
	}
}

function attachTargetMatches(entry: RemoteEntry, target: AttachTarget): boolean {
	try {
		return new URL(entry.baseUrl).host.toLowerCase() === target.hostLabel.toLowerCase();
	} catch {
		return false;
	}
}

function sshTargetMatches(entry: RemoteEntry, target: SshTarget, resolvedHost: string): boolean {
	const ssh = entry.ssh;
	if (ssh?.alias !== undefined) return ssh.alias === target.destination;
	if (ssh?.host !== undefined) {
		const requested = target.host ?? target.destination;
		return ssh.host.toLowerCase() === requested.toLowerCase();
	}
	try {
		return new URL(entry.baseUrl).hostname.toLowerCase() === resolvedHost.toLowerCase();
	} catch {
		return false;
	}
}

function sshEntryFor(target: SshTarget, existing: RemoteEntry | undefined): RemoteSshEntry {
	const port = existing?.ssh?.port;
	if (target.alias !== undefined) {
		const entry: RemoteSshEntry = { alias: target.alias };
		if (target.user !== undefined) entry.user = target.user;
		if (port !== undefined) entry.port = port;
		return entry;
	}
	const entry: RemoteSshEntry = { host: target.host! };
	if (target.user !== undefined) entry.user = target.user;
	if (port !== undefined) entry.port = port;
	return entry;
}

/**
 * Provider names are global across the inventory: only one remote may own a
 * provider (or its Gemini variant). The target file itself is exempt so an
 * upgrade can keep its own name.
 */
async function assertProviderAvailable(context: ConnectContext): Promise<void> {
	let inventory;
	try {
		inventory = await loadAllRemotes({
			env: context.env,
			home: context.remoteHome,
			forceProvider: context.options.forceProvider === true,
		});
	} catch (error) {
		throw new ConnectError(`cannot scan the remote inventory: ${errorText(error)}`, "existing-remote", {
			cause: error,
		});
	}
	const idKey = context.id.toLowerCase();
	const providerKey = context.provider.toLowerCase();
	for (const entry of inventory.entries) {
		if (entry.id.toLowerCase() === idKey) continue;
		const names = entry.gemini === undefined ? [entry.provider] : [entry.provider, entry.gemini.provider];
		if (names.some(name => name.toLowerCase() === providerKey)) {
			throw new ConnectError(
				`provider "${context.provider}" is already used by remote "${entry.id}"`,
				"provider-conflict",
			);
		}
	}
	if (inventory.issues.length > 0) {
		context.warnings.push(
			`remote inventory has ${inventory.issues.length} issue(s); connect left those files untouched`,
		);
	}
}

/** Validate the exact entry that is going to be written, before remote changes. */
function validateCandidateEntry(context: ConnectContext, entry: RemoteEntry): void {
	try {
		parseRemoteEntry(entry, {
			forceProvider: context.options.forceProvider === true,
			homeDir: context.homeDir,
		});
	} catch (error) {
		throw new ConnectError(`remote entry is invalid: ${errorText(error)}`, "invalid-target", { cause: error });
	}
}

function buildRemoteEntry(input: {
	context: ConnectContext;
	existing: RemoteEntry | undefined;
	baseUrl: string;
	tokenFile: string;
	tls: { caFile: string; certFile: string; keyFile: string };
	ssh: RemoteSshEntry | undefined;
	bridge?: RemoteEntry["bridge"];
}): RemoteEntry {
	const entry: RemoteEntry = {
		id: input.context.id,
		provider: input.context.provider,
		baseUrl: input.baseUrl,
		tokenFile: input.tokenFile,
		tls: {
			caFile: input.tls.caFile,
			certFile: input.tls.certFile,
			keyFile: input.tls.keyFile,
		},
		bridge: input.bridge ?? input.existing?.bridge ?? { enabled: false },
	};
	if (input.ssh !== undefined) entry.ssh = input.ssh;
	if (input.existing?.gemini !== undefined) entry.gemini = input.existing.gemini;
	return entry;
}

// ---------------------------------------------------------------------------
// Attach path
// ---------------------------------------------------------------------------

async function attachRemote(context: ConnectContext): Promise<ConnectOutcome> {
	const target = context.target as AttachTarget;
	context.baseUrl = target.baseUrl;
	if (context.options.egress === "pin") {
		context.warnings.push(
			"--egress pin applies only when connect generates a first-install config; attach leaves the existing relay config unchanged",
		);
	}
	if (context.options.tokenFile === undefined) {
		throw invalidTarget("attach requires tokenFile pointing at the local bearer-token file");
	}
	const certs = await resolveCertFiles(context.options.certFiles, context.env);
	const token = await resolveToken(context.options.tokenFile, context.env, context.homeDir);
	context.redactor.add(token.token);
	await addPermissionWarnings(context, [
		[token.file, "tokenFile"],
		[certs.caFile, "certFiles.caFile"],
		[certs.certFile, "certFiles.certFile"],
		[certs.keyFile, "certFiles.keyFile"],
	]);

	const existing = await loadExistingRemote(context);
	if (existing?.entry.tokenEnv !== undefined) {
		context.warnings.push("existing remote used tokenEnv; attach rewrote it to point at tokenFile");
	}
	if (existing !== undefined && !attachTargetMatches(existing.entry, target)) {
		throw new ConnectError(
			`remote "${context.id}" already points at a different target; remove it first`,
			"existing-remote",
		);
	}
	const entry = buildRemoteEntry({
		context,
		existing: existing?.entry,
		baseUrl: target.baseUrl,
		tokenFile: token.file,
		tls: certs,
		ssh: existing?.entry.ssh,
	});
	validateCandidateEntry(context, entry);

	throwIfAborted(context.options.signal);
	context.reporter.start("health", `checking https://${target.hostLabel}/healthz and mTLS /v1/pi/models`);
	let probe: ProbeResult;
	try {
		probe = await probeRelay({
			baseUrl: target.baseUrl,
			certs,
			token: token.token,
			fetchImpl: context.fetchImpl,
			timeoutMs: context.options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS,
			signal: context.options.signal,
		});
	} catch (error) {
		context.reporter.fail(context.redactor.redact(shortProbeMessage(error)));
		throw error;
	}
	if (!probe.ready) context.warnings.push("relay healthz reports one or more upstreams not ready");
	context.reporter.done("health", `healthz ok; mTLS verified; ${probe.models} model${probe.models === 1 ? "" : "s"}`);

	if (context.options.dryRun === true) {
		return {
			dryRun: true,
			health: {
				healthz: true,
				ready: probe.ready,
				models: probe.models,
				...(probe.serverVersion === undefined ? {} : { serverVersion: probe.serverVersion }),
			},
			plan: [
				`attach: ${target.baseUrl} over https (no SSH; the relay is not changed)`,
				`health: healthz ok; mTLS verified; ${probe.models} model${probe.models === 1 ? "" : "s"}`,
				`local: would write remotes/${context.id}.json (provider ${context.provider}) pointing at ${target.baseUrl}`,
				`local: would reuse tokenFile ${token.file} and the supplied CA/client certificate/key`,
				"skipped in dry-run: local inventory write and runtime reload",
			],
		};
	}

	throwIfAborted(context.options.signal);
	context.reporter.start("local", `writing remotes/${context.id}.json`);
	let remoteFile: string;
	try {
		remoteFile = await writeRemoteEntryAtomic(entry, {
			env: context.env,
			home: context.remoteHome,
			forceProvider: context.options.forceProvider === true,
		});
	} catch (error) {
		const message = context.redactor.redact(errorText(error));
		context.reporter.fail(`cannot write the remote file: ${message}`);
		throw new ConnectError(`cannot write remotes/${context.id}.json: ${message}`, "existing-remote", {
			cause: error,
		});
	}
	context.reporter.done("local", `remote "${context.id}" is configured`);
	if (entry.bridge.enabled !== true || entry.bridge.url === undefined) {
		context.warnings.push(
			"tool bridge is not configured: it needs bridge.url and a tools token (bridge.tokenEnv or bridge.tokenFile); it will not auto-connect until the tools broker is provisioned",
		);
	}
	return {
		health: {
			healthz: true,
			ready: probe.ready,
			models: probe.models,
			...(probe.serverVersion === undefined ? {} : { serverVersion: probe.serverVersion }),
		},
		remoteFile,
	};
}

function shortProbeMessage(error: unknown): string {
	return error instanceof ConnectError ? error.message : errorText(error);
}

// ---------------------------------------------------------------------------
// SSH transport
// ---------------------------------------------------------------------------

interface RemoteSystem {
	os: string;
	arch: string;
	version?: string;
	user: string;
	home: string;
}

const HOST_KEY_FAILURE =
	/host key verification failed|remote host identification has changed|no .* host key is known|no matching host key/i;

function combinedOutput(result: ConnectExecResult): string {
	return `${result.stderr}\n${result.stdout}`.trim();
}

/**
 * System-ssh transport for the install pipeline. Public-key auth is tried
 * first (ssh may use an agent or ~/.ssh/config identity); a password opens a
 * ControlMaster over a controlled PTY, after which ssh and rsync reuse the
 * authenticated socket without further prompts.
 */
class SshConnection {
	readonly #context: ConnectContext;
	readonly #target: SshTarget;
	readonly #sshPath: string;
	readonly #rsyncPath: string;
	#auth: "none" | "key" | "password" = "none";
	#socket: string | undefined;
	#controlPath: string;
	#sudoPrefix = "sudo -n ";

	constructor(context: ConnectContext, target: SshTarget) {
		this.#context = context;
		this.#target = target;
		this.#sshPath = context.options.sshPath ?? DEFAULT_SSH_PATH;
		this.#rsyncPath = context.options.rsyncPath ?? DEFAULT_RSYNC_PATH;
		this.#controlPath = path.join(context.tempDir, "cm-key.sock");
	}

	get destination(): string {
		return this.#target.destination;
	}

	set sudoPrefix(prefix: string) {
		this.#sudoPrefix = prefix;
	}

	get sudo(): string {
		return this.#sudoPrefix;
	}

	/** Resolve the effective HostName with `ssh -G` (system ssh, not a config parser). */
	async resolveHost(): Promise<string> {
		const result = await this.#context.runner.exec(this.#sshPath, ["-G", this.#target.destination], {
			timeoutMs: this.#context.options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
		});
		if (result.exitCode !== 0) {
			throw new ConnectError(
				`cannot resolve ssh target "${this.#target.destination}": ${detailOf(
					this.#context.redactor.redact(combinedOutput(result)),
				)}`,
				"ssh",
			);
		}
		for (const line of result.stdout.split(/\r?\n/)) {
			const match = /^hostname\s+(\S+)/i.exec(line.trim());
			if (match !== null) return match[1]!.toLowerCase();
		}
		if (this.#target.host !== undefined) return this.#target.host.toLowerCase();
		throw new ConnectError(
			`ssh target "${this.#target.destination}" did not resolve to a HostName`,
			"invalid-target",
		);
	}

	/** Try key auth, then the password fallback; host keys are ssh's business. */
	async ensureAuth(callbacks: ConnectCallbacks): Promise<void> {
		const probe = await this.#rawSsh("true", {});
		if (probe.exitCode === 0) {
			this.#auth = "key";
			return;
		}
		const combined = this.#context.redactor.redact(combinedOutput(probe));
		if (HOST_KEY_FAILURE.test(combined)) {
			throw new ConnectError(
				`ssh host key for "${this.#target.destination}" is not trusted; run "ssh ${this.#target.destination}" once to verify and confirm it, then retry`,
				"host-key",
			);
		}
		if (callbacks.requestPassword === undefined) {
			throw new ConnectError(
				`ssh key authentication failed for "${this.#target.destination}"; run ssh-copy-id first: ${detailOf(combined)}`,
				"auth",
			);
		}

		const password = await callbacks.requestPassword({
			target: this.#target.destination,
			attempt: 1,
			reason: "ssh",
		});
		if (password === undefined || password.length === 0) {
			throw new ConnectError(`ssh authentication for "${this.#target.destination}" was cancelled`, "auth");
		}
		this.#context.redactor.add(password);
		this.#socket = path.join(this.#context.tempDir, "cm.sock");

		const established = await this.#context.runner.exec(
			this.#sshPath,
			[
				"-M",
				"-S",
				this.#socket,
				"-o",
				"ControlPersist=yes",
				"-o",
				"BatchMode=no",
				"-o",
				"StrictHostKeyChecking=yes",
				"-o",
				"NumberOfPasswordPrompts=1",
				"-o",
				"ConnectTimeout=15",
				this.#target.destination,
				remoteScript("true"),
			],
			{
				pty: true,
				stdin: `${password}\n`,
				timeoutMs: this.#context.options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
			},
		);
		if (established.exitCode !== 0) {
			const detail = this.#context.redactor.redact(combinedOutput(established));
			if (HOST_KEY_FAILURE.test(detail)) {
				throw new ConnectError(
					`ssh host key for "${this.#target.destination}" is not trusted; confirm it with an interactive ssh first`,
					"host-key",
				);
			}
			throw new ConnectError(
				`ssh password authentication failed for "${this.#target.destination}": ${detailOf(detail)}`,
				"auth",
			);
		}
		// The master must now answer without a prompt.
		const check = await this.#rawSsh("true", { socket: this.#socket });
		if (check.exitCode !== 0) {
			throw new ConnectError(`ssh control master did not persist for "${this.#target.destination}"`, "auth");
		}
		this.#auth = "password";
	}

	#sshArgs(script: string, socket: string | undefined): string[] {
		const args: string[] = [];
		if (socket !== undefined) args.push("-S", socket);
		args.push(
			"-o",
			"BatchMode=yes",
			// Never let an unknown key be answered by the PTY password: an
			// untrusted host key must fail and be confirmed with a manual ssh.
			"-o",
			"StrictHostKeyChecking=yes",
			"-o",
			"ConnectTimeout=15",
		);
		if (socket === undefined) {
			// Key auth has no explicit ControlMaster socket. Let ssh create one
			// and reuse it for every probe/exec, so a connect does not pay a
			// full handshake per stage.
			args.push(
				"-o",
				"ControlMaster=auto",
				"-o",
				`ControlPath=${this.#controlPath}`,
				"-o",
				"ControlPersist=120",
			);
		}
		args.push(this.#target.destination, remoteScript(script));
		return args;
	}

	async #rawSsh(
		script: string,
		options: { socket?: string; stdin?: string; timeoutMs?: number },
	): Promise<ConnectExecResult> {
		const args = this.#sshArgs(script, options.socket);
		return this.#context.runner.exec(this.#sshPath, args, {
			...(options.stdin === undefined ? {} : { stdin: options.stdin }),
			timeoutMs: options.timeoutMs ?? this.#context.options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
		});
	}

	/** Run one POSIX script through the authenticated connection. */
	async exec(script: string, options: { stdin?: string; timeoutMs?: number } = {}): Promise<ConnectExecResult> {
		if (this.#auth === "none") throw new ConnectError("ssh authentication has not been established", "auth");
		return this.#context.runner.exec(this.#sshPath, this.#sshArgs(script, this.#socket), {
			...(options.stdin === undefined ? {} : { stdin: options.stdin }),
			timeoutMs: options.timeoutMs ?? this.#context.options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
		});
	}

	/** Run a script and turn a non-zero exit into a typed error. */
	async must(script: string, description: string, code: ConnectErrorCode, stdin?: string): Promise<ConnectExecResult> {
		const result = await this.exec(script, stdin === undefined ? {} : { stdin });
		if (result.exitCode !== 0) {
			const detail = detailOf(this.#context.redactor.redact(combinedOutput(result)));
			throw new ConnectError(`${description}${detail.length > 0 ? `: ${detail}` : ""}`, code);
		}
		return result;
	}

	/** Run a script under `sudo -n` (or directly when the login user is root). */
	async sudoExec(
		script: string,
		description: string,
		code: ConnectErrorCode,
		stdin?: string,
	): Promise<ConnectExecResult> {
		return this.must(`${this.#sudoPrefix}${script}`, description, code, stdin);
	}

	/** sha256 of a remote file, or undefined when it is absent/unreadable. */
	async remoteHash(remotePath: string): Promise<string | undefined> {
		const result = await this.exec(`sha256sum ${quoteShellWord(remotePath)} 2>/dev/null || true`);
		const hash = result.stdout.trim().split(/\s+/)[0]?.toLowerCase() ?? "";
		return /^[0-9a-f]{64}$/.test(hash) ? hash : undefined;
	}

	/**
	 * rsync through the same ssh identity; `-a` preserves modes locally set
	 * and `-z` compresses the ~100 MB binaries on a slow uplink. The caller
	 * passes a per-file upload timeout; SSH keepalives abort a dead transfer
	 * early instead of waiting for that (long) deadline.
	 */
	async rsync(
		source: string,
		remoteDest: string,
		options: { label: string; timeoutMs: number },
	): Promise<void> {
		const sshCommand = this.#rsyncSshCommand();
		const result = await this.#context.runner.exec(
			this.#rsyncPath,
			["-a", "-z", "-e", sshCommand, source, `${this.#target.destination}:${remoteDest}`],
			{ timeoutMs: options.timeoutMs },
		);
		if (result.exitCode !== 0) {
			const detail = detailOf(this.#context.redactor.redact(combinedOutput(result)));
			throw new ConnectError(
				`upload of ${options.label} failed${detail.length > 0 ? `: ${detail}` : ""}`,
				"upload",
			);
		}
	}

	#rsyncSshCommand(): string {
		const parts = [quoteShellWord(this.#sshPath)];
		if (this.#socket !== undefined) parts.push("-S", quoteShellWord(this.#socket));
		parts.push(
			"-o",
			"BatchMode=yes",
			"-o",
			"StrictHostKeyChecking=yes",
			// A stalled uplink should fail the transfer instead of hanging
			// until the (long) per-file upload timeout.
			"-o",
			"ServerAliveInterval=30",
			"-o",
			"ServerAliveCountMax=4",
		);
		return parts.join(" ");
	}

	async close(): Promise<void> {
		const sockets = [this.#socket, this.#auth === "key" ? this.#controlPath : undefined].filter(
			(value): value is string => value !== undefined,
		);
		this.#socket = undefined;
		for (const socket of sockets) {
			try {
				await this.#context.runner.exec(
					this.#sshPath,
					[
						"-S",
						socket,
						"-o",
						"BatchMode=yes",
						"-o",
						"StrictHostKeyChecking=yes",
						"-O",
						"exit",
						this.#target.destination,
					],
					{ timeoutMs: 10_000 },
				);
			} catch {
				// Best effort.
			}
			await fs.rm(socket, { force: true }).catch(() => {});
		}
	}
}

// ---------------------------------------------------------------------------
// Install: remote inspection and upload
// ---------------------------------------------------------------------------

interface ConnectOutcome {
	health?: ConnectHealth;
	remoteFile?: string;
	dryRun?: boolean;
	plan?: string[];
}

interface ServiceState {
	active: boolean;
	enabled: boolean;
}

function normalizeGatewayBaseUrl(value: string): string {
	const raw = value.trim();
	if (raw.length === 0 || CONTROL_CHARS.test(raw) || /\s/.test(raw)) {
		throw new ConnectError("gateway URL must not contain whitespace or control characters", "install");
	}
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new ConnectError("gateway URL is not a valid URL", "install");
	}
	if (url.protocol !== "http:" && url.protocol !== "https:") {
		throw new ConnectError("gateway URL must use http or https", "install");
	}
	if (url.username.length > 0 || url.password.length > 0 || url.search.length > 0 || url.hash.length > 0) {
		throw new ConnectError("gateway URL must not embed credentials, a query, or a fragment", "install");
	}
	return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

function normalizePublicHost(value: string): string {
	const trimmed = value.trim();
	if (trimmed.length === 0 || CONTROL_CHARS.test(trimmed) || /\s/.test(trimmed)) {
		throw invalidTarget("publicHost must be a hostname or host:port without whitespace");
	}
	let url: URL;
	try {
		url = new URL(`https://${trimmed}`);
	} catch {
		throw invalidTarget("publicHost is not a valid hostname or host:port");
	}
	if (
		url.username.length > 0 ||
		url.password.length > 0 ||
		url.search.length > 0 ||
		url.hash.length > 0 ||
		(url.pathname !== "" && url.pathname !== "/")
	) {
		throw invalidTarget("publicHost must be a bare hostname or host:port");
	}
	return url.host.toLowerCase();
}

async function inspectRemoteSystem(conn: SshConnection): Promise<RemoteSystem> {
	const uname = await conn.must("uname -s -m", "cannot inspect the remote system", "unsupported-host");
	const fields = uname.stdout.trim().split(/\s+/);
	const os = fields[0] ?? "";
	const arch = fields[1] ?? "";
	if (os !== "Linux") {
		throw new ConnectError(`remote OS "${os || "unknown"}" is not supported (Linux only)`, "unsupported-host");
	}
	if (arch !== "x86_64" && arch !== "amd64") {
		throw new ConnectError(
			`remote architecture "${arch || "unknown"}" is not supported by the bundled bun-linux-x64 binary`,
			"unsupported-host",
		);
	}
	const openssl = await conn.exec("openssl version");
	if (openssl.exitCode !== 0 || !/openssl/i.test(openssl.stdout)) {
		throw new ConnectError(
			"remote host has no usable openssl; it is required to create the server key",
			"unsupported-host",
		);
	}
	const systemd = await conn.exec("command -v systemctl >/dev/null 2>&1 && systemctl --version | head -n 1");
	if (systemd.exitCode !== 0) {
		throw new ConnectError("remote host has no systemd/systemctl", "unsupported-host");
	}
	const identity = await conn.must(
		`printf '%s\\n' "$(id -un)" "$HOME"; cat /etc/os-release 2>/dev/null || true`,
		"cannot read the remote user/home",
		"unsupported-host",
	);
	const lines = identity.stdout.split(/\r?\n/);
	const user = lines[0]?.trim() ?? "";
	const home = lines[1]?.trim() ?? "";
	if (user.length === 0 || home.length === 0) {
		throw new ConnectError("cannot determine the remote login user or home directory", "unsupported-host");
	}
	const prettyName = /^PRETTY_NAME="?([^"\n]*)"?/m.exec(identity.stdout)?.[1]?.trim();
	return {
		os,
		arch,
		...(prettyName === undefined || prettyName.length === 0 ? {} : { version: prettyName }),
		user,
		home,
	};
}

async function checkSudo(conn: SshConnection, system: RemoteSystem): Promise<void> {
	if (system.user === "root") {
		conn.sudoPrefix = "";
		return;
	}
	const result = await conn.exec("sudo -n true");
	if (result.exitCode !== 0) {
		throw new ConnectError(
			"passwordless sudo is required for the install stages; configure NOPASSWD for this user or run connect as root",
			"install",
		);
	}
	conn.sudoPrefix = "sudo -n ";
}

async function detectExistingGatewayUser(conn: SshConnection): Promise<string | undefined> {
	const result = await conn.exec(
		"systemctl cat omp-auth-gateway.service 2>/dev/null | sed -n 's/^User=//p' | head -n 1",
	);
	const user = result.stdout.trim();
	return result.exitCode === 0 && SSH_WORD.test(user) ? user : undefined;
}

async function resolveServiceUser(
	conn: SshConnection,
	system: RemoteSystem,
	requested: string | undefined,
): Promise<{ user: string; home: string }> {
	const user = requested ?? (system.user === "root" ? await detectExistingGatewayUser(conn) : undefined) ?? system.user;
	if (!SSH_WORD.test(user)) {
		throw new ConnectError(`invalid serviceUser ${JSON.stringify(user)}`, "install");
	}
	if (user === system.user) return { user, home: system.home };
	const result = await conn.exec(`getent passwd ${quoteShellWord(user)}`);
	if (result.exitCode !== 0) {
		throw new ConnectError(`serviceUser "${user}" does not exist on the remote host`, "install");
	}
	const fields = result.stdout.trim().split(":");
	const home = fields[5] ?? "";
	if (home.length === 0) {
		throw new ConnectError(`cannot determine the home directory of serviceUser "${user}"`, "install");
	}
	return { user, home };
}

async function readServiceState(conn: SshConnection): Promise<ServiceState> {
	const result = await conn.exec(
		`systemctl is-active --quiet ${REMOTE_SERVICE} && echo active || echo inactive; ` +
			`systemctl is-enabled --quiet ${REMOTE_SERVICE} 2>/dev/null && echo enabled || echo disabled`,
	);
	const lines = result.stdout.toLowerCase().split(/\r?\n/);
	return { active: lines[0]?.trim() === "active", enabled: lines[1]?.trim() === "enabled" };
}

async function remoteConfigExists(conn: SshConnection): Promise<boolean> {
	const result = await conn.exec(`test -f ${quoteShellWord(DEFAULT_REMOTE_CONFIG)}`);
	return result.exitCode === 0;
}

/** Read the managed client env file (root/sudo) and return its KEY=VALUE pairs. */
async function readRemoteEnvValues(conn: SshConnection, file: string): Promise<Record<string, string>> {
	const result = await conn.exec(`${conn.sudo}cat ${quoteShellWord(file)} 2>/dev/null || true`);
	const values: Record<string, string> = {};
	for (const rawLine of result.stdout.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (line.length === 0 || line.startsWith("#")) continue;
		const equals = line.indexOf("=");
		if (equals <= 0) continue;
		const name = line.slice(0, equals).trim();
		if (!ENV_NAME.test(name)) continue;
		let value = line.slice(equals + 1).trim();
		if (
			value.length >= 2 &&
			((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
		) {
			value = value.slice(1, -1);
		}
		values[name] = value;
	}
	return values;
}

async function writeRemoteText(
	conn: SshConnection,
	remotePath: string,
	text: string,
	description: string,
	code: ConnectErrorCode,
): Promise<void> {
	await conn.must(`umask 077; cat > ${quoteShellWord(remotePath)}`, description, code, text);
}

function stagePaths(id: string): { stage: string; backup: string } {
	const token = randomBytes(6).toString("hex");
	const stage = `/tmp/omp-connect-${id}-${token}`;
	return { stage, backup: `${stage}/backup` };
}

interface UploadBinary {
	/** Name used in progress and error messages. */
	label: string;
	local: string;
	/** Installed path on the relay; compared to skip unchanged uploads. */
	installed: string;
	/** Basename under the staging directory. */
	staged: string;
}

function formatUploadSize(bytes: number): string {
	if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB`;
	if (bytes >= 1_000) return `${(bytes / 1_000).toFixed(1)} kB`;
	return `${bytes} B`;
}

/** Upload one binary, or stage the installed copy when the sha256 matches. */
async function stageBinary(input: {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	binary: UploadBinary;
	uploadTimeoutMs: number;
}): Promise<void> {
	const { context, conn, stage, binary } = input;
	const reporter = context.reporter;
	const localHash = await hashFile(binary.local);
	const size = formatUploadSize((await fs.stat(binary.local)).size);
	const stagedPath = `${stage}/${binary.staged}`;
	const installedHash = await conn.remoteHash(binary.installed);
	if (installedHash === localHash) {
		reporter.emit(
			"upload",
			"start",
			`${binary.label}: installed copy already matches sha256; copying it on the relay instead of re-uploading ${size}`,
		);
		await conn.must(
			`umask 077; cp ${quoteShellWord(binary.installed)} ${quoteShellWord(stagedPath)}`,
			`cannot stage the unchanged ${binary.label}`,
			"upload",
		);
	} else {
		reporter.emit(
			"upload",
			"start",
			`uploading ${binary.label} (${size}) with rsync -z` +
				(installedHash === undefined ? "" : "; the installed copy has a different sha256"),
		);
		const startedAt = Date.now();
		await conn.rsync(binary.local, stagedPath, {
			label: binary.label,
			timeoutMs: input.uploadTimeoutMs,
		});
		const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
		reporter.emit("upload", "start", `${binary.label}: upload finished in ${seconds}s`);
	}
	const stagedHash = await conn.remoteHash(stagedPath);
	if (stagedHash !== localHash) {
		throw new ConnectError(`${binary.label} checksum mismatch after transfer; refusing to install it`, "upload");
	}
	reporter.emit("upload", "start", `${binary.label}: sha256 verified`);
}

async function uploadStage(input: {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	distBinary: string;
	remoteBinary: string;
	sidecarBinary: string | undefined;
	toolsBinary: string | undefined;
	templatesDir: string;
	serverConfig: string | undefined;
}): Promise<void> {
	const { context, conn, stage } = input;
	const uploadTimeoutMs = context.options.uploadTimeoutMs ?? DEFAULT_UPLOAD_TIMEOUT_MS;
	await conn.must(`umask 077; mkdir -p ${quoteShellWord(stage)}`, "cannot create the staging directory", "upload");
	const binaries: UploadBinary[] = [
		{ label: "omp-remote", local: input.distBinary, installed: input.remoteBinary, staged: "omp-remote" },
	];
	if (input.sidecarBinary !== undefined) {
		binaries.push({
			label: "omp-remote-sidecar",
			local: input.sidecarBinary,
			installed: SIDECAR_BINARY,
			staged: "omp-remote-sidecar",
		});
	}
	if (input.toolsBinary !== undefined) {
		binaries.push({
			label: "omp-remote-tools",
			local: input.toolsBinary,
			installed: TOOLS_BINARY,
			staged: "omp-remote-tools",
		});
	}
	for (const binary of binaries) {
		throwIfAborted(context.options.signal);
		await stageBinary({ context, conn, stage, binary, uploadTimeoutMs });
	}

	context.reporter.emit("upload", "start", "uploading the uk-forward profile templates");
	await conn.rsync(`${input.templatesDir}/`, `${stage}/templates`, {
		label: "profile templates",
		timeoutMs: uploadTimeoutMs,
	});
	if (input.serverConfig !== undefined) {
		await writeRemoteText(
			conn,
			`${stage}/config.yaml`,
			input.serverConfig,
			"cannot upload the server config",
			"upload",
		);
	}
	context.reporter.done("upload", "binaries checksum-verified; profile templates uploaded");
}

// ---------------------------------------------------------------------------
// Install: mTLS material and tokens
// ---------------------------------------------------------------------------

interface InstallPki {
	stateDir: string;
	caPem: string;
	caKey: string;
	clientCrt: string;
	clientKey: string;
	clientCsr: string;
	serial: string;
	clientExt: string;
	serverExt: string;
	tokenFile: string;
	token: string;
	serverKeyRemote: string;
	serverCsrRemote: string;
	serverCsrLocal: string;
	serverCrtLocal: string;
}

async function assertNonEmptyFile(file: string, label: string): Promise<void> {
	let size = 0;
	try {
		size = (await fs.stat(file)).size;
	} catch {
		throw new ConnectError(`openssl did not produce ${label}`, "cert");
	}
	if (size === 0) throw new ConnectError(`openssl produced an empty ${label}`, "cert");
}

async function runOpenSSL(context: ConnectContext, args: string[], label: string): Promise<void> {
	const result = await context.runner.exec(context.options.opensslPath ?? DEFAULT_OPENSSL_PATH, args, {
		timeoutMs: context.options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
	});
	if (result.exitCode !== 0) {
		const detail = detailOf(context.redactor.redact(combinedOutput(result)));
		throw new ConnectError(`${label}${detail.length > 0 ? `: ${detail}` : ""}`, "cert");
	}
}

function certificateExtension(kind: "client" | "server", host: string): string {
	if (kind === "client") {
		return ["basicConstraints=CA:FALSE", "keyUsage=digitalSignature", "extendedKeyUsage=clientAuth", ""].join("\n");
	}
	const san = isIP(host) !== 0 ? `IP:${host}` : `DNS:${host}`;
	return [
		"basicConstraints=CA:FALSE",
		"keyUsage=digitalSignature",
		"extendedKeyUsage=serverAuth",
		`subjectAltName=${san}`,
		"",
	].join("\n");
}

/** Create (or reuse) the local offline CA, then issue this device's certificate. */
async function prepareLocalPki(context: ConnectContext, publicHost: string): Promise<InstallPki> {
	await fs.mkdir(context.remoteHome, { recursive: true, mode: 0o700 });
	await fs.chmod(context.remoteHome, 0o700).catch(() => {});
	const stateDir = path.join(context.remoteHome, context.id);
	await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
	await fs.chmod(stateDir, 0o700).catch(() => {});
	const pki: InstallPki = {
		stateDir,
		caPem: path.join(stateDir, "ca.pem"),
		caKey: path.join(stateDir, "ca.key"),
		clientCrt: path.join(stateDir, "client.crt"),
		clientKey: path.join(stateDir, "client.key"),
		clientCsr: path.join(context.tempDir, "client.csr"),
		serial: path.join(stateDir, "ca.srl"),
		clientExt: path.join(context.tempDir, "client.ext"),
		serverExt: path.join(context.tempDir, "server.ext"),
		tokenFile: context.options.tokenFile === undefined ? path.join(stateDir, "model.token") : "",
		token: "",
		serverKeyRemote: "",
		serverCsrRemote: "",
		serverCsrLocal: path.join(context.tempDir, "server.csr"),
		serverCrtLocal: path.join(context.tempDir, "server.crt"),
	};

	// Track every local file this run may create or replace before touching it.
	for (const file of [pki.caPem, pki.caKey, pki.clientCrt, pki.clientKey]) {
		await context.tx.track(file);
	}

	const caPresent = await fileExists(pki.caPem);
	const caKeyPresent = await fileExists(pki.caKey);
	if (caPresent !== caKeyPresent) {
		throw new ConnectError(
			`local CA is incomplete (${caPresent ? "ca.pem without ca.key" : "ca.key without ca.pem"}); remove ${stateDir} to regenerate`,
			"cert",
		);
	}
	if (!caPresent) {
		await runOpenSSL(
			context,
			["genpkey", "-algorithm", "ED25519", "-out", pki.caKey],
			"cannot generate the local CA key",
		);
		await runOpenSSL(
			context,
			[
				"req",
				"-x509",
				"-new",
				"-key",
				pki.caKey,
				"-days",
				"3650",
				"-subj",
				`/CN=omp-remote-${context.id}-ca`,
				"-addext",
				"basicConstraints=critical,CA:TRUE",
				"-addext",
				"keyUsage=critical,keyCertSign,cRLSign",
				"-out",
				pki.caPem,
			],
			"cannot generate the local CA certificate",
		);
		await fs.chmod(pki.caKey, SECRET_MODE);
		await fs.chmod(pki.caPem, PUBLIC_MODE);
	}
	await assertNonEmptyFile(pki.caPem, "CA certificate");
	await assertNonEmptyFile(pki.caKey, "CA key");

	await fs.writeFile(pki.clientExt, certificateExtension("client", publicHost), { mode: SECRET_MODE });
	await fs.writeFile(pki.serverExt, certificateExtension("server", publicHost), { mode: SECRET_MODE });

	// Rotate the device certificate on every connect; the CA stays stable so
	// the server accepts it without touching the client CA bundle.
	await runOpenSSL(
		context,
		["genpkey", "-algorithm", "ED25519", "-out", pki.clientKey],
		"cannot generate the client key",
	);
	await runOpenSSL(
		context,
		["req", "-new", "-key", pki.clientKey, "-subj", `/CN=${context.id}`, "-out", pki.clientCsr],
		"cannot create the client CSR",
	);
	await runOpenSSL(
		context,
		[
			"x509",
			"-req",
			"-in",
			pki.clientCsr,
			"-CA",
			pki.caPem,
			"-CAkey",
			pki.caKey,
			"-CAserial",
			pki.serial,
			"-CAcreateserial",
			"-days",
			"90",
			"-sha256",
			"-extfile",
			pki.clientExt,
			"-out",
			pki.clientCrt,
		],
		"cannot sign the client certificate",
	);
	await fs.chmod(pki.clientKey, SECRET_MODE);
	await fs.chmod(pki.clientCrt, PUBLIC_MODE);
	await assertNonEmptyFile(pki.clientKey, "client key");
	await assertNonEmptyFile(pki.clientCrt, "client certificate");

	if (context.options.tokenFile !== undefined) {
		const resolved = await resolveToken(context.options.tokenFile, context.env, context.homeDir);
		pki.tokenFile = resolved.file;
		pki.token = resolved.token;
	} else {
		await context.tx.track(pki.tokenFile);
		if (await fileExists(pki.tokenFile)) {
			try {
				pki.token = await readTokenFile(pki.tokenFile, { homeDir: context.homeDir });
			} catch (error) {
				throw new ConnectError(errorText(error), "cert", { cause: error });
			}
		} else {
			pki.token = randomBytes(32).toString("base64url");
			await writeLocalFile(pki.tokenFile, `${pki.token}\n`, SECRET_MODE);
		}
	}
	context.redactor.add(pki.token);
	return pki;
}

/** Generate the server key/CSR on the host, sign it locally with the offline CA. */
async function issueServerCertificate(input: {
	context: ConnectContext;
	conn: SshConnection;
	pki: InstallPki;
	stage: string;
	publicHost: string;
}): Promise<void> {
	const { context, conn, pki, stage, publicHost } = input;
	pki.serverKeyRemote = `${stage}/server.key`;
	pki.serverCsrRemote = `${stage}/server.csr`;
	await conn.must(
		`umask 077; openssl genpkey -algorithm ED25519 -out ${quoteShellWord(pki.serverKeyRemote)} && ` +
			`openssl req -new -key ${quoteShellWord(pki.serverKeyRemote)} -subj ${quoteShellWord(
				`/CN=${publicHost}`,
			)} -out ${quoteShellWord(pki.serverCsrRemote)}`,
		"cannot generate the server key/CSR on the relay",
		"cert",
	);
	const csr = await conn.must(`cat ${quoteShellWord(pki.serverCsrRemote)}`, "cannot read the server CSR", "cert");
	if (csr.stdout.trim().length === 0) throw new ConnectError("relay generated an empty server CSR", "cert");
	await fs.writeFile(pki.serverCsrLocal, csr.stdout, { mode: SECRET_MODE });

	await runOpenSSL(
		context,
		[
			"x509",
			"-req",
			"-in",
			pki.serverCsrLocal,
			"-CA",
			pki.caPem,
			"-CAkey",
			pki.caKey,
			"-CAserial",
			pki.serial,
			"-CAcreateserial",
			"-days",
			"365",
			"-sha256",
			"-extfile",
			pki.serverExt,
			"-out",
			pki.serverCrtLocal,
		],
		"cannot sign the server certificate",
	);
	await assertNonEmptyFile(pki.serverCrtLocal, "server certificate");
	const serverCert = await fs.readFile(pki.serverCrtLocal, "utf8");
	await writeRemoteText(
		conn,
		`${stage}/server.crt`,
		serverCert,
		"cannot upload the signed server certificate",
		"cert",
	);
}

// ---------------------------------------------------------------------------
// Install: systemd files, backup and rollback
// ---------------------------------------------------------------------------

interface InstallPlan {
	binary: string;
	unit: string;
	dropin: string;
	envFile: string;
	config: string;
	tlsDir: string;
	serverCrt: string;
	serverKey: string;
	clientCa: string;
}

function installPlanFor(id: string, remoteBinary: string): InstallPlan {
	return {
		binary: remoteBinary,
		unit: DEFAULT_REMOTE_UNIT,
		dropin: DEFAULT_REMOTE_DROPIN,
		envFile: `/etc/omp-remote/client-${id}.env`,
		config: DEFAULT_REMOTE_CONFIG,
		tlsDir: DEFAULT_REMOTE_TLS_DIR,
		serverCrt: `${DEFAULT_REMOTE_TLS_DIR}/server.crt`,
		serverKey: `${DEFAULT_REMOTE_TLS_DIR}/server.key`,
		clientCa: `${DEFAULT_REMOTE_TLS_DIR}/client-ca.pem`,
	};
}

interface SidecarPlan {
	brokerToken: string;
	gatewayToken: string;
}

interface ToolsPlan {
	port: number;
	bridgeToken: string;
	execToken: string;
	clientToken: string;
	clientTokenEnv: string;
	path: string;
}

interface ToolsInstallInput {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	plan: ToolsPlan;
	serviceUser: string;
	serviceHome: string;
	toolsBinary: string;
}

function renderToolsConfig(plan: ToolsPlan): string {
	return JSON.stringify(
		{
			bind: `127.0.0.1:${plan.port}`,
			tokenEnv: "OMP_REMOTE_TOOLS_BRIDGE_TOKEN",
			execTokenEnv: "OMP_REMOTE_TOOLS_EXEC_TOKEN",
			heartbeatMs: 20_000,
			helloTimeoutMs: 5_000,
			jobTimeoutMs: 30_000,
			maxOutputBytes: 262_144,
			maxConcurrentJobs: 4,
			maxBodyBytes: 65_536,
		},
		null,
		2,
	) + "\n";
}

function renderToolsEnv(plan: ToolsPlan): string {
	return [
		"# Managed by omp remote-models connect. Mode 600; never commit.",
		`OMP_REMOTE_TOOLS_CONFIG=${TOOLS_CONFIG}`,
		`OMP_REMOTE_TOOLS_BRIDGE_TOKEN=${envFileValue(plan.bridgeToken)}`,
		`OMP_REMOTE_TOOLS_EXEC_TOKEN=${envFileValue(plan.execToken)}`,
		"",
	].join("\n");
}

function renderToolsUnit(input: { user: string; home: string; binary: string }): string {
	return renderSidecarUnit({
		description: "OMP remote-models tool broker (reverse tool bridge)",
		user: input.user,
		home: input.home,
		execStart: input.binary,
		environmentFile: TOOLS_ENV,
	});
}

async function installTools(input: ToolsInstallInput): Promise<void> {
	const { conn, stage, plan, serviceUser, serviceHome, toolsBinary } = input;
	const q = quoteShellWord;
	await writeRemoteText(conn, `${stage}/omp-remote-tools.service`, renderToolsUnit({
		user: serviceUser,
		home: serviceHome.replace(/\/+$/, ""),
		binary: TOOLS_BINARY,
	}), "cannot upload the tools broker unit", "install");
	await writeRemoteText(conn, `${stage}/tools.json`, renderToolsConfig(plan), "cannot upload the tools broker config", "install");
	await writeRemoteText(conn, `${stage}/tools.env`, renderToolsEnv(plan), "cannot upload the tools broker env", "install");
	await conn.sudoExec(
		`install -D -m 0755 ${q(`${stage}/omp-remote-tools`)} ${q(TOOLS_BINARY)}`,
		"cannot install the tools broker binary",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/omp-remote-tools.service`)} ${q(TOOLS_UNIT)}`,
		"cannot install the tools broker unit",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(serviceUser)} ${q(`${stage}/tools.json`)} ${q(TOOLS_CONFIG)}`,
		"cannot install the tools broker config",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 ${q(`${stage}/tools.env`)} ${q(TOOLS_ENV)}`,
		"cannot install the tools broker env",
		"install",
	);
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd for the tools broker", "install");
	await conn.sudoExec(`systemctl enable --now ${TOOLS_SERVICE}`, "cannot start the tools broker", "install");
	await waitForTcp(conn, plan.port);
}

async function removeTools(conn: SshConnection): Promise<void> {
	await conn.exec(
		`${conn.sudo}systemctl disable --now ${TOOLS_SERVICE} >/dev/null 2>&1 || true; ` +
			`${conn.sudo}rm -f ${quoteShellWord(TOOLS_UNIT)} ${quoteShellWord(TOOLS_CONFIG)} ${quoteShellWord(TOOLS_ENV)} ${quoteShellWord(TOOLS_BINARY)}; ` +
			`${conn.sudo}systemctl daemon-reload >/dev/null 2>&1 || true`,
	);
}

interface SidecarInstallInput {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	plan: SidecarPlan;
	serviceUser: string;
	serviceHome: string;
	sidecarBinary: string;
}

function renderSidecarUnit(input: {
	description: string;
	user: string;
	home: string;
	execStart: string;
	environmentFile?: string;
}): string {
	const lines = [
		"[Unit]",
		`Description=${input.description}`,
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		`User=${input.user}`,
		`Environment=HOME=${input.home}`,
	];
	if (input.environmentFile !== undefined) lines.push(`EnvironmentFile=${input.environmentFile}`);
	lines.push(
		`ExecStart=${input.execStart}`,
		"Restart=always",
		"RestartSec=2",
		"",
		"LimitCORE=0",
		"MemorySwapMax=0",
		"PrivateTmp=true",
		"UMask=0077",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"PrivateDevices=true",
		// getifaddrs() opens AF_NETLINK on Linux (Bun/Node interface enumeration).
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
		"CapabilityBoundingSet=",
		"AmbientCapabilities=",
		"UnsetEnvironment=PI_REQ_DEBUG",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	);
	return lines.join("\n");
}

function renderSidecarEnv(plan: SidecarPlan): string {
	return [
		"# Managed by omp remote-models connect. Mode 600; never commit.",
		"OMP_AUTH_BROKER_URL=http://127.0.0.1:8788",
		`OMP_AUTH_BROKER_TOKEN=${envFileValue(plan.brokerToken)}`,
		"",
	].join("\n");
}

async function waitForTcp(conn: SshConnection, port: number): Promise<void> {
	const result = await conn.exec(
		`i=0; while [ $i -lt 100 ]; do if ss -ltn 2>/dev/null | grep -Eq '[.:]${port}[[:space:]]'; then exit 0; fi; i=$((i+1)); sleep 0.2; done; exit 1`,
	);
	if (result.exitCode !== 0) {
		throw new ConnectError(`loopback sidecar port ${port} did not start listening`, "install");
	}
}

async function installSidecar(input: SidecarInstallInput): Promise<void> {
	const { context, conn, stage, plan, serviceUser, serviceHome, sidecarBinary } = input;
	const q = quoteShellWord;
	const home = serviceHome.replace(/\/+$/, "");
	const brokerUnit = renderSidecarUnit({
		description: "OMP auth-broker sidecar (loopback credential vault)",
		user: serviceUser,
		home,
		execStart: `${sidecarBinary} auth-broker serve --bind=127.0.0.1:8788`,
	});
	const gatewayUnit = renderSidecarUnit({
		description: "OMP auth-gateway sidecar (loopback credential proxy)",
		user: serviceUser,
		home,
		execStart: `${sidecarBinary} auth-gateway serve --bind=127.0.0.1:8787`,
		environmentFile: SIDECAR_ENV,
	});
	await writeRemoteText(conn, `${stage}/sidecar-broker.service`, brokerUnit, "cannot upload the sidecar broker unit", "install");
	await writeRemoteText(conn, `${stage}/sidecar-gateway.service`, gatewayUnit, "cannot upload the sidecar gateway unit", "install");
	await writeRemoteText(conn, `${stage}/sidecar.env`, renderSidecarEnv(plan), "cannot upload the sidecar env", "install");
	await writeRemoteText(conn, `${stage}/auth-broker.token`, `${plan.brokerToken}\n`, "cannot upload the broker token", "install");
	await writeRemoteText(conn, `${stage}/auth-gateway.token`, `${plan.gatewayToken}\n`, "cannot upload the gateway token", "install");

	await conn.sudoExec(
		`install -D -m 0755 ${q(`${stage}/omp-remote-sidecar`)} ${q(SIDECAR_BINARY)}`,
		"cannot install the sidecar binary",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/sidecar-broker.service`)} ${q(SIDECAR_BROKER_UNIT)}`,
		"cannot install the sidecar broker unit",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/sidecar-gateway.service`)} ${q(SIDECAR_GATEWAY_UNIT)}`,
		"cannot install the sidecar gateway unit",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 ${q(`${stage}/sidecar.env`)} ${q(SIDECAR_ENV)}`,
		"cannot install the sidecar env",
		"install",
	);
	await conn.sudoExec(
		`install -d -m 0700 -o ${q(serviceUser)} ${q(`${home}/.omp`)}`,
		"cannot create the sidecar state directory",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(serviceUser)} ${q(`${stage}/auth-broker.token`)} ${q(`${home}/.omp/auth-broker.token`)}`,
		"cannot install the broker token",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(serviceUser)} ${q(`${stage}/auth-gateway.token`)} ${q(`${home}/.omp/auth-gateway.token`)}`,
		"cannot install the gateway token",
		"install",
	);
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd for the sidecar", "install");
	await conn.sudoExec(`systemctl enable --now ${SIDECAR_BROKER_SERVICE}`, "cannot start the sidecar broker", "install");
	await waitForTcp(conn, 8788);
	await conn.sudoExec(`systemctl enable --now ${SIDECAR_GATEWAY_SERVICE}`, "cannot start the sidecar gateway", "install");
	await waitForTcp(conn, 8787);
}

async function removeSidecar(conn: SshConnection): Promise<void> {
	await conn.exec(
		`${conn.sudo}systemctl disable --now ${SIDECAR_GATEWAY_SERVICE} ${SIDECAR_BROKER_SERVICE} >/dev/null 2>&1 || true; ` +
			`${conn.sudo}rm -f ${quoteShellWord(SIDECAR_GATEWAY_UNIT)} ${quoteShellWord(SIDECAR_BROKER_UNIT)} ${quoteShellWord(SIDECAR_ENV)} ${quoteShellWord(SIDECAR_BINARY)}; ` +
			`${conn.sudo}systemctl daemon-reload >/dev/null 2>&1 || true`,
	);
}

function defaultTokenEnv(id: string): string {
	return `OMP_REMOTE_CLIENT_TOKEN_${id.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}`;
}

/**
 * getifaddrs() enumerates interfaces through an AF_NETLINK socket on Linux.
 * Units that pin RestrictAddressFamilies must allow it or Bun/Node fail to
 * enumerate interfaces (the tools broker hits this); append it to profile
 * templates that predate the requirement.
 */
function ensureNetlinkAddressFamily(unit: string): string {
	return unit.replace(
		/^(RestrictAddressFamilies=)([^\r\n]*)(\r?)$/m,
		(line: string, prefix: string, families: string, cr: string) => {
			if (families.split(/\s+/).includes("AF_NETLINK")) return line;
			const trimmed = families.trim();
			return trimmed.length === 0 ? `${prefix}AF_NETLINK${cr}` : `${prefix}${trimmed} AF_NETLINK${cr}`;
		},
	);
}

function renderUnit(template: string, input: { user: string; home: string; binary: string }): string {
	if (!template.includes("ExecStart=")) {
		throw new ConnectError("systemd unit template has no ExecStart line", "install");
	}
	const rendered = template
		.replaceAll("<omp-user>", input.user)
		.replaceAll("<service-home>", input.home)
		.replaceAll("<omp-remote-binary>", input.binary);
	const execStart = rendered.split(/\r?\n/).find(line => line.trim().startsWith("ExecStart=")) ?? "";
	if (execStart.includes("<")) {
		throw new ConnectError("systemd unit template has an unfilled placeholder on ExecStart", "install");
	}
	return ensureNetlinkAddressFamily(rendered);
}

function renderDropin(plan: InstallPlan): string {
	return [
		"[Service]",
		"# Reset the profile's required remote.env so a fresh host can start without it.",
		"EnvironmentFile=",
		"EnvironmentFile=-/etc/omp-remote/remote.env",
		`EnvironmentFile=-${plan.envFile}`,
		"",
	].join("\n");
}

function envFileValue(value: string): string {
	if (CONTROL_CHARS.test(value)) {
		throw new ConnectError("server environment values must not contain control characters", "install");
	}
	if (SHELL_SAFE.test(value) && !value.includes("'") && !value.includes('"')) return value;
	return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function renderEnvFile(tokenEnv: string, token: string, extra: Record<string, string> | undefined): string {
	const lines = ["# Managed by omp remote-models connect. Mode 600; never commit."];
	lines.push(`${tokenEnv}=${envFileValue(token)}`);
	if (extra !== undefined) {
		for (const [name, value] of Object.entries(extra)) {
			if (!ENV_NAME.test(name)) throw new ConnectError(`invalid serverEnv name ${JSON.stringify(name)}`, "install");
			if (name === tokenEnv) {
				throw new ConnectError(`serverEnv must not redefine the device token variable ${tokenEnv}`, "install");
			}
			lines.push(`${name}=${envFileValue(value)}`);
		}
	}
	return `${lines.join("\n")}\n`;
}

interface RemoteBackup {
	dir: string;
	files: Array<{ path: string; name: string }>;
	before: ServiceState;
}

/** Snapshot every file the install may replace. Missing files roll back by removal. */
async function backupRemoteFiles(
	conn: SshConnection,
	stage: string,
	paths: readonly string[],
	before: ServiceState,
): Promise<RemoteBackup> {
	const backup: RemoteBackup = { dir: `${stage}/backup`, files: [], before };
	const lines = [`umask 077; mkdir -p ${quoteShellWord(backup.dir)}`];
	paths.forEach((file, index) => {
		const name = String(index);
		backup.files.push({ path: file, name });
		lines.push(
			`if [ -e ${quoteShellWord(file)} ]; then ${conn.sudo}cp -a ${quoteShellWord(file)} ${quoteShellWord(
				`${backup.dir}/${name}`,
			)}; fi`,
		);
	});
	const script = lines.join("\n");
	const result = await conn.exec(script);
	if (result.exitCode !== 0) {
		const text = detailOf(result.stderr.trim());
		throw new ConnectError(`cannot back up the existing relay files${text.length > 0 ? `: ${text}` : ""}`, "install");
	}
	return backup;
}

/** Restore the snapshot; returns true only when every step succeeded. */
async function rollbackRemoteFiles(conn: SshConnection, backup: RemoteBackup): Promise<boolean> {
	const lines = ["ok=1"];
	for (const file of backup.files) {
		const source = `${backup.dir}/${file.name}`;
		lines.push(
			`if [ -e ${quoteShellWord(source)} ]; then ${conn.sudo}cp -a ${quoteShellWord(source)} ${quoteShellWord(
				file.path,
			)} || ok=0; else ${conn.sudo}rm -f ${quoteShellWord(file.path)} || ok=0; fi`,
		);
	}
	lines.push(`${conn.sudo}systemctl daemon-reload || true`);
	if (backup.before.active) {
		lines.push(`${conn.sudo}systemctl restart ${REMOTE_SERVICE} || ok=0`);
	} else {
		lines.push(`${conn.sudo}systemctl stop ${REMOTE_SERVICE} >/dev/null 2>&1 || true`);
		lines.push(`${conn.sudo}systemctl disable ${REMOTE_SERVICE} >/dev/null 2>&1 || true`);
	}
	if (backup.before.enabled) {
		lines.push(`${conn.sudo}systemctl enable ${REMOTE_SERVICE} >/dev/null 2>&1 || true`);
	}
	lines.push("exit $ok");
	const result = await conn.exec(lines.join("\n"));
	return result.exitCode === 0;
}

async function writeInstallStageFiles(input: {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	plan: InstallPlan;
	unitTemplate: string;
	serviceUser: string;
	serviceHome: string;
	tokenEnv: string;
	token: string;
	serverEnv: Record<string, string> | undefined;
	writeEnv: boolean;
	serverConfig: string | undefined;
	caPem: string;
}): Promise<void> {
	const { context, conn, stage, plan } = input;
	await writeRemoteText(
		conn,
		`${stage}/omp-remote.service`,
		renderUnit(input.unitTemplate, {
			user: input.serviceUser,
			home: input.serviceHome,
			binary: plan.binary,
		}),
		"cannot upload the systemd unit",
		"install",
	);
	await writeRemoteText(
		conn,
		`${stage}/omp-connect.conf`,
		renderDropin(plan),
		"cannot upload the systemd drop-in",
		"install",
	);
	if (input.writeEnv) {
		await writeRemoteText(
			conn,
			`${stage}/client.env`,
			renderEnvFile(input.tokenEnv, input.token, input.serverEnv),
			"cannot upload the server environment file",
			"install",
		);
	}
	if (input.serverConfig !== undefined) {
		await writeRemoteText(
			conn,
			`${stage}/config.yaml`,
			input.serverConfig,
			"cannot upload the server config",
			"install",
		);
	}
	const ca = await fs.readFile(input.caPem, "utf8");
	await writeRemoteText(conn, `${stage}/client-ca.pem`, ca, "cannot upload the client CA bundle", "install");
}

async function installStageFiles(input: {
	conn: SshConnection;
	stage: string;
	plan: InstallPlan;
	serviceUser: string;
	hasConfig: boolean;
	installEnv: boolean;
}): Promise<void> {
	const { conn, stage, plan } = input;
	const q = quoteShellWord;
	await conn.sudoExec(
		`install -D -m 0755 ${q(`${stage}/omp-remote`)} ${q(`${plan.binary}.new`)} && mv -f ${q(`${plan.binary}.new`)} ${q(plan.binary)}`,
		"cannot install the server binary",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(input.serviceUser)} ${q(`${stage}/server.key`)} ${q(plan.serverKey)}`,
		"cannot install the server key",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/server.crt`)} ${q(plan.serverCrt)}`,
		"cannot install the server certificate",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/client-ca.pem`)} ${q(plan.clientCa)}`,
		"cannot install the client CA bundle",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/omp-remote.service`)} ${q(plan.unit)}`,
		"cannot install the systemd unit",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/omp-connect.conf`)} ${q(plan.dropin)}`,
		"cannot install the systemd drop-in",
		"install",
	);
	if (input.installEnv) {
		await conn.sudoExec(
			`install -D -m 0600 ${q(`${stage}/client.env`)} ${q(plan.envFile)}`,
			"cannot install the server environment file",
			"install",
		);
	}
	if (input.hasConfig) {
		await conn.sudoExec(
			`install -D -m 0600 -o ${q(input.serviceUser)} ${q(`${stage}/config.yaml`)} ${q(plan.config)}`,
			"cannot install the server config",
			"install",
		);
	}
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd", "install");
	await conn.sudoExec(`systemctl enable ${REMOTE_SERVICE}`, "cannot enable the relay service", "install");
	await conn.sudoExec(`systemctl restart ${REMOTE_SERVICE}`, "cannot start the relay service", "install");
}

// ---------------------------------------------------------------------------
// Install path
// ---------------------------------------------------------------------------

interface InstallInputs {
	distBinary: string;
	templatesDir: string;
	unitTemplate: string;
	sidecarBinary?: string;
	toolsBinary?: string;
	serverConfig?: string;
}

/** Egress section for a generated forward config. */
export interface GeneratedEgressConfig {
	policy: "enforce" | "monitor";
	failClosed: boolean;
	/** Allowed egress IPs/CIDRs/ASNs (`--egress pin` requires at least one). */
	allowed?: readonly string[];
	/** Gate/shared trace endpoints the relay watcher queries. */
	probeUrls?: readonly string[];
}

interface GeneratedServerConfigInput {
	id: string;
	tokenEnv: string;
	gatewayBaseUrl: string;
	gatewayTokenEnv?: string;
	tools?: ToolsPlan;
	egress?: GeneratedEgressConfig;
}

function renderGeneratedEgress(egress: GeneratedEgressConfig | undefined): string {
	if (egress === undefined || egress.policy === "monitor") {
		return "    egress:\n      policy: monitor\n      failClosed: false\n";
	}
	const allowed = egress.allowed ?? [];
	const probeUrls = egress.probeUrls ?? [];
	if (allowed.length === 0 || probeUrls.length === 0) {
		throw new ConnectError("enforce egress requires at least one allowed entry and one probe URL", "install");
	}
	const lines = [
		"    egress:",
		"      policy: enforce",
		`      failClosed: ${egress.failClosed === true ? "true" : "false"}`,
		"      probeUrls:",
	];
	for (const url of probeUrls) lines.push(`        - ${JSON.stringify(url)}`);
	lines.push("      allowed:");
	for (const entry of allowed) lines.push(`        - ${JSON.stringify(entry)}`);
	return `${lines.join("\n")}\n`;
}

/** The managed forward/pi-native config a first install can generate itself. */
export function buildGeneratedServerConfig(input: GeneratedServerConfigInput): string {
	const auth = input.gatewayTokenEnv === undefined
		? "    auth:\n      type: none\n"
		: `    auth:\n      type: bearer\n      tokenEnv: ${input.gatewayTokenEnv}\n`;
	const tools = input.tools === undefined
		? "tools:\n  enabled: false\n"
		: `tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: ws://127.0.0.1:${input.tools.port}/v1/tools/bridge
  clients:
    - id: ${input.id}
      tokenEnv: ${input.tools.clientTokenEnv}
  upstreamTokenEnv: OMP_REMOTE_TOOLS_BRIDGE_TOKEN
`;
	return `# managed by /remote-models connect
version: 1
server:
  listen: 0.0.0.0:443
  tls:
    certPath: ${DEFAULT_REMOTE_TLS_DIR}/server.crt
    keyPath: ${DEFAULT_REMOTE_TLS_DIR}/server.key
    clientCaPath: ${DEFAULT_REMOTE_TLS_DIR}/client-ca.pem
    requireClientCert: true
  auth:
    mode: mtls+bearer
    clients:
      - id: ${input.id}
        tokenEnv: ${input.tokenEnv}
  limits:
    maxBodyBytes: 33554432
    maxConcurrentStreams: 8
    requestsPerMinute: 120
    upstreamTimeoutMs: 600000
upstreams:
  - id: gateway
    type: forward
    wire: pi-native
    baseUrl: ${input.gatewayBaseUrl}
${auth}    models:
      source: discover
${renderGeneratedEgress(input.egress)}${tools}`;
}

async function prepareInstallInputs(
	options: ConnectOptions,
	env: Record<string, string | undefined>,
): Promise<InstallInputs> {
	const distBinary = options.distBinary ?? defaultDistBinary();
	const templatesDir = options.templatesDir ?? defaultTemplatesDir();
	await requireLocalFile(distBinary, "server binary");
	await requireLocalDir(templatesDir, "uk-forward templates");
	const unitFile = path.join(templatesDir, "systemd", "omp-remote.service");
	await requireLocalFile(unitFile, "systemd unit template");
	const unitTemplate = await fs.readFile(unitFile, "utf8");

	const sidecarBinary =
		options.installSidecar === false ? undefined : (options.sidecarBinary ?? defaultSidecarBinary());
	if (sidecarBinary !== undefined) await requireLocalFile(sidecarBinary, "sidecarBinary");
	const toolsBinary =
		options.installTools === false
			? undefined
			: (options.toolsBinary ?? path.join(path.dirname(distBinary), "omp-remote-tools"));
	if (toolsBinary !== undefined) await requireLocalFile(toolsBinary, "toolsBinary");

	let serverConfig: string | undefined;
	if (options.serverConfigFile !== undefined) {
		const file = resolveLocalPath(options.serverConfigFile, "serverConfigFile", env);
		await requireLocalFile(file, "serverConfigFile");
		serverConfig = await fs.readFile(file, "utf8");
		if (serverConfig.trim().length === 0) {
			throw new ConnectError("serverConfigFile is empty", "missing-config");
		}
		if (/<[A-Za-z][A-Za-z0-9-]*>/.test(serverConfig)) {
			throw new ConnectError(
				"serverConfigFile still contains <placeholders>; fill the uk-forward template before connecting",
				"missing-config",
			);
		}
	}
	return {
		distBinary,
		templatesDir,
		unitTemplate,
		...(sidecarBinary === undefined ? {} : { sidecarBinary }),
		...(toolsBinary === undefined ? {} : { toolsBinary }),
		...(serverConfig === undefined ? {} : { serverConfig }),
	};
}

/**
 * Plan lines for `connect --dry-run` on an ssh target. This function performs
 * only local existence checks; every mutation described here is skipped.
 * Incomplete local CA material and a missing caller-supplied tokenFile fail
 * the dry run exactly as the real certs stage would.
 */
async function buildInstallDryRunPlan(input: {
	context: ConnectContext;
	target: SshTarget;
	resolvedHost: string;
	system: RemoteSystem;
	service: { user: string; home: string };
	publicHostname: string;
	hasConfig: boolean;
	ingress: string;
	generatedConfig: string | undefined;
	serverConfig: string | undefined;
	egress: GeneratedEgressConfig | undefined;
	tokenEnv: string;
	tokenFile: string;
	gatewayTokenPresent: boolean;
	sidecar: boolean;
	tools: boolean;
}): Promise<string[]> {
	const stateDir = path.join(input.context.remoteHome, input.context.id);
	const caPem = path.join(stateDir, "ca.pem");
	const caKey = path.join(stateDir, "ca.key");
	const caPresent = await fileExists(caPem);
	const caKeyPresent = await fileExists(caKey);
	if (caPresent !== caKeyPresent) {
		throw new ConnectError(
			`local CA is incomplete (${caPresent ? "ca.pem without ca.key" : "ca.key without ca.pem"}); remove ${stateDir} to regenerate`,
			"cert",
		);
	}
	if (input.context.options.tokenFile !== undefined) {
		await requireLocalFile(input.tokenFile, "tokenFile");
	}
	const tokenPresent = await fileExists(input.tokenFile);

	const lines: string[] = [
		`mode: ${input.hasConfig ? "upgrade of an existing relay" : "first install"} (dry-run: nothing is uploaded, installed, started, or written)`,
		`ssh: ${input.target.destination} resolved to ${input.resolvedHost}; ${input.system.os} ${input.system.arch}${
			input.system.version === undefined ? "" : ` (${input.system.version})`
		}; login ${input.system.user}${
			input.service.user === input.system.user ? "" : `, service user ${input.service.user}`
		}; passwordless sudo confirmed`,
		`endpoint: ${input.context.baseUrl}`,
		`443: ${input.ingress}`,
	];

	if (input.generatedConfig !== undefined) {
		const pinned = input.egress?.policy === "enforce";
		lines.push(
			`config: would generate ${DEFAULT_REMOTE_CONFIG} (managed forward/pi-native; egress ${
				pinned ? "enforce + failClosed" : "monitor"
			})`,
		);
		if (pinned) {
			lines.push(
				`egress: allowed ${input.egress?.allowed?.join(", ") ?? ""}; probe ${input.egress?.probeUrls?.join(", ") ?? ""}`,
			);
		}
	} else if (input.serverConfig !== undefined) {
		lines.push(`config: would install the supplied server config at ${DEFAULT_REMOTE_CONFIG} (egress unchanged)`);
	} else {
		lines.push(`config: would keep the existing ${DEFAULT_REMOTE_CONFIG} unchanged (egress unchanged)`);
	}

	lines.push(
		`certificates: ${caPresent ? "reuse" : "create"} the local CA at ${stateDir}; rotate the device client certificate; ` +
			`generate the server key on the relay and sign the server certificate for ${input.publicHostname}`,
	);
	lines.push(
		`tokens: ${tokenPresent ? "reuse" : "create"} the model bearer token at ${input.tokenFile}; ` +
			`${input.tokenEnv} is read from the 600 env file`,
	);
	lines.push(
		input.sidecar
			? "gateway: no token found; would install the loopback auth-broker/auth-gateway sidecars"
			: input.hasConfig
				? "gateway: existing relay config and gateway auth are left unchanged"
				: input.gatewayTokenPresent
					? "gateway: would reuse the existing gateway bearer token"
					: "gateway: no token available; the relay will rely on an unauthenticated loopback gateway",
	);
	lines.push(
		input.tools
			? "tools: would install the tools broker and enable the default-on bridge"
			: input.hasConfig
				? "tools: would preserve the existing bridge/tools setup"
				: "tools: bridge stays disabled",
	);
	lines.push(
		`remote files: would upload with rsync and install ${DEFAULT_REMOTE_BINARY}, ${DEFAULT_REMOTE_UNIT}, ` +
			`its drop-in, the client env and TLS files${
				input.serverConfig === undefined ? "" : `, plus ${DEFAULT_REMOTE_CONFIG}`
			} (replaced files are backed up first)`,
	);
	lines.push(
		`systemd: would daemon-reload, enable and restart ${REMOTE_SERVICE}${
			input.sidecar ? " and the sidecars" : ""
		}${input.tools ? " and the tools broker" : ""}`,
	);
	lines.push("health: would run the public healthz + mTLS smoke test");
	lines.push(
		`local: would write remotes/${input.context.id}.json (provider ${input.context.provider}) and start the local TLS proxy/provider`,
	);
	lines.push(
		"skipped in dry-run: rsync upload, local PKI/token generation, remote backups, systemd changes, health smoke and local inventory writes",
	);
	return lines;
}

async function waitForHealth(context: ConnectContext, pki: InstallPki): Promise<ProbeResult> {
	const attempts = Math.max(0, context.options.healthRetries ?? 12);
	const delayMs = Math.max(0, context.options.healthRetryDelayMs ?? 1000);
	let lastError: unknown;
	for (let attempt = 0; attempt <= attempts; attempt++) {
		throwIfAborted(context.options.signal);
		try {
			return await probeRelay({
				baseUrl: context.baseUrl,
				certs: { caFile: pki.caPem, certFile: pki.clientCrt, keyFile: pki.clientKey },
				token: pki.token,
				fetchImpl: context.fetchImpl,
				timeoutMs: context.options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS,
				signal: context.options.signal,
			});
		} catch (error) {
			if (error instanceof ConnectError && error.code === "cancelled") throw error;
			lastError = error;
			if (attempt < attempts) await sleep(delayMs);
		}
	}
	throw lastError instanceof Error ? lastError : new ConnectError("relay health check failed", "health");
}

async function assertRemoteIngressAvailable(conn: SshConnection, hasConfig: boolean): Promise<void> {
	const result = await conn.exec("ss -ltn 2>/dev/null | grep -E '[.:]443[[:space:]]' || true");
	if (result.stdout.trim().length === 0) return;
	if (hasConfig) return;
	throw new ConnectError(
		"remote port 443 is already in use; stop the other listener or move it before installing the relay",
		"install",
	);
}

async function readRemoteGatewayToken(conn: SshConnection, home: string): Promise<string | undefined> {
	const file = `${home.replace(/\/+$/, "")}/.omp/auth-gateway.token`;
	const result = await conn.exec(`test -r ${quoteShellWord(file)} && cat ${quoteShellWord(file)} || true`);
	const token = result.stdout.trim();
	return token.length > 0 ? token : undefined;
}

// ---------------------------------------------------------------------------
// Egress discovery (for `--egress pin`)
// ---------------------------------------------------------------------------

interface DiscoveredRelayEgress {
	ip: string;
	/** The probe URL whose response supplied the IP. */
	probeUrl: string;
	/** Ordered candidates: the relay's gate config, or the documented default. */
	probeUrls: string[];
	source: "gate-config" | "default-probe";
}

/** Accept only credential-free https URLs; these are written into server config. */
function safeHttpsProbeUrl(raw: string): string | undefined {
	const text = raw.trim();
	if (text.length === 0 || CONTROL_CHARS.test(text) || /\s/.test(text)) return undefined;
	let url: URL;
	try {
		url = new URL(text);
	} catch {
		return undefined;
	}
	if (url.protocol !== "https:") return undefined;
	if (url.username.length > 0 || url.password.length > 0 || url.hash.length > 0) return undefined;
	if (url.hostname.length === 0) return undefined;
	return url.href;
}

/**
 * Read an existing gate config on the relay (`$OMP_GATE_CONFIG` or
 * `~/.config/omp/gate/config.json`) and reuse its `egress.probeUrls`. This is
 * the gate/shared probe path: the generated config inherits endpoints the
 * host already trusts instead of inventing a third-party URL.
 */
export function parseGateEgressProbeUrls(text: string): string[] {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return [];
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return [];
	const egress = (parsed as Record<string, unknown>).egress;
	if (typeof egress !== "object" || egress === null || Array.isArray(egress)) return [];
	const probeUrls = (egress as Record<string, unknown>).probeUrls;
	if (!Array.isArray(probeUrls)) return [];
	const urls: string[] = [];
	for (const raw of probeUrls) {
		if (typeof raw !== "string") continue;
		const url = safeHttpsProbeUrl(raw);
		if (url !== undefined && !urls.includes(url)) urls.push(url);
		if (urls.length >= 3) break;
	}
	return urls;
}

function gateConfigReadScript(home: string): string {
	const file = `${home.replace(/\/+$/, "")}/.config/omp/gate/config.json`;
	// Single-quoted JavaScript strings keep `${...}`/`$VAR` literal for the
	// remote shell (the whole script is already wrapped in `sh -c`).
	return [
		'if [ -n "${OMP_GATE_CONFIG:-}" ] && [ -f "$OMP_GATE_CONFIG" ]; then cat "$OMP_GATE_CONFIG";',
		`elif [ -f ${quoteShellWord(file)} ]; then cat ${quoteShellWord(file)}; fi`,
	].join(" ");
}

async function readRelayGateProbeUrls(conn: SshConnection, home: string): Promise<string[]> {
	try {
		const result = await conn.exec(gateConfigReadScript(home), { timeoutMs: DEFAULT_HEALTH_TIMEOUT_MS });
		return result.exitCode === 0 ? parseGateEgressProbeUrls(result.stdout) : [];
	} catch {
		return [];
	}
}

/** One HTTPS GET over the relay's required openssl client (no curl dependency). */
function renderEgressProbeScript(rawUrl: string): string | undefined {
	const url = safeHttpsProbeUrl(rawUrl);
	if (url === undefined) return undefined;
	const parsed = new URL(url);
	const host = parsed.hostname;
	const port = parsed.port.length > 0 ? parsed.port : "443";
	const addressFamily = isIP(host);
	const authority = addressFamily === 6 ? `[${host}]:${port}` : `${host}:${port}`;
	const request =
		`GET ${parsed.pathname}${parsed.search} HTTP/1.1\r\n` +
		`host: ${parsed.host}\r\n` +
		"user-agent: omp-remote-connect\r\naccept: */*\r\nconnection: close\r\n\r\n";
	// Verify the chain and the requested identity, matching the server-side
	// fetch probe; an unverifiable answer degrades to monitor instead of
	// pinning an unauthenticated IP.
	const verify =
		addressFamily === 0
			? `-verify_hostname ${quoteShellWord(host)}`
			: `-verify_ip ${quoteShellWord(host)}`;
	const sni = addressFamily === 0 ? ` -servername ${quoteShellWord(host)}` : "";
	return (
		`printf %s ${quoteShellWord(request)} | ` +
		`openssl s_client -quiet -verify_return_error ${verify} -connect ${quoteShellWord(authority)}${sni} 2>/dev/null`
	);
}

/** Parse the egress IP from a cdn-cgi/trace body, a plain IP, or IP JSON. */
function extractEgressIp(text: string): string | undefined {
	const trimmed = text.trim();
	if (isIP(trimmed) !== 0) return trimmed;
	const trace = /^\s*ip\s*=\s*(\S+)\s*$/m.exec(text);
	if (trace !== null && isIP(trace[1]!) !== 0) return trace[1]!;
	try {
		const value = JSON.parse(trimmed) as Record<string, unknown>;
		for (const key of ["ip", "origin", "query", "address", "YourFacingIP", "yourFacingIp"]) {
			const candidate = value[key];
			if (typeof candidate === "string" && isIP(candidate.trim()) !== 0) return candidate.trim();
		}
	} catch {
		// Trace text, not JSON.
	}
	return undefined;
}

/**
 * Discover the relay's public egress IP by asking each candidate probe from
 * the relay itself. Read-only: it runs openssl over the authenticated SSH
 * control connection and never changes the host. Returns undefined when no
 * candidate answers with a well-formed IP.
 */
async function discoverRelayEgress(
	conn: SshConnection,
	homes: readonly string[],
): Promise<DiscoveredRelayEgress | undefined> {
	let gateUrls: string[] = [];
	for (const home of homes) {
		gateUrls = await readRelayGateProbeUrls(conn, home);
		if (gateUrls.length > 0) break;
	}
	const probeUrls = gateUrls.length > 0 ? gateUrls : [...DEFAULT_EGRESS_PROBE_URLS];
	const source: DiscoveredRelayEgress["source"] = gateUrls.length > 0 ? "gate-config" : "default-probe";
	for (const probeUrl of probeUrls) {
		const script = renderEgressProbeScript(probeUrl);
		if (script === undefined) continue;
		let result: ConnectExecResult;
		try {
			result = await conn.exec(script, { timeoutMs: DEFAULT_HEALTH_TIMEOUT_MS });
		} catch {
			continue;
		}
		if (result.exitCode !== 0) continue;
		const ip = extractEgressIp(result.stdout);
		if (ip !== undefined) return { ip, probeUrl, probeUrls, source };
	}
	return undefined;
}

async function installRemote(input: {
	context: ConnectContext;
	conn: SshConnection;
	target: SshTarget;
	existing: ExistingRemote | undefined;
	callbacks: ConnectCallbacks;
	inputs: InstallInputs;
}): Promise<ConnectOutcome> {
	const { context, conn, target, existing, callbacks, inputs } = input;
	const options = context.options;
	const reporter = context.reporter;
	const plan = installPlanFor(context.id, options.remoteBinary ?? DEFAULT_REMOTE_BINARY);
	const tokenEnv = options.serverTokenEnv ?? defaultTokenEnv(context.id);
	if (!ENV_NAME.test(tokenEnv)) {
		throw new ConnectError(
			`serverTokenEnv must be an environment variable name, got ${JSON.stringify(tokenEnv)}`,
			"install",
		);
	}

	let stage: string | undefined;
	let backup: RemoteBackup | undefined;
	let before: ServiceState = { active: false, enabled: false };
	let localMutated = false;
	let pki: InstallPki | undefined;
	let sidecarPlan: SidecarPlan | undefined;
	let sidecarInstalled = false;
	let toolsPlan: ToolsPlan | undefined;
	let toolsInstalled = false;

	try {
		// -- ssh ---------------------------------------------------------------
		reporter.start("ssh", `resolving ${target.destination} through the system ssh client`);
		const resolvedHost = await conn.resolveHost();
		reporter.emit("ssh", "start", `host resolved to ${resolvedHost}; authenticating`);
		await conn.ensureAuth(callbacks);
		reporter.emit("ssh", "start", "authentication ready; inspecting OS, sudo and service user");
		throwIfAborted(options.signal);

		const publicHost = normalizePublicHost(options.publicHost ?? resolvedHost);
		const publicHostname = new URL(`https://${publicHost}`).hostname;
		context.baseUrl = new URL(`https://${publicHost}`).origin;
		if (existing?.entry.tokenEnv !== undefined && options.tokenFile === undefined) {
			context.warnings.push("existing remote used tokenEnv; this install migrates it to the generated tokenFile");
		}
		if (existing !== undefined && !sshTargetMatches(existing.entry, target, resolvedHost)) {
			throw new ConnectError(
				`remote "${context.id}" already points at a different target; remove it first`,
				"existing-remote",
			);
		}

		if (options.tokenFile !== undefined) {
			await addPermissionWarnings(context, [
				[resolveLocalPath(options.tokenFile, "tokenFile", context.env), "tokenFile"],
			]);
		}
		const system = await inspectRemoteSystem(conn);
		await checkSudo(conn, system);
		const service = await resolveServiceUser(conn, system, options.serviceUser);
		reporter.emit("ssh", "start", "checking existing relay configuration and install plan");
		const hasConfig = await remoteConfigExists(conn);
		await assertRemoteIngressAvailable(conn, hasConfig);
		let ingressPlan: string;
		if (!hasConfig) {
			if (options.dryRun === true) {
				ingressPlan =
					`public TCP ${publicHost}:443 probe skipped in dry-run; ` +
					"a first install would briefly bind a temporary listener on the relay";
			} else {
				await probePublicIngress({ context, conn, publicHost });
				ingressPlan = `public TCP ${publicHost}:443 reached the relay`;
			}
		} else {
			ingressPlan = "port 443 is already owned by the existing relay listener";
			if (options.dryRun === true) {
				await probeExistingPublicIngress({ context, publicHost });
				ingressPlan += "; the public TCP probe reached it";
			}
		}
		const gatewayBaseUrl = normalizeGatewayBaseUrl(
			options.serverEnv?.OMP_GATEWAY_URL?.trim() || "http://127.0.0.1:8787",
		);
		let gatewayToken = options.serverEnv?.OMP_GATEWAY_TOKEN?.trim();
		if (gatewayToken === undefined || gatewayToken.length === 0) {
			try {
				gatewayToken = await readRemoteGatewayToken(conn, service.home);
			} catch {
				gatewayToken = undefined;
			}
		}
		if (
			(gatewayToken === undefined || gatewayToken.length === 0) &&
			!hasConfig &&
			options.installSidecar !== false &&
			inputs.sidecarBinary !== undefined
		) {
			sidecarPlan = {
				brokerToken: randomBytes(32).toString("base64url"),
				gatewayToken: randomBytes(32).toString("base64url"),
			};
			gatewayToken = sidecarPlan.gatewayToken;
		}
		if (!hasConfig && options.installTools !== false && inputs.toolsBinary !== undefined) {
			const clientTokenEnv = `OMP_REMOTE_TOOLS_CLIENT_TOKEN_${context.id
				.toUpperCase()
				.replace(/[^A-Z0-9_]/g, "_")}`;
			toolsPlan = {
				port: 8789,
				bridgeToken: randomBytes(32).toString("base64url"),
				execToken: randomBytes(32).toString("base64url"),
				clientToken: randomBytes(32).toString("base64url"),
				clientTokenEnv,
				path: "/v1/tools/bridge",
			};
		}
		// `--egress pin` discovers the relay's own public egress IP before any
		// generated config exists. A failed probe degrades to monitor with an
		// explicit warning; it never writes an enforce gate with no allow-list.
		const generatedConfigApplies = inputs.serverConfig === undefined && !hasConfig;
		let egressConfig: GeneratedEgressConfig | undefined;
		if (generatedConfigApplies) {
			egressConfig = { policy: "monitor", failClosed: false };
			if (options.egress === "pin") {
				reporter.emit("ssh", "start", "probing the relay's public egress IP to pin the forward gate");
				let discovered: DiscoveredRelayEgress | undefined;
				let failure: string | undefined;
				try {
					const gateHomes = [...new Set([system.home, service.home].map(home => home.replace(/\/+$/, "")))];
					discovered = await discoverRelayEgress(conn, gateHomes);
				} catch (error) {
					failure = errorText(error);
				}
				if (discovered === undefined) {
					context.warnings.push(
						`egress pin requested but the relay's public egress IP could not be discovered${
							failure === undefined ? "" : ` (${detailOf(failure)})`
						}; generated config uses monitor and does not claim to enforce`,
					);
				} else {
					egressConfig = {
						policy: "enforce",
						failClosed: true,
						allowed: [discovered.ip],
						probeUrls: [discovered.probeUrl],
					};
					reporter.emit(
						"ssh",
						"start",
						`egress pin: ${discovered.ip} discovered with the ${discovered.source} probe`,
					);
				}
			}
		} else if (options.egress === "pin") {
			context.warnings.push(
				`--egress pin was not applied: ${
					inputs.serverConfig !== undefined
						? "the supplied server config is used as-is"
						: "the existing remote config is reused"
				}`,
			);
		}
		reporter.done(
			"ssh",
			`${system.os} ${system.arch}${system.version === undefined ? "" : ` (${system.version})`}; user ${system.user}; passwordless sudo confirmed`,
		);

		const serverEnv: Record<string, string> = { ...(options.serverEnv ?? {}) };
		if (hasConfig) {
			// Declarative upgrade: rebuild the whole client env, but seed it
			// with the tokens the existing managed config references. This
			// avoids both losing tools/gateway tokens and skipping env writes
			// that would let remote state drift.
			const existingEnv = await readRemoteEnvValues(conn, plan.envFile);
			for (const [name, value] of Object.entries(existingEnv)) {
				// The device token is rendered separately from `tokenEnv`; the
				// same key here would make renderEnvFile reject the collision.
				if (name === tokenEnv) continue;
				if (serverEnv[name] === undefined) serverEnv[name] = value;
				context.redactor.add(value);
			}
		}
		if (gatewayToken !== undefined && gatewayToken.length > 0) serverEnv.OMP_GATEWAY_TOKEN = gatewayToken;
		if (toolsPlan !== undefined) {
			serverEnv[toolsPlan.clientTokenEnv] = toolsPlan.clientToken;
			serverEnv.OMP_REMOTE_TOOLS_BRIDGE_TOKEN = toolsPlan.bridgeToken;
		}
		if (gatewayToken !== undefined) context.redactor.add(gatewayToken);
		const generatedConfig =
			inputs.serverConfig === undefined && !hasConfig
				? buildGeneratedServerConfig({
						id: context.id,
						tokenEnv,
						gatewayBaseUrl,
						...(gatewayToken === undefined || gatewayToken.length === 0
							? {}
							: { gatewayTokenEnv: "OMP_GATEWAY_TOKEN" }),
						...(toolsPlan === undefined ? {} : { tools: toolsPlan }),
						...(egressConfig === undefined ? {} : { egress: egressConfig }),
					})
				: undefined;
		const serverConfig = inputs.serverConfig ?? generatedConfig;
		before = await readServiceState(conn);

		// Validate the future inventory entry before any remote mutation.
		const stateDir = path.join(context.remoteHome, context.id);
		const tokenFile =
			options.tokenFile === undefined
				? path.join(stateDir, "model.token")
				: resolveLocalPath(options.tokenFile, "tokenFile", context.env);
		validateCandidateEntry(
			context,
			buildRemoteEntry({
				context,
				existing: existing?.entry,
				baseUrl: context.baseUrl,
				tokenFile,
				tls: {
					caFile: path.join(stateDir, "ca.pem"),
					certFile: path.join(stateDir, "client.crt"),
					keyFile: path.join(stateDir, "client.key"),
				},
				ssh: sshEntryFor(target, existing?.entry),
			}),
		);

		if (options.dryRun === true) {
			const planLines = await buildInstallDryRunPlan({
				context,
				target,
				resolvedHost,
				system,
				service,
				publicHostname,
				hasConfig,
				ingress: ingressPlan,
				generatedConfig,
				serverConfig,
				egress: egressConfig,
				tokenEnv,
				tokenFile,
				gatewayTokenPresent: gatewayToken !== undefined && gatewayToken.length > 0,
				sidecar: sidecarPlan !== undefined,
				tools: toolsPlan !== undefined,
			});
			reporter.done("ssh", "dry-run plan ready; no upload, install, or local write was performed");
			return { dryRun: true, plan: planLines };
		}

		// -- upload ------------------------------------------------------------
		reporter.start("upload", "uploading binaries and the uk-forward profile templates over rsync");
		const paths = stagePaths(context.id);
		stage = paths.stage;
		await uploadStage({
			context,
			conn,
			stage,
			distBinary: inputs.distBinary,
			remoteBinary: plan.binary,
			sidecarBinary: sidecarPlan === undefined ? undefined : inputs.sidecarBinary,
			toolsBinary: toolsPlan === undefined ? undefined : inputs.toolsBinary,
			templatesDir: inputs.templatesDir,
			serverConfig,
		});

		// -- certs -------------------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start("certs", "creating the CA, server/client certificates and bearer token");
		localMutated = true;
		pki = await prepareLocalPki(context, publicHostname);
		await issueServerCertificate({ context, conn, pki, stage, publicHost: publicHostname });
		reporter.done("certs", "mTLS material and the bearer token are ready");

		// -- install -----------------------------------------------------------
		throwIfAborted(options.signal);
		if (sidecarPlan !== undefined && inputs.sidecarBinary !== undefined) {
			reporter.emit("install", "start", "installing loopback auth-broker/auth-gateway sidecars");
			sidecarInstalled = true;
			await installSidecar({
				context,
				conn,
				stage,
				plan: sidecarPlan,
				serviceUser: service.user,
				serviceHome: service.home,
				sidecarBinary: SIDECAR_BINARY,
			});
			context.redactor.add(sidecarPlan.brokerToken);
			context.redactor.add(sidecarPlan.gatewayToken);
			reporter.emit("install", "start", "sidecars are listening on 127.0.0.1:8787 and 127.0.0.1:8788");
		}
		if (toolsPlan !== undefined && inputs.toolsBinary !== undefined) {
			toolsInstalled = true;
			await installTools({
				context,
				conn,
				stage,
				plan: toolsPlan,
				serviceUser: service.user,
				serviceHome: service.home,
				toolsBinary: TOOLS_BINARY,
			});
			context.redactor.add(toolsPlan.bridgeToken);
			context.redactor.add(toolsPlan.execToken);
			context.redactor.add(toolsPlan.clientToken);
		}
		reporter.start("install", "installing systemd files and restarting the relay service");
		await writeInstallStageFiles({
			context,
			conn,
			stage,
			plan,
			unitTemplate: inputs.unitTemplate,
			serviceUser: service.user,
			serviceHome: service.home,
			tokenEnv,
			token: pki.token,
			serverEnv,
			writeEnv: true,
			serverConfig,
			caPem: pki.caPem,
		});
		const installPaths = [
			plan.binary,
			plan.unit,
			plan.dropin,
			plan.envFile,
			plan.serverCrt,
			plan.serverKey,
			plan.clientCa,
			...(serverConfig === undefined ? [] : [plan.config]),
		];
		backup = await backupRemoteFiles(conn, stage, installPaths, before);
		await installStageFiles({
			conn,
			stage,
			plan,
			serviceUser: service.user,
			hasConfig: serverConfig !== undefined,
			installEnv: true,
		});
		reporter.done("install", "relay service restarted");

		// -- health ------------------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start("health", `waiting for https://${publicHost}/healthz and an mTLS /v1/pi/models call`);
		const probe = await waitForHealth(context, pki);
		if (!probe.ready) context.warnings.push("relay healthz reports one or more upstreams not ready");
		reporter.done("health", `healthz ok; mTLS verified; ${probe.models} model${probe.models === 1 ? "" : "s"}`);

		// -- local -------------------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start("local", `writing remotes/${context.id}.json`);
		let bridge = existing?.entry.bridge;
		if (toolsPlan !== undefined) {
			const toolsTokenFile = path.join(stateDir, "tools.token");
			await context.tx.track(toolsTokenFile);
			await writeLocalFile(toolsTokenFile, `${toolsPlan.clientToken}\n`, SECRET_MODE);
			bridge = {
				enabled: true,
				url: `wss://${publicHost}/v1/tools/bridge`,
				tokenFile: toolsTokenFile,
			};
		}
		const entry = buildRemoteEntry({
			context,
			existing: existing?.entry,
			baseUrl: context.baseUrl,
			tokenFile: pki.tokenFile,
			tls: { caFile: pki.caPem, certFile: pki.clientCrt, keyFile: pki.clientKey },
			ssh: sshEntryFor(target, existing?.entry),
			...(bridge === undefined ? {} : { bridge }),
		});
		const remoteFile = await writeRemoteEntryAtomic(entry, {
			env: context.env,
			home: context.remoteHome,
			forceProvider: options.forceProvider === true,
		});
		reporter.done("local", `remote "${context.id}" is configured`);
		context.tx.commit();

		if (sidecarPlan !== undefined) {
			context.warnings.push("installed loopback auth-broker/auth-gateway sidecars; run /remote-models login to add provider credentials");
		}
		if (serverConfig === undefined) {
			context.warnings.push(
				`reused the existing ${DEFAULT_REMOTE_CONFIG}; the client env was rebuilt with its existing tokens preserved`,
			);
		} else if (generatedConfig !== undefined) {
			const egressNote =
				egressConfig?.policy === "enforce" ? `; egress is pinned to ${egressConfig.allowed?.join(", ")}` : "";
			if (gatewayToken === undefined || gatewayToken.length === 0) {
				context.warnings.push(
					`generated a managed pi-native forward config pointing at ${gatewayBaseUrl}${egressNote}; gateway auth is unset, so no token was written`,
				);
				context.warnings.push("gateway auth is unset; the relay will report the gateway as not ready until it is configured");
			} else {
				context.warnings.push(
					`generated a managed pi-native forward config pointing at ${gatewayBaseUrl}${egressNote}; reused the relay's existing gateway token`,
				);
			}
		}
		if (probe.models === 0) {
			context.warnings.push(
				`relay model catalog is empty; run /remote-models login ${context.id} <provider> to add credentials`,
			);
		}
		if (toolsPlan === undefined && !(existing?.entry.bridge.enabled === true && existing.entry.bridge.url !== undefined)) {
			context.warnings.push(
				"tools broker was not installed; the bridge stays disabled until bridge.url and a tools token are provisioned",
			);
		}
		context.warnings.push(
			`CA private key kept locally at ${pki.caKey} (mode 600); back it up if you need to reissue certificates`,
		);
		return {
			health: {
				healthz: true,
				ready: probe.ready,
				models: probe.models,
				...(probe.serverVersion === undefined ? {} : { serverVersion: probe.serverVersion }),
			},
			remoteFile,
		};
	} catch (error) {
		let remoteOk = false;
		if (toolsInstalled) {
			await removeTools(conn).catch(() => {
				context.warnings.push("tools sidecar rollback did not complete; inspect the relay before retrying");
			});
		}
		if (sidecarInstalled) {
			await removeSidecar(conn).catch(() => {
				context.warnings.push("sidecar rollback did not complete; inspect the relay before retrying");
			});
		}
		if (backup !== undefined) {
			remoteOk = await rollbackRemoteFiles(conn, backup).catch(() => false);
			if (!remoteOk) {
				context.warnings.push(
					"remote rollback did not complete; inspect the relay and the staging backup before retrying",
				);
			}
		}
		if (localMutated) await context.tx.rollback();
		context.tx.commit();
		if (localMutated || backup !== undefined) {
			context.rolledBack = backup === undefined ? true : remoteOk;
		}
		throw error;
	} finally {
		if (stage !== undefined && conn !== undefined) {
			try {
				const cleanup = await conn.exec(`${conn.sudo}rm -rf ${quoteShellWord(stage)}`);
				if (cleanup.exitCode !== 0) {
					context.warnings.push(`remote staging directory ${stage} could not be removed; delete it manually`);
				}
			} catch {
				context.warnings.push(`remote staging directory ${stage} could not be removed; delete it manually`);
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function inferMode(raw: string): ConnectMode {
	return SCHEME_PREFIX.test(raw.trim()) ? "attach" : "install";
}

/**
 * Connect a relay and write one remote inventory entry.
 *
 * Operational failures (bad target, untrusted host key, missing config,
 * upload/health/install errors) are returned as `{ ok: false, error,
 * errorCode }`; the result also carries the full progress history and whether
 * mutated state was rolled back. Callbacks are optional and never receive
 * tokens, passwords or certificate contents.
 */
export async function connectRemote(options: ConnectOptions, callbacks: ConnectCallbacks = {}): Promise<ConnectResult> {
	const env = options.env ?? process.env;
	const reporter = new StageReporter(callbacks.onProgress);
	const redactor = new Redactor();
	const tx = new LocalTransaction();
	const warnings: string[] = [];
	let mode: ConnectMode = inferMode(options.target);
	let remoteId = options.provider ?? "";
	let provider = options.provider ?? "";
	let baseUrl = "";
	let tempDir = "";
	let context: ConnectContext | undefined;
	let conn: SshConnection | undefined;

	let resultBase = (): Omit<ConnectResult, "ok" | "error" | "errorCode"> => ({
		mode,
		remoteId: context?.id ?? remoteId,
		provider: context?.provider ?? provider,
		baseUrl: context?.baseUrl ?? baseUrl,
		stages: reporter.events,
		...(context?.rolledBack === undefined ? {} : { rolledBack: context.rolledBack }),
		warnings,
	});

	try {
		const target = parseConnectTarget(options.target);
		mode = target.kind === "attach" ? "attach" : "install";
		remoteId = sanitizeRemoteId(options.provider ?? targetSeed(target));
		provider = options.provider ?? remoteId;
		tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "omp-connect-"));
		context = {
			options,
			env,
			homeDir: homeDirFromEnv(env),
			remoteHome: remoteHomeFor(options),
			target,
			id: remoteId,
			provider,
			baseUrl: "",
			reporter,
			redactor,
			runner:
				options.runner ??
				defaultRunner({
					scriptPath: options.scriptPath ?? DEFAULT_SCRIPT_PATH,
					signal: options.signal,
				}),
			fetchImpl: options.fetchImpl ?? defaultFetch,
			tx,
			tempDir,
			warnings,
		};

		const existing = await loadExistingRemote(context);
		if (options.provider === undefined && existing !== undefined) {
			context.provider = existing.entry.provider;
			provider = existing.entry.provider;
		}
		await assertProviderAvailable(context);
		throwIfAborted(options.signal);

		let outcome: ConnectOutcome;
		if (target.kind === "attach") {
			outcome = await attachRemote(context);
		} else {
			const inputs = await prepareInstallInputs(options, env);
			conn = new SshConnection(context, target);
			outcome = await installRemote({ context, conn, target, existing, callbacks, inputs });
		}

		baseUrl = context.baseUrl;
		return {
			...resultBase(),
			ok: true,
			...(outcome.dryRun === true ? { dryRun: true } : {}),
			...(outcome.plan === undefined ? {} : { plan: outcome.plan }),
			...(outcome.remoteFile === undefined ? {} : { remoteFile: outcome.remoteFile }),
			...(outcome.health === undefined ? {} : { health: outcome.health }),
		};
	} catch (error) {
		const message = redactor.redact(errorText(error));
		reporter.fail(message);
		return {
			...resultBase(),
			ok: false,
			error: message,
			errorCode: error instanceof ConnectError ? error.code : "install",
		};
	} finally {
		if (conn !== undefined) await conn.close();
		if (tempDir.length > 0) {
			await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
		}
	}
}
