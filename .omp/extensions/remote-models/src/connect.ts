/**
 * Connect/onboard a remote-models relay from the client side (v7).
 *
 * Two target shapes are supported:
 *
 * - `https://host` — attach to an already installed relay. Nothing remote is
 *   changed; the module verifies `/healthz` and an mTLS + bearer
 *   `/v1/pi/models` call with the supplied `certFiles`/`tokenFile`, then writes
 *   one `remotes/<id>.json` through the inventory writer.
 * - `alias` / `user@host` — install or upgrade over the system SSH client.
 *   SSH config (HostName/User/Port/IdentityFile/ProxyJump) is inherited by
 *   running `ssh`/`rsync` themselves; this module never parses
 *   `~/.ssh/config`. Host-key prompts stay inside ssh: an unknown or changed
 *   key is never auto-accepted. Password authentication is only a fallback
 *   through a controlled PTY; no password ever reaches argv, the result, or
 *   a log.
 *
 * v7 install pipeline (docs/custom/uk-relay.md §5):
 *
 *   local build preflight (concurrent with the ssh preflight) → ssh preflight
 *   → upload the two precompiled binaries (`omp-relay`, `omp-auth`) and the
 *   `pi_natives` addon → generate CA/certificates/tokens → back up and stop
 *   the legacy layout, install the four `omp-relay-*` units, config, env files
 *   and TLS material → smoke → write the install manifest and the local
 *   inventory entry.
 *
 * There is no remote build step. Before uploading, connect verifies the
 * recorded sha256 of every relay/auth source input, the installed
 * `@oh-my-pi/pi-natives` version, and the artifact hashes. Uncommitted source
 * edits are detected this way. Only stale targets are built locally by
 * `bun run build:local --targets ...` (never remotely), and the upload waits
 * for that build. Binaries whose installed sha256 already matches are re-used
 * (copied on the relay) instead of re-uploaded.
 *
 * Everything is injectable for tests: `runner` (spawn/exec seam), `fetchImpl`
 * (no real network), remote home, build directory/artifact paths, `gitHead` and
 * `buildArtifacts`. Explicit `relayBinary`/`authBinary`/`addonBinary` overrides
 * (or `prebuilt: true`) skip the freshness check and local build. Tests use
 * fake hosts, fake credentials and a fake fetch; no relay is contacted.
 */
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import * as fs from "node:fs/promises";
import { createRequire } from "node:module";
import { createConnection, isIP } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import {
	addonMatchesVersion,
	addonStamps,
	defaultGitHead,
	defaultLocalArtifactBuilder,
	ensureLocalArtifacts,
	inspectLocalArtifacts,
	localArtifactPaths,
	sha256File,
	type BuildManifest,
	type LocalArtifactBuilder,
	type LocalArtifactPaths,
} from "./build";
import { inspectSecretFile } from "./file-permissions";
import {
	loadAllRemotes,
	parseRemoteEntry,
	readRemoteEntry,
	readTokenFile,
	remoteHome,
	writeRemoteEntryAtomic,
	type RemoteEntry,
	type RemoteInstallEntry,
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

/** v7 relay binary installed on the relay (0755 root:root). */
export const REMOTE_RELAY_BINARY = "/usr/local/bin/omp-relay";
/** v7 auth binary installed on the relay (0755 root:root). */
export const REMOTE_AUTH_BINARY = "/usr/local/bin/omp-auth";
/** Managed configuration directory. */
export const REMOTE_CONFIG_DIR = "/etc/omp-relay";
/** Managed edge configuration. */
export const REMOTE_CONFIG = "/etc/omp-relay/config.yaml";
/** Tools broker JSON config. */
export const REMOTE_TOOLS_CONFIG = "/etc/omp-relay/tools.json";
/** Gateway→broker URL/token env file (loaded by broker and gateway). */
export const REMOTE_AUTH_ENV = "/etc/omp-relay/auth.env";
/** Edge env file: client token, gateway token and tools upstream token. */
export const REMOTE_EDGE_ENV = "/etc/omp-relay/edge.env";
/** Tools broker env file. */
export const REMOTE_TOOLS_ENV = "/etc/omp-relay/tools.env";
/** Managed TLS directory. */
export const REMOTE_TLS_DIR = "/etc/omp-relay/tls";
/** Authoritative install manifest (0644, no secrets). */
export const REMOTE_MANIFEST = "/etc/omp-relay/install.json";
/** Dedicated service HOME (systemd StateDirectory). */
export const SERVICE_HOME = "/var/lib/omp-relay";
/** Root of the pre-migration backups. */
export const BACKUP_ROOT = "/var/lib/omp-relay/backup";
/** systemd unit directory. */
export const SYSTEMD_DIR = "/etc/systemd/system";

/** The four v7 services. */
export const REMOTE_SERVICE_EDGE = "omp-relay";
export const REMOTE_SERVICE_TOOLS = "omp-relay-tools";
export const REMOTE_SERVICE_BROKER = "omp-relay-broker";
export const REMOTE_SERVICE_GATEWAY = "omp-relay-gateway";
export const REMOTE_UNITS = [
	REMOTE_SERVICE_EDGE,
	REMOTE_SERVICE_TOOLS,
	REMOTE_SERVICE_BROKER,
	REMOTE_SERVICE_GATEWAY,
] as const;
export type RemoteUnitName = (typeof REMOTE_UNITS)[number];

/** Preferred loopback ports on a first install; reused from the manifest on upgrade. */
export const DEFAULT_PORTS = { gateway: 8787, broker: 8788, tools: 8789 } as const;
/**
 * Fixed loopback port for gateway → edge provider-metadata events. It is
 * deliberately outside DEFAULT_PORTS: only the gateway and edge talk here,
 * and the local client never dials it directly.
 */
export const PROVIDER_EVENTS_PORT = 8790;
/** How far past the preferred port connect searches for a free one. */
const PORT_SEARCH_SPAN = 1000;

/**
 * Native addon release understood by the compiled binaries: the
 * `@oh-my-pi/pi-natives` version bundled into `omp-auth`/`omp-relay`. The
 * loader reads `~/.omp/natives/<package version>/`, so derive the directory
 * from the installed package instead of keeping a second copy in this file.
 */
export const ADDON_VERSION: string = readPiNativesVersion();
export const ADDON_FILENAME = "pi_natives.linux-x64.node";

function readPiNativesVersion(): string {
	const requireFromHere = createRequire(import.meta.url);
	const candidates: string[] = [];
	try {
		candidates.push(requireFromHere.resolve("@oh-my-pi/pi-natives/package.json"));
	} catch {
		// Node's exports map hides package.json; derive it from the main entry.
	}
	try {
		const entry = requireFromHere.resolve("@oh-my-pi/pi-natives");
		candidates.push(path.resolve(path.dirname(entry), "..", "package.json"));
	} catch {
		// Installed outside a workspace tree; the repo-relative copy below is the fallback.
	}
	candidates.push(path.resolve(import.meta.dir, "../../../../packages/natives/package.json"));
	for (const candidate of candidates) {
		try {
			const pkg = JSON.parse(readFileSync(candidate, "utf8")) as { name?: unknown; version?: unknown };
			if (pkg.name !== "@oh-my-pi/pi-natives") continue;
			if (typeof pkg.version === "string" && pkg.version.trim() !== "") return pkg.version;
		} catch {
			// Try the next candidate.
		}
	}
	throw new Error(
		"cannot determine the @oh-my-pi/pi-natives version; install the workspace dependencies before using connect",
	);
}
/** Installed addon path under the service HOME. */
export function remoteAddonPath(home: string = SERVICE_HOME): string {
	return path.posix.join(home, ".omp", "natives", ADDON_VERSION, ADDON_FILENAME);
}
/** Broker bearer-token file read by `omp-auth broker` (same HOME as the units). */
export function remoteBrokerTokenPath(home: string = SERVICE_HOME): string {
	return path.posix.join(home, ".omp", "auth-broker.token");
}
/** Gateway inbound bearer-token file read by `omp-auth gateway` (same HOME as the units). */
export function remoteGatewayTokenPath(home: string = SERVICE_HOME): string {
	return path.posix.join(home, ".omp", "auth-gateway.token");
}

/** Legacy v6 layout: four known units and three binaries. */
const LEGACY_V6_UNITS = [
	"omp-remote.service",
	"omp-sidecar-broker.service",
	"omp-sidecar-gateway.service",
	"omp-remote-tools.service",
] as const;
const LEGACY_V6_BINARIES = [
	"/usr/local/bin/omp-remote",
	"/usr/local/bin/omp-remote-sidecar",
	"/usr/local/bin/omp-remote-tools",
] as const;
const LEGACY_V6_CONFIG_DIR = "/etc/omp-remote";
/** Legacy /opt tree whose units are discovered by ExecStart, never by name. */
const LEGACY_OPT_TREE = "/opt/omp-uk";

/** Mode for local secret files (token, private keys). */
const SECRET_MODE = 0o600;
/** Mode for every local certificate/CA file generated by connect (0600). */
const PUBLIC_MODE = 0o600;
/** Default per-command timeout. */
const DEFAULT_EXEC_TIMEOUT_MS = 180_000;
/**
 * Default per-file upload timeout. Compiled ~100–160 MB binaries over a slow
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
	| "build"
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
export type ConnectStageName = "build" | "ssh" | "upload" | "certs" | "install" | "health" | "local";
export type ConnectStageStatus = "start" | "done" | "error";

/** One staged progress event. Messages never contain tokens or certificate material. */
export interface ConnectProgress {
	stage: ConnectStageName;
	status: ConnectStageStatus;
	message: string;
	/** Stable short operation name for the task tree (optional). */
	label?: string;
}

/** Live byte progress for one artifact upload (rsync progress2). */
export interface TransferProgress {
	stage: "upload";
	label: string;
	transferred: number;
	total: number;
}

/** Local mTLS files supplied by the caller (attach; install generates its own). */
export interface ConnectCertFiles {
	caFile?: string;
	certFile?: string;
	keyFile?: string;
}

/** Callbacks used while connect runs. */
export interface ConnectCallbacks {
	/** Staged progress: build → ssh → upload → certs → install → health → local. */
	onProgress?: (event: ConnectProgress) => void;
	/** Byte-level rsync progress; high frequency, never persisted in `stages`. */
	onTransfer?: (progress: TransferProgress) => void;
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
	/** `/v1/pi/models` authenticated over mTLS and returned this many models. */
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

/** Loopback ports assigned to the three internal services. */
export interface ConnectPorts {
	gateway: number;
	broker: number;
	tools: number;
}

/**
 * Remote install manifest (`/etc/omp-relay/install.json`, schema 2).
 * Written only after the smoke test passes; `service.home` tells
 * `omp-relay login` which HOME to share with broker/gateway.
 */
export interface RemoteInstallManifest {
	schema: 2;
	profile: "relay";
	remoteId: string;
	binaries: { relay: string; auth: string };
	login: { command: string[] };
	service: { user: string; home: string };
	services: Record<string, string>;
	ports: Partial<ConnectPorts>;
	legacyCleanup?: { removed: string[]; backup?: string };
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
	/** Stream decoded output chunks as they arrive (rsync progress only). */
	onOutput?: (stream: "stdout" | "stderr", chunk: string) => void;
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
	/** Remote inventory home override (`OMP_REMOTE_HOME` equivalent). */
	home?: string;
	/** Local compiled relay binary; defaults to packages/remote-models/build/omp-relay. An explicit path skips the local build preflight. */
	relayBinary?: string;
	/** Local compiled auth binary; defaults to packages/remote-models/build/omp-auth. An explicit path skips the local build preflight. */
	authBinary?: string;
	/** Local `pi_natives` addon; defaults to the build-staged copy. An explicit path skips the local build preflight. */
	addonBinary?: string;
	/**
	 * Trust prebuilt artifacts: skip the manifest freshness check and local
	 * build. The addon still must carry the expected pi-natives version stamp.
	 */
	prebuilt?: boolean;
	/** Repository root used for `git rev-parse HEAD`; defaults to this checkout. */
	repoRoot?: string;
	/** Directory holding the uploadable artifacts and build.json; defaults to packages/remote-models/build. */
	buildDir?: string;
	/** Source HEAD seam; defaults to `git rev-parse HEAD` in `repoRoot`. */
	gitHead?: () => Promise<string>;
	/** Local artifact builder seam; defaults to spawning `bun run build:local`. */
	buildArtifacts?: LocalArtifactBuilder;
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
	 * Per-file upload timeout for the rsync calls that ship the ~100–160 MB
	 * binaries and addon. Defaults to 20 minutes and is deliberately separate
	 * from `timeoutMs`, which stays short for interactive ssh probes.
	 */
	uploadTimeoutMs?: number;
	/** Concurrent rsync transfers; defaults to 3 (clamped to the artifact count). */
	uploadConcurrency?: number;
	/** Health poll attempts after a restart; defaults to 12. */
	healthRetries?: number;
	/** Delay between health attempts; defaults to 1000 ms. */
	healthRetryDelayMs?: number;

	// -- Install-only inputs -------------------------------------------------
	/** systemd service user; defaults to the SSH login user (upgrades reuse the manifest user). */
	serviceUser?: string;
	/** Public HTTPS authority for the base URL; defaults to `ssh -G`'s HostName. */
	publicHost?: string;
	/**
	 * Install the loopback tools broker and enable the bridge. Defaults to
	 * true; `--bridge off` passes false and suppresses `omp-relay-tools`,
	 * `tools.json`, `tools.env` and the config `tools:` section.
	 */
	installTools?: boolean;
	/** `--keep-legacy-omp`: keep the /opt/omp-uk tree and its units (stopped/disabled). */
	keepLegacyOmp?: boolean;
	/** Preferred loopback ports; replaced by the next free port when occupied. */
	preferredPorts?: Partial<ConnectPorts>;

	// -- Egress / plan-only ---------------------------------------------------
	/**
	 * Egress gate for the generated config. `monitor` (the default on a first
	 * install) reports drift without blocking; `pin` probes the relay's public
	 * egress IP and generates an enforce + failClosed allow-list, falling back
	 * to monitor with a warning when discovery fails. On upgrade, omitting
	 * this reuses the existing managed egress block.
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

/** Repository-relative default artifact locations. */
const REMOTE_MODELS_PACKAGE_DIR = path.resolve(import.meta.dir, "../../../../packages/remote-models");
const REMOTE_MODELS_REPO_ROOT = path.resolve(REMOTE_MODELS_PACKAGE_DIR, "../..");

/**
 * Locate the native addon the compiled `omp-auth` needs. Only the build-staged
 * copy is accepted; the source tree's `packages/natives/native` cache is never
 * an upload source. The addon must carry the exact `@oh-my-pi/pi-natives`
 * version stamp, otherwise connect reports why it cannot upload it.
 */
async function findLocalAddon(paths: LocalArtifactPaths): Promise<string> {
	const candidate = paths.addon;
	let bytes: Buffer;
	try {
		bytes = await fs.readFile(candidate);
	} catch {
		throw new ConnectError(
			`native addon ${ADDON_FILENAME} is missing from the build directory (${candidate}); ` +
				"run `bun run build:local` in packages/remote-models",
			"build",
		);
	}
	if (addonMatchesVersion(bytes, ADDON_VERSION)) return candidate;
	const stamps = addonStamps(bytes);
	throw new ConnectError(
		`native addon ${candidate} is ` +
			`${stamps.length === 0 ? "unstamped" : `stamped for ${stamps.join(", ")}`}; ` +
			`expected @oh-my-pi/pi-natives ${ADDON_VERSION}. Run \`bun run build:local\` in packages/remote-models.`,
		"build",
	);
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
				const readStream = async (
					stream: ReadableStream<Uint8Array> | null,
					name: "stdout" | "stderr",
				): Promise<string> => {
					if (stream === null) return "";
					const reader = stream.getReader();
					const decoder = new TextDecoder();
					let text = "";
					try {
						for (;;) {
							const { done, value } = await reader.read();
							if (done) break;
							const chunk = decoder.decode(value, { stream: true });
							text += chunk;
							try {
								options.onOutput?.(name, chunk);
							} catch {
								// Progress callbacks are advisory; never abort the transfer.
							}
						}
						text += decoder.decode();
						return text;
					} finally {
						reader.releaseLock();
					}
				};
				const [stdout, stderr] = await Promise.all([
					readStream(proc.stdout, "stdout"),
					readStream(proc.stderr, "stderr"),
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
			.exec(
				`${input.conn.sudo}kill ${quoteShellWord(pid)} >/dev/null 2>&1 || true; ${input.conn.sudo}rm -f ${quoteShellWord(logFile)}`,
			)
			.catch(() => undefined);
	}
}

/**
 * Read-only public 443 probe for an existing (ours or legacy) listener.
 * Unlike a first install this starts nothing on the relay; it only dials the
 * already-bound public endpoint. Used by upgrades and `--dry-run`.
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
	readonly #transferCallback: ((progress: TransferProgress) => void) | undefined;

	constructor(
		callback: ((event: ConnectProgress) => void) | undefined,
		transferCallback?: ((progress: TransferProgress) => void) | undefined,
	) {
		this.#callback = callback;
		this.#transferCallback = transferCallback;
	}

	transfer(progress: TransferProgress): void {
		try {
			this.#transferCallback?.(progress);
		} catch {
			// A broken UI callback must not abort the upload.
		}
	}

	emit(stage: ConnectStageName, status: ConnectStageStatus, message: string, label?: string): void {
		const event: ConnectProgress = { stage, status, message, ...(label === undefined ? {} : { label }) };
		this.events.push(event);
		try {
			this.#callback?.(event);
		} catch {
			// A broken UI callback must not abort the install.
		}
	}

	start(stage: ConnectStageName, message: string, label?: string): void {
		this.#current = stage;
		this.emit(stage, "start", message, label);
	}

	done(stage: ConnectStageName, message: string, label?: string): void {
		if (this.#current === stage) this.#current = undefined;
		this.emit(stage, "done", message, label);
	}

	fail(message: string): void {
		if (this.#current === undefined) return;
		this.emit(this.#current, "error", message);
		this.#current = undefined;
	}

	/**
	 * Report a failure under the stage that actually failed. Upload and PKI
	 * issuance run concurrently, so `#current` can point at the other stage
	 * when one of them rejects; this keeps the error event (and the task tree)
	 * on the right stage and stops the outer catch from double-reporting it.
	 */
	failAt(stage: ConnectStageName, message: string): void {
		this.emit(stage, "error", message);
		if (this.#current === stage) this.#current = undefined;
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
 * Verify a relay: public `/healthz` plus an mTLS + bearer `/v1/pi/models` call.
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
async function addPermissionWarnings(context: ConnectContext, files: ReadonlyArray<[string, string]>): Promise<void> {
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
 * provider. The target file itself is exempt so an upgrade can keep its own
 * name.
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
		if (entry.provider.toLowerCase() === providerKey) {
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
	tls: { caFile: string; certFile: string; keyFile: string; pinFile?: string };
	ssh: RemoteSshEntry | undefined;
	bridge?: RemoteEntry["bridge"];
	install?: RemoteInstallEntry;
}): RemoteEntry {
	const tls: NonNullable<RemoteEntry["tls"]> = {
		caFile: input.tls.caFile,
		certFile: input.tls.certFile,
		keyFile: input.tls.keyFile,
	};
	if (input.tls.pinFile !== undefined) tls.pinFile = input.tls.pinFile;
	else if (input.existing?.tls?.pinFile !== undefined) tls.pinFile = input.existing.tls.pinFile;
	const entry: RemoteEntry = {
		id: input.context.id,
		provider: input.context.provider,
		baseUrl: input.baseUrl,
		tokenFile: input.tokenFile,
		tls,
		bridge: input.bridge ?? input.existing?.bridge ?? { enabled: false },
	};
	if (input.ssh !== undefined) entry.ssh = input.ssh;
	const install = input.install ?? input.existing?.install;
	if (install !== undefined) entry.install = install;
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
			"--egress pin applies only when connect generates a relay config; attach leaves the existing relay config unchanged",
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
			args.push("-o", "ControlMaster=auto", "-o", `ControlPath=${this.#controlPath}`, "-o", "ControlPersist=120");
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
	 * and `-z` compresses the ~100–160 MB binaries on a slow uplink. The
	 * caller passes a per-file upload timeout; SSH keepalives abort a dead
	 * transfer early instead of waiting for that (long) deadline.
	 */
	async rsync(
		source: string,
		remoteDest: string,
		options: {
			label: string;
			timeoutMs: number;
			totalBytes: number;
			onProgress?: (transferred: number) => void;
		},
	): Promise<void> {
		const sshCommand = this.#rsyncSshCommand();
		let carry = "";
		const parseProgress = (chunk: string): void => {
			const text = `${carry}${chunk}`;
			const matches = [...text.matchAll(/([0-9][0-9,]*)\s+[0-9]+%/g)];
			const latest = matches.at(-1)?.[1];
			if (latest !== undefined) {
				const transferred = Math.min(Number.parseInt(latest.replaceAll(",", ""), 10), options.totalBytes);
				if (Number.isFinite(transferred)) {
					try {
						options.onProgress?.(transferred);
					} catch {
						// Progress callbacks are advisory.
					}
				}
			}
			carry = text.slice(-256);
		};
		const result = await this.#context.runner.exec(
			this.#rsyncPath,
			["-a", "-z", "--info=progress2", "-e", sshCommand, source, `${this.#target.destination}:${remoteDest}`],
			{
				timeoutMs: options.timeoutMs,
				onOutput: (_stream, chunk) => parseProgress(chunk),
			},
		);
		if (result.exitCode !== 0) {
			const detail = detailOf(this.#context.redactor.redact(combinedOutput(result)));
			throw new ConnectError(`upload of ${options.label} failed${detail.length > 0 ? `: ${detail}` : ""}`, "upload");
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
// Install: remote inspection, manifest, ports and legacy layout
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
			`remote architecture "${arch || "unknown"}" is not supported by the bundled bun-linux-x64 binaries`,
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

/**
 * Service identity for the units. v7 defaults to the SSH login user and keeps
 * the dedicated `/var/lib/omp-relay` HOME; an upgrade reuses the manifest's
 * `service.user` unless `--service-user` overrides it. The group is the
 * user's primary group.
 */
async function resolveServiceUser(
	conn: SshConnection,
	system: RemoteSystem,
	requested: string | undefined,
): Promise<{ user: string; group: string; home: string }> {
	const user = requested ?? system.user;
	if (!SSH_WORD.test(user)) {
		throw new ConnectError(`invalid serviceUser ${JSON.stringify(user)}`, "install");
	}
	let group = user;
	if (user !== "root") {
		const result = await conn.exec(`id -gn ${quoteShellWord(user)}`);
		const value = result.stdout.trim();
		if (result.exitCode !== 0 || value.length === 0) {
			throw new ConnectError(`serviceUser "${user}" does not exist on the remote host`, "install");
		}
		if (!SSH_WORD.test(value)) {
			throw new ConnectError(`cannot determine the primary group of serviceUser "${user}"`, "install");
		}
		group = value;
	}
	return { user, group, home: SERVICE_HOME };
}

/** Read one remote text file as root, or undefined when it is absent. */
async function readRemoteTextFile(conn: SshConnection, file: string): Promise<string | undefined> {
	const result = await conn.exec(`${conn.sudo}cat ${quoteShellWord(file)} 2>/dev/null || true`);
	const text = result.stdout;
	return text.trim().length === 0 ? undefined : text;
}

async function remoteFileExists(conn: SshConnection, file: string): Promise<boolean> {
	const result = await conn.exec(`test -f ${quoteShellWord(file)}`);
	return result.exitCode === 0;
}

/** Parse the v7 manifest leniently; only service.user and ports drive decisions. */
export function parseRemoteManifest(text: string | undefined):
	| {
			user?: string;
			ports?: Partial<ConnectPorts>;
	  }
	| undefined {
	if (text === undefined) return undefined;
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return undefined;
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
	const record = parsed as Record<string, unknown>;
	const info: { user?: string; ports?: Partial<ConnectPorts> } = {};
	if (typeof record.service === "object" && record.service !== null && !Array.isArray(record.service)) {
		const user = (record.service as Record<string, unknown>).user;
		if (typeof user === "string" && SSH_WORD.test(user)) info.user = user;
	}
	if (typeof record.ports === "object" && record.ports !== null && !Array.isArray(record.ports)) {
		const ports: Partial<ConnectPorts> = {};
		for (const role of ["gateway", "broker", "tools"] as const) {
			const value = (record.ports as Record<string, unknown>)[role];
			if (typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65_535) {
				ports[role] = value;
			}
		}
		if (Object.keys(ports).length > 0) info.ports = ports;
	}
	return Object.keys(info).length === 0 ? undefined : info;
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

/** Read active/enabled state for each unit in one SSH round-trip. */
async function readServiceStates(conn: SshConnection, units: readonly string[]): Promise<Map<string, ServiceState>> {
	const states = new Map<string, ServiceState>();
	for (const unit of units) states.set(unit, { active: false, enabled: false });
	if (units.length === 0) return states;
	const list = units.map(quoteShellWord).join(" ");
	const result = await conn.exec(
		`for u in ${list}; do a=inactive; systemctl is-active --quiet "$u" && a=active; e=disabled; systemctl is-enabled --quiet "$u" 2>/dev/null && e=enabled; printf '%s %s %s\\n' "$u" "$a" "$e"; done`,
	);
	for (const line of result.stdout.split(/\r?\n/)) {
		const [name, active, enabled] = line.trim().split(/\s+/);
		if (name === undefined || !states.has(name)) continue;
		states.set(name, { active: active === "active", enabled: enabled === "enabled" });
	}
	return states;
}

/**
 * Parse `ss -Hltn` / `netstat -ltn` output into the set of listening TCP
 * ports. The local address is the fourth whitespace column in both formats.
 */
export function parseListeningPorts(text: string): Set<number> {
	const ports = new Set<number>();
	for (const rawLine of text.split(/\r?\n/)) {
		const fields = rawLine.trim().split(/\s+/);
		if (fields.length < 4) continue;
		const address = fields[3]!;
		const colon = address.lastIndexOf(":");
		if (colon < 0) continue;
		const port = Number(address.slice(colon + 1));
		if (Number.isInteger(port) && port >= 1 && port <= 65_535) ports.add(port);
	}
	return ports;
}

async function readListeningPorts(conn: SshConnection): Promise<Set<number>> {
	const result = await conn.exec("ss -Hltn 2>/dev/null || netstat -ltn 2>/dev/null || true");
	return parseListeningPorts(result.stdout);
}

function validPort(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65_535;
}

/**
 * Assign the three internal loopback ports. Upgrades keep the manifest (or
 * config-derived) ports; a first install starts at 8787/8788/8789 and walks
 * upward past anything already listening on loopback.
 */
export function choosePorts(input: {
	role: "gateway" | "broker" | "tools";
	preferred: number;
	listening: ReadonlySet<number>;
	chosen: ReadonlySet<number>;
	/** Free preferred ports reserved for the other roles. */
	reserved?: ReadonlySet<number>;
	existing?: number;
}): number {
	if (validPort(input.existing)) return input.existing;
	for (let offset = 0; offset <= PORT_SEARCH_SPAN; offset++) {
		const candidate = input.preferred + offset;
		if (candidate > 65_535) break;
		if (input.listening.has(candidate) || input.chosen.has(candidate)) continue;
		if (input.reserved?.has(candidate) === true) continue;
		return candidate;
	}
	throw new ConnectError(
		`no free loopback port within ${PORT_SEARCH_SPAN} ports of ${input.preferred} for the ${input.role} service`,
		"install",
	);
}

export function allocatePorts(input: {
	preferred?: Partial<ConnectPorts>;
	existing?: Partial<ConnectPorts>;
	listening: ReadonlySet<number>;
	/** Reuse `existing` values (upgrade) instead of requiring free ports. */
	upgrade: boolean;
}): ConnectPorts {
	const preferred = {
		gateway: input.preferred?.gateway ?? DEFAULT_PORTS.gateway,
		broker: input.preferred?.broker ?? DEFAULT_PORTS.broker,
		tools: input.preferred?.tools ?? DEFAULT_PORTS.tools,
	};
	const roles = ["gateway", "broker", "tools"] as const;
	const chosen = new Set<number>();
	const usesPreferred = (role: keyof ConnectPorts): boolean => !(input.upgrade && validPort(input.existing?.[role]));
	const reservedFor = (role: keyof ConnectPorts): Set<number> => {
		const reserved = new Set<number>();
		for (const other of roles) {
			if (other === role || !usesPreferred(other) || chosen.has(preferred[other])) continue;
			reserved.add(preferred[other]);
		}
		return reserved;
	};
	const pick = (role: keyof ConnectPorts): number => {
		const existing = input.upgrade ? input.existing?.[role] : undefined;
		const port = choosePorts({
			role,
			preferred: preferred[role],
			listening: input.listening,
			chosen,
			reserved: usesPreferred(role) ? reservedFor(role) : undefined,
			...(existing === undefined ? {} : { existing }),
		});
		if (chosen.has(port)) {
			throw new ConnectError(`port ${port} was assigned to two relay services`, "install");
		}
		chosen.add(port);
		return port;
	};
	return { gateway: pick("gateway"), broker: pick("broker"), tools: pick("tools") };
}

/** Recover the previous ports from config/tools.json/auth.env on upgrade. */
export function portsFromExistingFiles(input: {
	config?: string;
	toolsConfig?: string;
	authEnv?: Record<string, string>;
}): Partial<ConnectPorts> {
	const ports: Partial<ConnectPorts> = {};
	if (input.config !== undefined) {
		const gateway = /baseUrl:\s*http:\/\/127\.0\.0\.1:(\d+)/.exec(input.config)?.[1];
		if (gateway !== undefined) ports.gateway = Number(gateway);
		const tools = /upstreamUrl:\s*ws:\/\/127\.0\.0\.1:(\d+)/.exec(input.config)?.[1];
		if (tools !== undefined) ports.tools = Number(tools);
	}
	if (input.toolsConfig !== undefined) {
		try {
			const parsed = JSON.parse(input.toolsConfig) as Record<string, unknown>;
			const bind = typeof parsed.bind === "string" ? parsed.bind : "";
			const tools = /:(\d+)$/.exec(bind)?.[1];
			if (tools !== undefined) ports.tools = Number(tools);
		} catch {
			// Not our tools config.
		}
	}
	const brokerUrl = input.authEnv?.OMP_AUTH_BROKER_URL;
	const broker = brokerUrl === undefined ? undefined : /:(\d+)$/.exec(brokerUrl.trim())?.[1];
	if (broker !== undefined) ports.broker = Number(broker);
	const result: Partial<ConnectPorts> = {};
	for (const role of ["gateway", "broker", "tools"] as const) {
		if (validPort(ports[role])) result[role] = ports[role];
	}
	return result;
}

/** Keep a managed egress block across upgrades unless the caller overrides it. */
export function extractManagedEgressBlock(config: string | undefined): string | undefined {
	if (config === undefined || !config.startsWith("# managed by /remote-models connect")) return undefined;
	const lines = config.split(/\r?\n/);
	const start = lines.findIndex(line => /^ {4}egress:\s*$/.test(line));
	if (start < 0) return undefined;
	const block: string[] = [];
	for (let index = start; index < lines.length; index++) {
		const line = lines[index]!;
		if (index > start && line.length > 0 && !/^ {4,}\S/.test(line)) break;
		if (line.length === 0 && index > start) break;
		block.push(line);
	}
	return block.length === 0 ? undefined : `${block.join("\n")}\n`;
}

interface LegacyUnitInfo {
	name: string;
	state: ServiceState;
}

interface LegacyLayout {
	/** Every legacy unit that must be stopped/disabled. */
	units: LegacyUnitInfo[];
	/** v6 files/directories removed unconditionally. */
	v6Paths: string[];
	/** /opt tree and its unit files; kept by `--keep-legacy-omp`. */
	optPaths: string[];
	/** Every path to back up (v6Paths + optPaths). */
	artifacts: string[];
}

function timestamp(): string {
	return new Date().toISOString().replace(/[-:]/g, "").replace(/\..+$/, "");
}

/**
 * Discover the pre-v7 layout without touching it. v6 units are matched by
 * name *and* an ExecStart under /usr/local/bin/omp-remote; /opt units are
 * matched only by their actual ExecStart path, never by name.
 */
async function detectLegacyLayout(conn: SshConnection): Promise<LegacyLayout> {
	const v6Script = `for u in ${LEGACY_V6_UNITS.join(" ")}; do if systemctl cat "$u" 2>/dev/null | grep -qE '^ExecStart=.*/usr/local/bin/omp-remote'; then printf '%s\\n' "$u"; fi; done`;
	const v6UnitsResult = await conn.exec(v6Script);
	const v6Units = v6UnitsResult.stdout
		.split(/\r?\n/)
		.map(line => line.trim())
		.filter(name => (LEGACY_V6_UNITS as readonly string[]).includes(name));

	const optScript =
		"grep -lE '^ExecStart=.*/opt/omp-uk/' /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service 2>/dev/null | sed 's#.*/##' | sort -u";
	const optUnitsResult = await conn.exec(optScript);
	const optUnits = optUnitsResult.stdout
		.split(/\r?\n/)
		.map(line => line.trim())
		.filter(name => name.endsWith(".service") && SSH_WORD.test(name.replace(/\.service$/, "")));

	const allUnits = [...new Set([...v6Units, ...optUnits])];
	const states = await readServiceStates(conn, allUnits);

	const pathsScript = [
		`for f in ${LEGACY_V6_BINARIES.join(" ")}; do [ -e "$f" ] && printf 'file %s\\n' "$f"; done;`,
		`[ -d ${LEGACY_V6_CONFIG_DIR} ] && printf 'file %s\\n' ${LEGACY_V6_CONFIG_DIR} || true;`,
		`[ -d ${LEGACY_OPT_TREE} ] && printf 'file %s\\n' ${LEGACY_OPT_TREE} || true;`,
	].join(" ");
	const pathsResult = await conn.exec(pathsScript);
	const files = pathsResult.stdout
		.split(/\r?\n/)
		.map(line => line.trim())
		.filter(line => line.startsWith("file "))
		.map(line => line.slice("file ".length).trim())
		.filter(value => value.startsWith("/"));

	const fragmentScript =
		allUnits.length === 0
			? "true"
			: `for u in ${allUnits.join(" ")}; do p=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null); if [ -n "$p" ] && [ -f "$p" ]; then printf '%s %s\\n' "$u" "$p"; fi; done`;
	const fragmentResult = await conn.exec(fragmentScript);
	const unitPaths = new Map<string, string>();
	for (const line of fragmentResult.stdout.split(/\r?\n/)) {
		const [unit, file] = line.trim().split(/\s+/);
		if (unit === undefined || file === undefined || !file.startsWith("/")) continue;
		unitPaths.set(unit, file);
	}

	const v6PathSet = new Set<string>();
	const optPathSet = new Set<string>();
	for (const file of files) {
		if (file === LEGACY_OPT_TREE) optPathSet.add(file);
		else v6PathSet.add(file);
	}
	for (const unit of allUnits) {
		const file = unitPaths.get(unit);
		if (file === undefined) continue;
		if ((LEGACY_V6_UNITS as readonly string[]).includes(unit)) v6PathSet.add(file);
		else optPathSet.add(file);
	}

	const units = allUnits.map(name => ({ name, state: states.get(name) ?? { active: false, enabled: false } }));
	return {
		units,
		v6Paths: [...v6PathSet],
		optPaths: [...optPathSet],
		artifacts: [...new Set([...v6PathSet, ...optPathSet])],
	};
}

interface LegacyBackup {
	dir: string;
	layout: LegacyLayout;
}

/** Snapshot every legacy artifact and each unit's `systemctl cat` output. */
async function backupLegacy(conn: SshConnection, layout: LegacyLayout): Promise<LegacyBackup> {
	const dir = `${BACKUP_ROOT}/legacy-${timestamp()}`;
	const lines = ["set -e", `install -d -m 0700 ${quoteShellWord(dir)}`];
	const members = layout.artifacts.map(artifact => quoteShellWord(artifact.replace(/^\/+/, "")));
	if (members.length > 0) {
		lines.push(`tar -C / -czf ${quoteShellWord(`${dir}/legacy-files.tar.gz`)} ${members.join(" ")}`);
	}
	const unitNames = layout.units.map(unit => quoteShellWord(unit.name)).join(" ");
	if (unitNames.length > 0) {
		lines.push(
			`for u in ${unitNames}; do systemctl cat "$u" > ${quoteShellWord(`${dir}/`)}"unit-$u.cat" 2>/dev/null || true; done`,
		);
	}
	await conn.sudoExec(
		`sh -c ${quoteShellWord(lines.join("\n"))}`,
		"cannot back up the legacy relay layout",
		"install",
	);
	return { dir, layout };
}

/** Stop and disable every legacy unit; fail closed when systemd cannot. */
async function stopLegacy(conn: SshConnection, layout: LegacyLayout): Promise<void> {
	const units = layout.units.map(unit => unit.name);
	if (units.length === 0) return;
	await conn.sudoExec(`systemctl disable --now ${units.join(" ")}`, "cannot stop the legacy relay units", "install");
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd after stopping the legacy units", "install");
	const busy = await conn.exec("ss -ltn 2>/dev/null | grep -Eq '[.:]443[[:space:]]' && echo busy || echo free");
	if (busy.stdout.trim() === "busy") {
		throw new ConnectError(
			"port 443 is still in use after stopping the legacy relay units; stop the other listener and retry",
			"install",
		);
	}
}

/** Remove the legacy files. `--keep-legacy-omp` preserves the /opt tree + units. */
async function removeLegacy(
	conn: SshConnection,
	layout: LegacyLayout,
	keepOmp: boolean,
): Promise<{ removed: string[]; kept: string[] }> {
	const removed = new Set<string>();
	const kept = new Set<string>();
	const removePaths = (paths: readonly string[]): void => {
		for (const artifact of paths) {
			if (!artifact.startsWith("/")) continue;
			removed.add(artifact);
		}
	};
	removePaths(layout.v6Paths);
	if (keepOmp) {
		for (const artifact of layout.optPaths) kept.add(artifact);
	} else {
		removePaths(layout.optPaths);
	}
	const paths = [...removed];
	if (paths.length > 0) {
		await conn.sudoExec(
			`rm -rf ${paths.map(quoteShellWord).join(" ")}`,
			"cannot remove the legacy relay files",
			"install",
		);
	}
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd after removing the legacy files", "install");
	return { removed: [...removed], kept: [...kept] };
}

/**
 * `GET /healthz` on a loopback service through SSH. The units only listen on
 * 127.0.0.1, so this is the only place their health can be checked from.
 * Returns undefined when neither curl nor wget exists on the relay.
 */
async function loopbackHealthz(
	conn: SshConnection,
	port: number,
	tokenFile?: string,
	healthPath = "/healthz",
): Promise<boolean | undefined> {
	const readToken =
		tokenFile === undefined
			? ""
			: `TOKEN=$(sudo -n cat ${quoteShellWord(tokenFile)} 2>/dev/null || cat ${quoteShellWord(tokenFile)} 2>/dev/null); ` +
				`[ -n "$TOKEN" ] || exit 1; `;
	const curlAuth = tokenFile === undefined ? "" : `-H "Authorization: Bearer $TOKEN" `;
	const wgetAuth = tokenFile === undefined ? "" : `--header="Authorization: Bearer $TOKEN" `;
	const script =
		readToken +
		`if command -v curl >/dev/null 2>&1; then curl -fsS ${curlAuth}--max-time 5 http://127.0.0.1:${port}${healthPath}; ` +
		`elif command -v wget >/dev/null 2>&1; then wget -qO- ${wgetAuth}-T 5 http://127.0.0.1:${port}${healthPath}; else exit 127; fi`;
	const result = await conn.exec(script, { timeoutMs: DEFAULT_HEALTH_TIMEOUT_MS });
	if (result.exitCode === 127) return undefined;
	return result.exitCode === 0;
}

async function waitForTcp(conn: SshConnection, port: number, label: string): Promise<void> {
	const result = await conn.exec(
		`i=0; while [ $i -lt 100 ]; do if ss -ltn 2>/dev/null | grep -Eq '[.:]${port}[[:space:]]'; then exit 0; fi; i=$((i+1)); sleep 0.2; done; exit 1`,
	);
	if (result.exitCode !== 0) {
		throw new ConnectError(`${label} did not start listening on 127.0.0.1:${port}`, "install");
	}
}

async function checkLoopbackService(
	conn: SshConnection,
	port: number,
	label: string,
	warnings: string[],
	tokenFile?: string,
	healthPath = "/healthz",
): Promise<void> {
	await waitForTcp(conn, port, label);
	let healthy: boolean | undefined;
	for (let attempt = 0; attempt < 10; attempt++) {
		healthy = await loopbackHealthz(conn, port, tokenFile, healthPath);
		if (healthy !== false) break;
		await sleep(500);
	}
	if (healthy === false) {
		throw new ConnectError(`${label} /healthz failed on 127.0.0.1:${port}`, "health");
	}
	if (healthy === undefined) {
		warnings.push(`relay has neither curl nor wget; ${label} health was verified by TCP connect only`);
	}
}

// ---------------------------------------------------------------------------
// Install: upload (precompiled binaries and addon only; no remote build)
// ---------------------------------------------------------------------------

function stagePaths(id: string): { stage: string; backup: string } {
	const token = randomBytes(6).toString("hex");
	const stage = `/tmp/omp-connect-${id}-${token}`;
	return { stage, backup: `${stage}/backup` };
}

interface UploadArtifact {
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

/**
 * Upload one artifact unless the installed copy already has the same sha256.
 * Returns true when the artifact was left untouched (unchanged), so the caller
 * can skip both the install overlay and the rollback backup.
 */
async function stageArtifact(input: {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	artifact: UploadArtifact;
	uploadTimeoutMs: number;
}): Promise<boolean> {
	const { context, conn, stage, artifact } = input;
	const reporter = context.reporter;
	const localHash = await sha256File(artifact.local);
	const stat = await fs.stat(artifact.local);
	const size = formatUploadSize(stat.size);
	const stagedPath = `${stage}/${artifact.staged}`;
	const installedHash = await conn.remoteHash(artifact.installed);
	if (installedHash === localHash) {
		reporter.emit(
			"upload",
			"start",
			`${artifact.label}: installed copy already matches sha256; skipping the ${size} upload and reinstall`,
		);
		return true;
	}
	reporter.emit("upload", "start", `uploading ${artifact.label} (${size})`);
	reporter.transfer({ stage: "upload", label: artifact.label, transferred: 0, total: stat.size });
	const startedAt = Date.now();
	await conn.rsync(artifact.local, stagedPath, {
		label: artifact.label,
		timeoutMs: input.uploadTimeoutMs,
		totalBytes: stat.size,
		onProgress: transferred =>
			reporter.transfer({
				stage: "upload",
				label: artifact.label,
				transferred: Math.min(transferred, stat.size),
				total: stat.size,
			}),
	});
	const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
	reporter.emit("upload", "start", `${artifact.label}: upload finished in ${seconds}s`);
	const stagedHash = await conn.remoteHash(stagedPath);
	if (stagedHash !== localHash) {
		throw new ConnectError(`${artifact.label} checksum mismatch after transfer; refusing to install it`, "upload");
	}
	reporter.emit("upload", "start", `${artifact.label}: verified`);
	return false;
}

/**
 * Upload the two precompiled binaries plus the native addon. This is the only
 * transport path: connect never builds anything on the relay.
 */
async function uploadStage(input: {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	relayBinary: string;
	authBinary: string;
	addon: string;
	serviceHome: string;
	uploadConcurrency?: number;
}): Promise<Set<string>> {
	const { context, conn, stage } = input;
	const uploadTimeoutMs = context.options.uploadTimeoutMs ?? DEFAULT_UPLOAD_TIMEOUT_MS;
	const artifacts: UploadArtifact[] = [
		{ label: "omp-relay", local: input.relayBinary, installed: REMOTE_RELAY_BINARY, staged: "omp-relay" },
		{ label: "omp-auth", local: input.authBinary, installed: REMOTE_AUTH_BINARY, staged: "omp-auth" },
		{
			label: ADDON_FILENAME,
			local: input.addon,
			installed: remoteAddonPath(input.serviceHome),
			staged: ADDON_FILENAME,
		},
	];
	const unchanged = new Set<string>();
	const concurrency = Math.max(
		1,
		Math.min(input.uploadConcurrency ?? context.options.uploadConcurrency ?? 3, artifacts.length),
	);
	let next = 0;
	const worker = async (): Promise<void> => {
		for (;;) {
			const index = next++;
			const artifact = artifacts[index];
			if (artifact === undefined) return;
			throwIfAborted(context.options.signal);
			if (await stageArtifact({ context, conn, stage, artifact, uploadTimeoutMs })) {
				unchanged.add(artifact.installed);
			}
		}
	};
	const results = await Promise.allSettled(Array.from({ length: concurrency }, () => worker()));
	const failures = results.filter((result): result is PromiseRejectedResult => result.status === "rejected");
	if (failures.length > 0) {
		for (const secondary of failures.slice(1)) {
			context.warnings.push(
				`another artifact upload also failed: ${context.redactor.redact(errorText(secondary.reason))}`,
			);
		}
		throw failures[0]!.reason;
	}
	context.reporter.done(
		"upload",
		unchanged.size === artifacts.length
			? "all precompiled artifacts already match the installed sha256; nothing was uploaded"
			: "precompiled omp-relay, omp-auth and the native addon are checksum-verified",
	);
	return unchanged;
}

// ---------------------------------------------------------------------------
// Install: mTLS material and tokens
// ---------------------------------------------------------------------------

interface InstallPki {
	stateDir: string;
	/** Server CA: signs the relay server certificate; also the local TLS trust anchor. */
	caPem: string;
	caKey: string;
	/** Client CA: signs only the device certificate; the relay trusts it via clientCaPath. */
	clientCaPem: string;
	clientCaKey: string;
	clientCaSerial: string;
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
	serverPin: string;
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

/**
 * Check one CA pair. A lone certificate or key is a broken state that must be
 * fixed by hand: regenerating the missing half would silently replace a CA the
 * relay may still trust.
 */
async function assertCompleteCaPair(
	label: string,
	stateDir: string,
	certFile: string,
	keyFile: string,
): Promise<boolean> {
	const certPresent = await fileExists(certFile);
	const keyPresent = await fileExists(keyFile);
	if (certPresent !== keyPresent) {
		const missing = certPresent ? keyFile : certFile;
		throw new ConnectError(`${label} is incomplete: missing ${missing}; remove ${stateDir} to regenerate`, "cert");
	}
	return certPresent;
}

/** Create (or reuse) the local server/client CAs, then issue this device's certificate. */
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
		clientCaPem: path.join(stateDir, "client-ca.pem"),
		clientCaKey: path.join(stateDir, "client-ca.key"),
		clientCaSerial: path.join(stateDir, "client-ca.srl"),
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
		serverPin: path.join(stateDir, "server.pin"),
	};

	// Track both CA pairs (and their serials) before touching them: a failure
	// must remove a CA this run created and restore one that existed before.
	for (const file of [
		pki.caPem,
		pki.caKey,
		pki.serial,
		pki.clientCaPem,
		pki.clientCaKey,
		pki.clientCaSerial,
		pki.clientCrt,
		pki.clientKey,
		pki.serverPin,
	]) {
		await context.tx.track(file);
	}

	const caPresent = await assertCompleteCaPair("local server CA", stateDir, pki.caPem, pki.caKey);
	const clientCaPresent = await assertCompleteCaPair("local client CA", stateDir, pki.clientCaPem, pki.clientCaKey);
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
				`/CN=omp-relay-${context.id}-ca`,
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
	if (!clientCaPresent) {
		await runOpenSSL(
			context,
			["genpkey", "-algorithm", "ED25519", "-out", pki.clientCaKey],
			"cannot generate the local client CA key",
		);
		await runOpenSSL(
			context,
			[
				"req",
				"-x509",
				"-new",
				"-key",
				pki.clientCaKey,
				"-days",
				"3650",
				"-subj",
				`/CN=omp-relay-${context.id}-client-ca`,
				"-addext",
				"basicConstraints=critical,CA:TRUE",
				"-addext",
				"keyUsage=critical,keyCertSign,cRLSign",
				"-out",
				pki.clientCaPem,
			],
			"cannot generate the local client CA certificate",
		);
		await fs.chmod(pki.clientCaKey, SECRET_MODE);
		await fs.chmod(pki.clientCaPem, PUBLIC_MODE);
	}
	await assertNonEmptyFile(pki.clientCaPem, "client CA certificate");
	await assertNonEmptyFile(pki.clientCaKey, "client CA key");
	context.reporter.emit("certs", "start", "local server and client CAs ready", "create local CAs");

	await fs.writeFile(pki.clientExt, certificateExtension("client", publicHost), { mode: SECRET_MODE });
	await fs.writeFile(pki.serverExt, certificateExtension("server", publicHost), { mode: SECRET_MODE });

	// Rotate the device certificate on every connect; the client CA stays
	// stable so the relay accepts it without touching its client CA bundle.
	// The server CA never signs client certificates.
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
			pki.clientCaPem,
			"-CAkey",
			pki.clientCaKey,
			"-CAserial",
			pki.clientCaSerial,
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
	context.reporter.emit("certs", "start", "client certificate ready", "issue client certificate");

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
	context.reporter.emit("certs", "start", "bearer token ready", "create bearer token");
	return pki;
}

/** SHA-256 of the certificate's DER encoding, the same bytes Bun exposes as `cert.raw`. */
function certificateSha256(pem: string): string {
	let raw: Buffer;
	try {
		raw = new X509Certificate(pem).raw;
	} catch (error) {
		throw new ConnectError("cannot parse the signed server certificate as PEM", "cert", { cause: error });
	}
	return createHash("sha256").update(raw).digest("hex");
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
	// Pin the leaf that was just issued. Every connect reissues the server
	// certificate, so this file always describes the currently deployed leaf.
	await writeLocalFile(pki.serverPin, `${certificateSha256(serverCert)}\n`, SECRET_MODE);
	context.reporter.emit("certs", "start", `server certificate signed for ${publicHost}`, "issue server certificate");
}

// ---------------------------------------------------------------------------
// Install: generated config, env files and systemd units
// ---------------------------------------------------------------------------

interface InstallPaths {
	relay: string;
	auth: string;
	addon: string;
	brokerToken: string;
	gatewayTokenFile: string;
	units: Record<RemoteUnitName, string>;
	config: string;
	toolsConfig: string;
	authEnv: string;
	edgeEnv: string;
	toolsEnv: string;
	tlsDir: string;
	serverCrt: string;
	serverKey: string;
	clientCa: string;
	manifest: string;
}

function installPaths(): InstallPaths {
	const unit = (name: RemoteUnitName): string => `${SYSTEMD_DIR}/${name}.service`;
	return {
		relay: REMOTE_RELAY_BINARY,
		auth: REMOTE_AUTH_BINARY,
		addon: remoteAddonPath(),
		brokerToken: remoteBrokerTokenPath(),
		gatewayTokenFile: remoteGatewayTokenPath(),
		units: {
			"omp-relay": unit("omp-relay"),
			"omp-relay-tools": unit("omp-relay-tools"),
			"omp-relay-broker": unit("omp-relay-broker"),
			"omp-relay-gateway": unit("omp-relay-gateway"),
		},
		config: REMOTE_CONFIG,
		toolsConfig: REMOTE_TOOLS_CONFIG,
		authEnv: REMOTE_AUTH_ENV,
		edgeEnv: REMOTE_EDGE_ENV,
		toolsEnv: REMOTE_TOOLS_ENV,
		tlsDir: REMOTE_TLS_DIR,
		serverCrt: `${REMOTE_TLS_DIR}/server.crt`,
		serverKey: `${REMOTE_TLS_DIR}/server.key`,
		clientCa: `${REMOTE_TLS_DIR}/client-ca.pem`,
		manifest: REMOTE_MANIFEST,
	};
}

function defaultClientTokenEnv(id: string): string {
	return `OMP_REMOTE_CLIENT_TOKEN_${id.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}`;
}

/** Tools bridge client token env; must differ from the model auth tokenEnv. */
function defaultToolsClientTokenEnv(id: string): string {
	return `OMP_REMOTE_TOOLS_CLIENT_TOKEN_${id.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}`;
}

/** Env-file quoting for systemd `EnvironmentFile=` (KEY=VALUE lines). */
function envFileValue(value: string): string {
	if (CONTROL_CHARS.test(value)) {
		throw new ConnectError("server environment values must not contain control characters", "install");
	}
	if (SHELL_SAFE.test(value) && !value.includes("'") && !value.includes('"')) return value;
	return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function renderEnvFile(values: ReadonlyArray<[string, string]>): string {
	const lines = ["# Managed by /remote-models connect. Mode 600; never commit."];
	for (const [name, value] of values) {
		if (!ENV_NAME.test(name)) throw new ConnectError(`invalid env name ${JSON.stringify(name)}`, "install");
		lines.push(`${name}=${envFileValue(value)}`);
	}
	return `${lines.join("\n")}\n`;
}

function renderAuthEnv(ports: ConnectPorts, token: string, providerEventsToken: string): string {
	return renderEnvFile([
		["OMP_AUTH_BROKER_URL", `http://127.0.0.1:${ports.broker}`],
		["OMP_AUTH_BROKER_TOKEN", token],
		["OMP_PROVIDER_EVENTS_URL", `http://127.0.0.1:${PROVIDER_EVENTS_PORT}/internal/provider-events`],
		["OMP_PROVIDER_EVENTS_TOKEN", providerEventsToken],
	]);
}

function renderEdgeEnv(input: {
	clientTokenEnv: string;
	clientToken: string;
	gatewayToken: string;
	providerEventsToken: string;
	toolsClientToken?: string;
	toolsBridgeToken?: string;
	toolsClientTokenEnv?: string;
}): string {
	const values: Array<[string, string]> = [
		[input.clientTokenEnv, input.clientToken],
		["OMP_GATEWAY_TOKEN", input.gatewayToken],
		["OMP_PROVIDER_EVENTS_TOKEN", input.providerEventsToken],
		["OMP_PROVIDER_EVENTS_PORT", String(PROVIDER_EVENTS_PORT)],
	];
	if (input.toolsClientToken !== undefined) {
		if (input.toolsClientTokenEnv === undefined || input.toolsBridgeToken === undefined) {
			throw new ConnectError("tools tokens require a client tokenEnv and an upstream bridge token", "install");
		}
		values.push([input.toolsClientTokenEnv, input.toolsClientToken]);
		values.push(["OMP_REMOTE_TOOLS_BRIDGE_TOKEN", input.toolsBridgeToken]);
	}
	return renderEnvFile(values);
}

function renderToolsEnv(toolsToken: string): string {
	return renderEnvFile([["OMP_REMOTE_TOOLS_BRIDGE_TOKEN", toolsToken]]);
}

function renderToolsConfig(ports: ConnectPorts): string {
	return (
		JSON.stringify(
			{
				bind: `127.0.0.1:${ports.tools}`,
				tokenEnv: "OMP_REMOTE_TOOLS_BRIDGE_TOKEN",
				heartbeatMs: 20_000,
				helloTimeoutMs: 5_000,
				jobTimeoutMs: 30_000,
				maxOutputBytes: 262_144,
				maxConcurrentJobs: 4,
				maxBodyBytes: 65_536,
			},
			null,
			2,
		) + "\n"
	);
}

interface UnitSpec {
	name: RemoteUnitName;
	description: string;
	execStart: string;
	environmentFile: string;
	envRequired: boolean;
	/** Edge only: needs CAP_NET_BIND_SERVICE when the service user is not root. */
	capability: boolean;
	after: string[];
}

/** The four v7 units, in start order (broker → gateway → tools → edge). */
function unitSpecs(ports: ConnectPorts, bridge: boolean): UnitSpec[] {
	const specs: UnitSpec[] = [
		{
			name: "omp-relay-broker",
			description: "OMP relay auth broker (loopback credential vault)",
			execStart: `${REMOTE_AUTH_BINARY} broker --bind=127.0.0.1:${ports.broker}`,
			environmentFile: REMOTE_AUTH_ENV,
			envRequired: false,
			capability: false,
			after: [],
		},
		{
			name: "omp-relay-gateway",
			description: "OMP relay auth gateway (loopback credential proxy)",
			execStart: `${REMOTE_AUTH_BINARY} gateway --bind=127.0.0.1:${ports.gateway}`,
			environmentFile: REMOTE_AUTH_ENV,
			envRequired: false,
			capability: false,
			after: ["omp-relay-broker.service"],
		},
	];
	if (bridge) {
		specs.push({
			name: "omp-relay-tools",
			description: "OMP relay tools broker (reverse tool bridge)",
			execStart: `${REMOTE_RELAY_BINARY} tools --config ${REMOTE_TOOLS_CONFIG}`,
			environmentFile: REMOTE_TOOLS_ENV,
			envRequired: false,
			capability: false,
			after: [],
		});
	}
	specs.push({
		name: "omp-relay",
		description: "OMP relay edge (TLS/mTLS pi-native ingress and tools bridge)",
		execStart: `${REMOTE_RELAY_BINARY} edge --config ${REMOTE_CONFIG}`,
		environmentFile: REMOTE_EDGE_ENV,
		envRequired: true,
		capability: true,
		after: bridge
			? ["omp-relay-broker.service", "omp-relay-gateway.service", "omp-relay-tools.service"]
			: ["omp-relay-broker.service", "omp-relay-gateway.service"],
	});
	return specs;
}

function renderUnit(spec: UnitSpec, input: { user: string; group: string; home: string }): string {
	const after = ["network-online.target", ...spec.after];
	const lines = [
		"[Unit]",
		`Description=${spec.description}`,
		`After=${after.join(" ")}`,
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		`User=${input.user}`,
		`Group=${input.group}`,
		`Environment=HOME=${input.home}`,
		"StateDirectory=omp-relay",
		"StateDirectoryMode=0700",
		`EnvironmentFile=${spec.envRequired ? "" : "-"}${spec.environmentFile}`,
		`ExecStart=${spec.execStart}`,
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
	];
	if (spec.capability && input.user !== "root") {
		lines.push("AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE");
	} else if (input.user !== "root") {
		// Non-edge services never need capabilities; make that explicit.
		lines.push("CapabilityBoundingSet=", "AmbientCapabilities=");
	}
	// A root edge keeps the default capability set: an empty bounding set would
	// also drop CAP_NET_BIND_SERVICE and break the 443 bind.
	lines.push("UnsetEnvironment=PI_REQ_DEBUG", "", "[Install]", "WantedBy=multi-user.target", "");
	return lines.join("\n");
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

/** Tools section inputs for the generated edge config. */
export interface GeneratedToolsConfig {
	port: number;
	clientTokenEnv: string;
}

export interface GeneratedServerConfigInput {
	id: string;
	tokenEnv: string;
	gatewayBaseUrl: string;
	gatewayTokenEnv?: string;
	tools?: GeneratedToolsConfig;
	egress?: GeneratedEgressConfig;
	/** Verbatim managed `egress:` block reused from a previous config on upgrade. */
	egressBlock?: string;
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

/** The managed forward/pi-native config connect generates for every install. */
export function buildGeneratedServerConfig(input: GeneratedServerConfigInput): string {
	const auth =
		input.gatewayTokenEnv === undefined
			? "    auth:\n      type: none\n"
			: `    auth:\n      type: bearer\n      tokenEnv: ${input.gatewayTokenEnv}\n`;
	const tools =
		input.tools === undefined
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
	const egress = input.egressBlock ?? renderGeneratedEgress(input.egress);
	return `# managed by /remote-models connect
version: 1
server:
  listen: 0.0.0.0:443
  tls:
    certPath: ${REMOTE_TLS_DIR}/server.crt
    keyPath: ${REMOTE_TLS_DIR}/server.key
    clientCaPath: ${REMOTE_TLS_DIR}/client-ca.pem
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
${egress}${tools}`;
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

interface StageFileInput {
	context: ConnectContext;
	conn: SshConnection;
	stage: string;
	serviceUser: string;
	serviceGroup: string;
	serviceHome: string;
	clientTokenEnv: string;
	clientToken: string;
	toolsClientToken?: string;
	toolsBridgeToken?: string;
	toolsClientTokenEnv?: string;
	brokerToken: string;
	gatewayToken: string;
	providerEventsToken: string;
	toolsToken?: string;
	ports: ConnectPorts;
	serverConfig: string;
	pki: InstallPki;
}

/** Write every unit/config/env file into the staging directory (no sudo yet). */
async function writeInstallStageFiles(input: StageFileInput): Promise<void> {
	const { conn, stage } = input;
	const bridge = input.toolsClientToken !== undefined;
	const paths = installPaths();
	for (const spec of unitSpecs(input.ports, bridge)) {
		await writeRemoteText(
			conn,
			`${stage}/${spec.name}.service`,
			renderUnit(spec, {
				user: input.serviceUser,
				group: input.serviceGroup,
				home: input.serviceHome,
			}),
			`cannot upload the ${spec.name} unit`,
			"install",
		);
	}
	await writeRemoteText(conn, `${stage}/config.yaml`, input.serverConfig, "cannot upload the relay config", "install");
	await writeRemoteText(
		conn,
		`${stage}/auth.env`,
		renderAuthEnv(input.ports, input.brokerToken, input.providerEventsToken),
		"cannot upload auth.env",
		"install",
	);
	await writeRemoteText(
		conn,
		`${stage}/edge.env`,
		renderEdgeEnv({
			clientTokenEnv: input.clientTokenEnv,
			clientToken: input.clientToken,
			gatewayToken: input.gatewayToken,
			providerEventsToken: input.providerEventsToken,
			...(input.toolsClientToken === undefined
				? {}
				: {
						toolsClientToken: input.toolsClientToken,
						toolsBridgeToken: input.toolsBridgeToken,
						toolsClientTokenEnv: input.toolsClientTokenEnv,
					}),
		}),
		"cannot upload edge.env",
		"install",
	);
	if (bridge) {
		await writeRemoteText(
			conn,
			`${stage}/tools.json`,
			renderToolsConfig(input.ports),
			"cannot upload the tools broker config",
			"install",
		);
		await writeRemoteText(
			conn,
			`${stage}/tools.env`,
			renderToolsEnv(input.toolsBridgeToken!),
			"cannot upload tools.env",
			"install",
		);
	}
	await writeRemoteText(
		conn,
		`${stage}/auth-broker.token`,
		`${input.brokerToken}\n`,
		"cannot upload the broker token",
		"install",
	);
	await writeRemoteText(
		conn,
		`${stage}/auth-gateway.token`,
		`${input.gatewayToken}\n`,
		"cannot upload the gateway token",
		"install",
	);
	const clientCa = await fs.readFile(input.pki.clientCaPem, "utf8");
	await writeRemoteText(conn, `${stage}/client-ca.pem`, clientCa, "cannot upload the client CA bundle", "install");
}

interface RemoteFileBackup {
	dir: string;
	files: Array<{ path: string; name: string }>;
	before: Map<string, ServiceState>;
}

/** Snapshot every file the install may replace. Missing files roll back by removal. */
async function backupRemoteFiles(
	conn: SshConnection,
	stage: string,
	paths: readonly string[],
	before: Map<string, ServiceState>,
): Promise<RemoteFileBackup> {
	const backup: RemoteFileBackup = { dir: `${stage}/backup`, files: [], before };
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
	const result = await conn.exec(lines.join("\n"));
	if (result.exitCode !== 0) {
		const text = detailOf(result.stderr.trim());
		throw new ConnectError(`cannot back up the existing relay files${text.length > 0 ? `: ${text}` : ""}`, "install");
	}
	return backup;
}

/** Restore the snapshot; returns true only when every step succeeded. */
async function rollbackRemoteFiles(conn: SshConnection, backup: RemoteFileBackup): Promise<boolean> {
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
	for (const unit of REMOTE_UNITS) {
		const state = backup.before.get(unit) ?? { active: false, enabled: false };
		lines.push(
			state.enabled
				? `${conn.sudo}systemctl enable ${unit} >/dev/null 2>&1 || true`
				: `${conn.sudo}systemctl disable ${unit} >/dev/null 2>&1 || true`,
		);
		lines.push(
			state.active
				? `${conn.sudo}systemctl restart ${unit} || ok=0`
				: `${conn.sudo}systemctl stop ${unit} >/dev/null 2>&1 || true`,
		);
	}
	lines.push("exit $ok");
	const result = await conn.exec(lines.join("\n"));
	return result.exitCode === 0;
}

interface InstalledFileInput {
	conn: SshConnection;
	stage: string;
	paths: InstallPaths;
	specs: UnitSpec[];
	serviceUser: string;
	serviceGroup: string;
	serviceHome: string;
	bridge: boolean;
	/** Installed paths whose sha256 already matched; content and mode are left alone. */
	unchanged: ReadonlySet<string>;
}

/**
 * Install binaries, addon, units, configs and secrets. The two binaries are
 * moved into place atomically; every secret is installed 0600.
 */
async function installStageFiles(input: InstalledFileInput): Promise<void> {
	const { conn, stage, paths } = input;
	const q = quoteShellWord;
	await conn.sudoExec(
		`install -d -m 0700 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(input.serviceHome)} && ` +
			`install -d -m 0700 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(`${input.serviceHome}/.omp`)} && ` +
			`install -d -m 0700 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(
				`${input.serviceHome}/.omp/natives/${ADDON_VERSION}`,
			)} && ` +
			// One user per host: services, login and agy share the SSH user's
			// identity, so unify ownership of the whole state tree on upgrades
			// as well (e.g. migrating away from a legacy service user).
			`chown -R ${q(input.serviceUser)}:${q(input.serviceGroup)} ${q(`${input.serviceHome}/.omp`)} && ` +
			`chown ${q(input.serviceUser)}:${q(input.serviceGroup)} ${q(input.serviceHome)}`,
		"cannot create the relay state directory",
		"install",
	);
	if (!input.unchanged.has(paths.relay)) {
		await conn.sudoExec(
			`install -D -m 0755 ${q(`${stage}/omp-relay`)} ${q(`${paths.relay}.new`)} && mv -f ${q(`${paths.relay}.new`)} ${q(paths.relay)}`,
			"cannot install the relay binary",
			"install",
		);
	}
	if (!input.unchanged.has(paths.auth)) {
		await conn.sudoExec(
			`install -D -m 0755 ${q(`${stage}/omp-auth`)} ${q(`${paths.auth}.new`)} && mv -f ${q(`${paths.auth}.new`)} ${q(paths.auth)}`,
			"cannot install the auth binary",
			"install",
		);
	}
	if (!input.unchanged.has(paths.addon)) {
		await conn.sudoExec(
			`install -D -m 0644 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(
				`${stage}/${ADDON_FILENAME}`,
			)} ${q(paths.addon)}`,
			"cannot install the native addon",
			"install",
		);
	}
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(
			`${stage}/auth-broker.token`,
		)} ${q(paths.brokerToken)} && ` +
			`install -D -m 0600 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(
				`${stage}/auth-gateway.token`,
			)} ${q(paths.gatewayTokenFile)}`,
		"cannot install the broker/gateway tokens",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(`${stage}/server.key`)} ${q(
			paths.serverKey,
		)}`,
		"cannot install the server key",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/server.crt`)} ${q(paths.serverCrt)}`,
		"cannot install the server certificate",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0644 ${q(`${stage}/client-ca.pem`)} ${q(paths.clientCa)}`,
		"cannot install the client CA bundle",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 -o ${q(input.serviceUser)} -g ${q(input.serviceGroup)} ${q(`${stage}/config.yaml`)} ${q(
			paths.config,
		)}`,
		"cannot install the relay config",
		"install",
	);
	await conn.sudoExec(
		`install -D -m 0600 ${q(`${stage}/auth.env`)} ${q(paths.authEnv)} && ` +
			`install -D -m 0600 ${q(`${stage}/edge.env`)} ${q(paths.edgeEnv)}`,
		"cannot install auth.env/edge.env",
		"install",
	);
	if (input.bridge) {
		await conn.sudoExec(
			`install -D -m 0644 ${q(`${stage}/tools.json`)} ${q(paths.toolsConfig)} && ` +
				`install -D -m 0600 ${q(`${stage}/tools.env`)} ${q(paths.toolsEnv)}`,
			"cannot install the tools broker config/env",
			"install",
		);
	}
	for (const spec of input.specs) {
		await conn.sudoExec(
			`install -D -m 0644 ${q(`${stage}/${spec.name}.service`)} ${q(paths.units[spec.name])}`,
			`cannot install the ${spec.name} unit`,
			"install",
		);
	}
	await conn.sudoExec("systemctl daemon-reload", "cannot reload systemd", "install");
}

/** Stop and disable the tools service when `--bridge off` is selected. */
async function removeToolsService(conn: SshConnection): Promise<void> {
	const paths = installPaths();
	await conn.sudoExec(
		`systemctl disable --now ${REMOTE_SERVICE_TOOLS} >/dev/null 2>&1 || true; ` +
			`rm -f ${quoteShellWord(paths.units["omp-relay-tools"])} ${quoteShellWord(paths.toolsConfig)} ${quoteShellWord(
				paths.toolsEnv,
			)}; ` +
			"systemctl daemon-reload >/dev/null 2>&1 || true",
		"cannot remove the tools broker service",
		"install",
	);
}

/** Enable every unit, then restart in dependency order and wait for health. */
async function startServices(input: {
	conn: SshConnection;
	specs: UnitSpec[];
	ports: ConnectPorts;
	bridge: boolean;
	warnings: string[];
}): Promise<void> {
	const { conn, specs, ports } = input;
	const units = specs.map(spec => spec.name);
	await conn.sudoExec(`systemctl enable ${units.join(" ")}`, "cannot enable the relay services", "install");
	const byName = new Map(specs.map(spec => [spec.name, spec]));
	const order: Array<{
		unit: RemoteUnitName;
		port?: number;
		label: string;
		tokenFile?: string;
		healthPath?: string;
	}> = [
		{
			unit: "omp-relay-broker",
			port: ports.broker,
			label: "omp-relay-broker",
			tokenFile: remoteBrokerTokenPath(),
			healthPath: "/v1/healthz",
		},
		{ unit: "omp-relay-gateway", port: ports.gateway, label: "omp-relay-gateway" },
	];
	if (input.bridge) order.push({ unit: "omp-relay-tools", port: ports.tools, label: "omp-relay-tools" });
	order.push({ unit: "omp-relay", label: "omp-relay edge" });
	for (const target of order) {
		if (!byName.has(target.unit)) continue;
		await conn.sudoExec(`systemctl restart ${target.unit}`, `cannot start ${target.unit}`, "install");
		if (target.port !== undefined) {
			await checkLoopbackService(
				conn,
				target.port,
				target.label,
				input.warnings,
				target.tokenFile,
				target.healthPath,
			);
		}
	}
	await waitForTcp(conn, 443, "omp-relay edge");
}

/** Stop the v7 units before replacing them (upgrade path). */
async function stopServices(conn: SshConnection, states: Map<string, ServiceState>): Promise<void> {
	const active = REMOTE_UNITS.filter(unit => states.get(unit)?.active === true);
	if (active.length === 0) return;
	await conn.sudoExec(`systemctl stop ${active.join(" ")}`, "cannot stop the running relay services", "install");
}

/** Upload the manifest into the staging dir and install it (only after smoke). */
async function installRemoteManifest(
	conn: SshConnection,
	stage: string,
	manifest: RemoteInstallManifest,
): Promise<void> {
	const text = `${JSON.stringify(manifest, null, 2)}\n`;
	await writeRemoteText(conn, `${stage}/install.json`, text, "cannot upload the install manifest", "install");
	await conn.sudoExec(
		`install -D -m 0644 ${quoteShellWord(`${stage}/install.json`)} ${quoteShellWord(REMOTE_MANIFEST)}`,
		"cannot install the install manifest",
		"install",
	);
}

// ---------------------------------------------------------------------------
// Install: dry-run plan
// ---------------------------------------------------------------------------

interface DryRunPlanInput {
	context: ConnectContext;
	target: SshTarget;
	resolvedHost: string;
	system: RemoteSystem;
	service: { user: string; group: string; home: string };
	publicHostname: string;
	hasConfig: boolean;
	ingress: string;
	legacy: LegacyLayout;
	keepLegacy: boolean;
	ports: ConnectPorts;
	bridge: boolean;
	addon: string;
	artifacts: string;
	egress: string;
	tokenState: {
		modelTokenPresent: boolean;
		brokerTokenPresent: boolean;
		gatewayTokenPresent: boolean;
		providerEventsTokenPresent: boolean;
		toolsTokenPresent: boolean;
	};
}

/**
 * Plan lines for `connect --dry-run` on an ssh target. This function performs
 * only local existence checks; every mutation described here is skipped.
 * Incomplete local CA material and a missing caller-supplied tokenFile fail
 * the dry run exactly as the real certs stage would.
 */
async function buildInstallDryRunPlan(input: DryRunPlanInput): Promise<string[]> {
	const stateDir = path.join(input.context.remoteHome, input.context.id);
	const caPresent = await assertCompleteCaPair(
		"local server CA",
		stateDir,
		path.join(stateDir, "ca.pem"),
		path.join(stateDir, "ca.key"),
	);
	const clientCaPresent = await assertCompleteCaPair(
		"local client CA",
		stateDir,
		path.join(stateDir, "client-ca.pem"),
		path.join(stateDir, "client-ca.key"),
	);
	if (input.context.options.tokenFile !== undefined) {
		await requireLocalFile(
			resolveLocalPath(input.context.options.tokenFile, "tokenFile", input.context.env),
			"tokenFile",
		);
	}

	const legacyArtifacts = [...input.legacy.v6Paths, ...input.legacy.optPaths];
	const legacyUnits = input.legacy.units.map(unit => unit.name);
	const legacyLine =
		legacyArtifacts.length === 0 && legacyUnits.length === 0
			? "legacy: none detected"
			: input.keepLegacy
				? `legacy: would back up ${legacyArtifacts.join(", ") || "(no files)"} to ${BACKUP_ROOT}/legacy-<timestamp>/; ` +
					`would stop/disable ${legacyUnits.join(", ") || "(no units)"}; would keep /opt/omp-uk and its unit files`
				: `legacy: would back up ${legacyArtifacts.join(", ") || "(no files)"} to ${BACKUP_ROOT}/legacy-<timestamp>/; ` +
					`would stop/disable ${legacyUnits.join(", ") || "(no units)"} and remove the old binaries, units and /etc/omp-remote / /opt/omp-uk tree`;

	const lines: string[] = [
		`mode: ${input.hasConfig ? "upgrade of an existing relay" : "first install"} (dry-run: nothing is uploaded, installed, started, or written)`,
		`ssh: ${input.target.destination} resolved to ${input.resolvedHost}; ${input.system.os} ${input.system.arch}${
			input.system.version === undefined ? "" : ` (${input.system.version})`
		}; login ${input.system.user}`,
		`service: user ${input.service.user}, group ${input.service.group}, HOME ${input.service.home}`,
		`endpoint: ${input.context.baseUrl}`,
		`443: ${input.ingress}`,
		`artifacts: ${input.artifacts}`,
		`upload: would send the precompiled ${REMOTE_RELAY_BINARY} and ${REMOTE_AUTH_BINARY} plus the native addon from ${input.addon}; ` +
			"sha256-unchanged files are reused on the relay; remote build is not supported",
		`ports: gateway ${input.ports.gateway}, broker ${input.ports.broker}${
			input.bridge ? `, tools ${input.ports.tools}` : ""
		} (preferred ${DEFAULT_PORTS.gateway}/${DEFAULT_PORTS.broker}/${DEFAULT_PORTS.tools}, next free loopback port when occupied)`,
		`config: would generate ${REMOTE_CONFIG} with upstream http://127.0.0.1:${input.ports.gateway} (egress ${input.egress})`,
		`units: would install omp-relay-broker, omp-relay-gateway${input.bridge ? ", omp-relay-tools" : ""} and omp-relay; ` +
			"User/Group, HOME=/var/lib/omp-relay, StateDirectory=omp-relay",
		`addon: would install ${ADDON_FILENAME} under ${input.service.home}/.omp/natives/${ADDON_VERSION}/`,
		legacyLine,
		`certificates: ${caPresent ? "reuse" : "create"} the local server CA and ${
			clientCaPresent ? "reuse" : "create"
		} the local client CA at ${stateDir}; rotate the device client certificate (signed by the client CA); ` +
			`generate the server key on the relay and sign the server certificate (signed by the server CA) for ${input.publicHostname}`,
		`tokens: ${input.tokenState.modelTokenPresent ? "reuse" : "create"} the model bearer token; ` +
			`${input.tokenState.brokerTokenPresent ? "reuse" : "create"} the broker token; ` +
			`${input.tokenState.gatewayTokenPresent ? "reuse" : "create"} the gateway token; ` +
			`${input.tokenState.providerEventsTokenPresent ? "reuse" : "create"} the provider events token; ` +
			`${input.bridge ? (input.tokenState.toolsTokenPresent ? "reuse" : "create") + " the tools bridge token" : "bridge stays disabled (--bridge off)"}`,
		`remote files: would install ${REMOTE_CONFIG_DIR}/{config.yaml${
			input.bridge ? ",tools.json" : ""
		},auth.env,edge.env${input.bridge ? ",tools.env" : ""},tls/,install.json} (secret env files 0600)`,
		"health: would run the loopback broker/gateway" +
			(input.bridge ? "/tools" : "") +
			" /healthz checks, the public healthz + mTLS smoke test and the negative TLS/bearer probes",
		`local: would write remotes/${input.context.id}.json (provider ${input.context.provider}) with the v7 install block`,
		"skipped in dry-run: rsync upload, local PKI/token generation, remote backups, systemd changes, smoke and local inventory writes",
	];
	return lines;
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
		addressFamily === 0 ? `-verify_hostname ${quoteShellWord(host)}` : `-verify_ip ${quoteShellWord(host)}`;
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

/**
 * The documented negative public probes: a TLS client with no certificate
 * must be rejected, and an invalid bearer token must answer 401/403. They are
 * warnings rather than hard failures so a stricter or differently configured
 * relay does not abort an otherwise healthy install.
 */
async function probePublicRejections(input: {
	baseUrl: string;
	certs: { caFile: string; certFile: string; keyFile: string };
	fetchImpl: ConnectFetch;
	timeoutMs: number;
	signal?: AbortSignal;
	warnings: string[];
}): Promise<void> {
	const origin = new URL(input.baseUrl).origin;
	const timeoutSignal = typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(input.timeoutMs) : undefined;
	const signal =
		input.signal !== undefined && timeoutSignal !== undefined && typeof AbortSignal.any === "function"
			? AbortSignal.any([input.signal, timeoutSignal])
			: (input.signal ?? timeoutSignal);
	// 1. No client certificate: the TLS handshake must fail.
	try {
		const response = await input.fetchImpl(`${origin}/healthz`, {
			method: "GET",
			redirect: "error",
			tls: { ca: Bun.file(input.certs.caFile) },
			...(signal === undefined ? {} : { signal }),
		});
		if (response.ok) {
			input.warnings.push(
				"relay accepted a TLS client without a client certificate; check server.tls.requireClientCert",
			);
		}
	} catch {
		// Expected: the handshake is rejected without a client certificate.
	}
	// 2. Correct certificate, invalid token: must answer 401/403.
	try {
		const response = await input.fetchImpl(`${origin}/v1/pi/models`, {
			method: "GET",
			redirect: "error",
			tls: buildTlsFetchOptions(input.certs),
			headers: { authorization: "Bearer invalid-token" },
			...(signal === undefined ? {} : { signal }),
		});
		if (response.ok) {
			input.warnings.push("relay accepted an invalid bearer token on /v1/pi/models");
		} else if (response.status !== 401 && response.status !== 403) {
			input.warnings.push(`relay rejected an invalid bearer token with ${response.status} instead of 401/403`);
		}
	} catch (error) {
		input.warnings.push(`could not verify bearer-token rejection: ${detailOf(errorText(error))}`);
	}
}

// ---------------------------------------------------------------------------
// Install: orchestration
// ---------------------------------------------------------------------------

interface InstallInputs {
	relayBinary: string;
	authBinary: string;
	addon: string;
	/** Verified build manifest when the default artifact paths were used. */
	manifest?: BuildManifest;
	/** True when this connect run rebuilt the artifacts locally. */
	built?: boolean;
	/** One-line freshness summary for the dry-run plan. */
	artifactPlan: string;
}

/** Resolve the build layout used by the build manifest and uploadable artifacts. */
function artifactPathsFor(options: ConnectOptions, env: Record<string, string | undefined>): LocalArtifactPaths {
	const repoRoot =
		options.repoRoot === undefined ? REMOTE_MODELS_REPO_ROOT : resolveLocalPath(options.repoRoot, "repoRoot", env);
	const packageDir =
		options.repoRoot === undefined ? REMOTE_MODELS_PACKAGE_DIR : path.join(repoRoot, "packages/remote-models");
	const buildDir =
		options.buildDir === undefined
			? path.join(packageDir, "build")
			: resolveLocalPath(options.buildDir, "buildDir", env);
	return localArtifactPaths({ repoRoot, packageDir, buildDir, addonFile: ADDON_FILENAME });
}

function shortSha(sha: string): string {
	return sha.length <= 12 ? sha : `${sha.slice(0, 12)}…`;
}

function summarizeReasons(reasons: string[], limit = 240): string {
	const text = reasons.join("; ");
	return text.length <= limit ? text : `${text.slice(0, limit)}…`;
}

/** Emit the always-visible build step when no compilation happened. */
function emitBuildCheck(reporter: StageReporter, message: string): void {
	reporter.emit("build", "start", "verifying local build artifacts", "verify/build local artifacts");
	reporter.emit("build", "done", message, "verify/build local artifacts");
}

/**
 * Resolve the local binaries/addon for an install. A normal connect starts the
 * build-manifest preflight immediately (concurrently with the SSH preflight)
 * and only awaits it before the upload stage. Explicit artifact overrides and
 * `prebuilt` skip the check/build; `--dry-run` reports freshness without
 * building.
 */
async function prepareInstallInputs(
	options: ConnectOptions,
	env: Record<string, string | undefined>,
	reporter: StageReporter,
	dryRun: boolean,
): Promise<InstallInputs> {
	const paths = artifactPathsFor(options, env);
	const explicit =
		options.relayBinary !== undefined || options.authBinary !== undefined || options.addonBinary !== undefined;

	if (explicit) {
		const relayBinary =
			options.relayBinary === undefined ? paths.relay : resolveLocalPath(options.relayBinary, "relayBinary", env);
		const authBinary =
			options.authBinary === undefined ? paths.auth : resolveLocalPath(options.authBinary, "authBinary", env);
		const addon =
			options.addonBinary === undefined
				? await findLocalAddon(paths)
				: resolveLocalPath(options.addonBinary, "addonBinary", env);
		await requireLocalFile(relayBinary, "relayBinary");
		await requireLocalFile(authBinary, "authBinary");
		await requireLocalFile(addon, "native addon");
		const artifactPlan = "explicit artifact overrides; local build skipped";
		emitBuildCheck(reporter, artifactPlan);
		return { relayBinary, authBinary, addon, artifactPlan };
	}

	if (options.prebuilt === true) {
		await requireLocalFile(paths.relay, "relayBinary");
		await requireLocalFile(paths.auth, "authBinary");
		const addon = await findLocalAddon(paths);
		const artifactPlan = "prebuilt artifacts; freshness check and local build skipped";
		emitBuildCheck(reporter, artifactPlan);
		return { relayBinary: paths.relay, authBinary: paths.auth, addon, artifactPlan };
	}

	const gitHead = options.gitHead ?? (() => defaultGitHead(paths.repoRoot, env));
	if (dryRun) {
		let inspection;
		try {
			inspection = await inspectLocalArtifacts({ paths, expectedAddonVersion: ADDON_VERSION });
		} catch (error) {
			throw new ConnectError(`cannot verify local build freshness: ${errorText(error)}`, "build", {
				cause: error,
			});
		}
		const artifactPlan = inspection.fresh
			? `local build inputs and pi-natives ${ADDON_VERSION} are current`
			: `local artifacts are stale (${summarizeReasons(inspection.reasons)}); a real connect rebuilds only the stale targets before upload`;
		emitBuildCheck(reporter, artifactPlan);
		return { relayBinary: paths.relay, authBinary: paths.auth, addon: paths.addon, artifactPlan };
	}

	try {
		const ensured = await ensureLocalArtifacts({
			paths,
			expectedAddonVersion: ADDON_VERSION,
			env,
			builder: options.buildArtifacts ?? defaultLocalArtifactBuilder,
			gitHead,
			...(options.signal === undefined ? {} : { signal: options.signal }),
			onBuildStart: (reasons, _sourceSha, targets) => {
				const targetLabel = targets.map(target => (target === "addon" ? "native" : target)).join(", ");
				reporter.emit(
					"build",
					"start",
					`local artifacts are stale (${summarizeReasons(reasons)}); rebuilding ${targetLabel}`,
					targetLabel,
				);
			},
			onBuildDone: (manifest, _sourceSha, targets) => {
				const targetLabel = targets.map(target => (target === "addon" ? "native" : target)).join(", ");
				reporter.emit(
					"build",
					"done",
					`rebuilt ${targetLabel} for HEAD ${shortSha(manifest.sourceSha)} (pi-natives ${manifest.addonVersion})`,
					targetLabel,
				);
			},
		});
		const artifactPlan = ensured.built
			? `rebuilt ${ensured.targets.join(", ")} for HEAD ${shortSha(ensured.sourceSha)} (pi-natives ${ADDON_VERSION})`
			: `local build inputs and pi-natives ${ADDON_VERSION} are current`;
		if (!ensured.built) {
			emitBuildCheck(reporter, "local artifacts are fresh; skipping local build");
		}
		return {
			relayBinary: paths.relay,
			authBinary: paths.auth,
			addon: paths.addon,
			manifest: ensured.manifest,
			built: ensured.built,
			artifactPlan,
		};
	} catch (error) {
		if (options.signal?.aborted === true) throw new ConnectError("connect was cancelled", "cancelled");
		const message = `cannot upload stale local artifacts: ${errorText(error)}`;
		reporter.failAt("build", message);
		throw error instanceof ConnectError ? error : new ConnectError(message, "build", { cause: error });
	}
}

function firstNonEmpty(...values: Array<string | undefined>): string | undefined {
	for (const value of values) {
		const trimmed = value?.trim();
		if (trimmed !== undefined && trimmed.length > 0) return trimmed;
	}
	return undefined;
}

async function readLocalToken(file: string): Promise<string | undefined> {
	const content = await readFileIfExists(file);
	const token = content?.toString().trim();
	return token !== undefined && token.length >= 16 ? token : undefined;
}

/** Re-apply recorded unit states (used when no file backup exists to restore). */
async function restoreServiceStates(conn: SshConnection, states: Map<string, ServiceState>): Promise<boolean> {
	const lines = ["ok=1", `${conn.sudo}systemctl daemon-reload || true`];
	for (const unit of REMOTE_UNITS) {
		const state = states.get(unit) ?? { active: false, enabled: false };
		lines.push(
			state.enabled
				? `${conn.sudo}systemctl enable ${unit} >/dev/null 2>&1 || true`
				: `${conn.sudo}systemctl disable ${unit} >/dev/null 2>&1 || true`,
		);
		lines.push(
			state.active
				? `${conn.sudo}systemctl restart ${unit} || ok=0`
				: `${conn.sudo}systemctl stop ${unit} >/dev/null 2>&1 || true`,
		);
	}
	lines.push("exit $ok");
	const result = await conn.exec(lines.join("\n"));
	return result.exitCode === 0;
}

/** Restore the backed-up legacy tree/units and their previous active/enabled state. */
async function restoreLegacy(conn: SshConnection, backup: LegacyBackup): Promise<boolean> {
	const tar = `${backup.dir}/legacy-files.tar.gz`;
	const lines = [
		"ok=1",
		`if [ -f ${quoteShellWord(tar)} ]; then ${conn.sudo}tar -C / -xzf ${quoteShellWord(tar)} || ok=0; fi`,
	];
	lines.push(`${conn.sudo}systemctl daemon-reload || true`);
	for (const unit of backup.layout.units) {
		if (unit.state.enabled) lines.push(`${conn.sudo}systemctl enable ${unit.name} >/dev/null 2>&1 || true`);
		if (unit.state.active) lines.push(`${conn.sudo}systemctl start ${unit.name} || ok=0`);
	}
	lines.push("exit $ok");
	const result = await conn.exec(lines.join("\n"));
	return result.exitCode === 0;
}

async function installRemote(input: {
	context: ConnectContext;
	conn: SshConnection;
	target: SshTarget;
	existing: ExistingRemote | undefined;
	callbacks: ConnectCallbacks;
	/**
	 * Resolved in parallel with the SSH preflight. It must resolve before the
	 * upload stage; a rejection (stale artifacts + failed build) aborts with
	 * nothing uploaded or installed.
	 */
	inputs: Promise<InstallInputs>;
}): Promise<ConnectOutcome> {
	const { context, conn, target, existing, callbacks, inputs: inputsPromise } = input;
	const options = context.options;
	const reporter = context.reporter;
	const bridge = options.installTools !== false;

	let stage: string | undefined;
	let mutated = false;
	let localMutated = false;
	let newBackup: RemoteFileBackup | undefined;
	let beforeStack: Map<string, ServiceState> | undefined;
	let pki: InstallPki | undefined;
	let legacy: LegacyLayout = { units: [], v6Paths: [], optPaths: [], artifacts: [] };
	let legacyBackup: LegacyBackup | undefined;
	let legacyStopAttempted = false;
	let legacyRemoved = false;
	let removedPaths: string[] = [];
	let keptPaths: string[] = [];

	try {
		// -- ssh --------------------------------------------------------------
		reporter.start("ssh", `resolving ${target.destination} through the system ssh client`, "resolve target");
		const resolvedHost = await conn.resolveHost();
		reporter.emit("ssh", "start", `host resolved to ${resolvedHost}; authenticating`, "resolve host");
		await conn.ensureAuth(callbacks);
		reporter.emit(
			"ssh",
			"start",
			"authentication ready; inspecting the host and existing relay layout",
			"authenticate",
		);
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

		// Read-only discovery of the authoritative manifest and managed envs.
		// These calls are independent, so overlap the SSH round-trips instead
		// of paying the high-RTT link once per file/state.
		const [
			manifestText,
			configText,
			toolsConfigText,
			authEnv,
			edgeEnv,
			toolsEnv,
			beforeStackValue,
			legacyValue,
			listeningBefore,
		] = await Promise.all([
			readRemoteTextFile(conn, REMOTE_MANIFEST),
			readRemoteTextFile(conn, REMOTE_CONFIG),
			readRemoteTextFile(conn, REMOTE_TOOLS_CONFIG),
			readRemoteEnvValues(conn, REMOTE_AUTH_ENV),
			readRemoteEnvValues(conn, REMOTE_EDGE_ENV),
			readRemoteEnvValues(conn, REMOTE_TOOLS_ENV),
			readServiceStates(conn, REMOTE_UNITS),
			detectLegacyLayout(conn),
			readListeningPorts(conn),
		]);
		const manifestInfo = parseRemoteManifest(manifestText);
		const hasConfig =
			manifestText !== undefined || configText !== undefined || (await remoteFileExists(conn, REMOTE_CONFIG));

		// One user per host: the SSH login user that carries the upload runs the
		// services too. A previous manifest's service user is not carried over;
		// pass --service-user explicitly to keep a split.
		const serviceUser = options.serviceUser ?? system.user;
		const service = await resolveServiceUser(conn, system, serviceUser);
		beforeStack = beforeStackValue;
		legacy = legacyValue;
		const ourEdgeActive = beforeStack.get(REMOTE_SERVICE_EDGE)?.active === true;
		const legacyActive = legacy.units.some(unit => unit.state.active);
		const ingressOwner = !listeningBefore.has(443)
			? "free"
			: ourEdgeActive
				? "ours"
				: legacyActive
					? "legacy"
					: "other";
		if (ingressOwner === "other") {
			throw new ConnectError(
				"remote port 443 is already in use by another process; stop it before installing the relay",
				"install",
			);
		}
		let ingressPlan: string;
		if (ingressOwner === "free") {
			if (options.dryRun === true) {
				ingressPlan =
					`public TCP ${publicHost}:443 probe skipped in dry-run; ` +
					"a first install would briefly bind a temporary listener on the relay";
			} else {
				await probePublicIngress({ context, conn, publicHost });
				ingressPlan = `public TCP ${publicHost}:443 reached the relay`;
			}
		} else {
			await probeExistingPublicIngress({ context, publicHost });
			ingressPlan =
				`port 443 is already owned by the existing ${ingressOwner === "ours" ? "v7 relay" : "legacy"} listener; ` +
				"the public TCP probe reached it";
		}

		// -- egress policy ----------------------------------------------------
		let egressConfig: GeneratedEgressConfig | undefined;
		let egressBlock: string | undefined;
		let egressPlan: string;
		if (options.egress === "pin") {
			reporter.emit("ssh", "start", "probing the relay's public egress IP to pin the forward gate", "probe egress");
			let discovered: DiscoveredRelayEgress | undefined;
			let failure: string | undefined;
			try {
				const gateHomes = [...new Set([system.home, service.home].map(home => home.replace(/\/+$/, "")))];
				discovered = await discoverRelayEgress(conn, gateHomes);
			} catch (error) {
				failure = errorText(error);
			}
			if (discovered === undefined) {
				egressConfig = { policy: "monitor", failClosed: false };
				egressPlan = "monitor (pin fallback)";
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
				egressPlan = `enforce + failClosed (${discovered.ip})`;
				reporter.emit(
					"ssh",
					"start",
					`egress pin: ${discovered.ip} discovered with the ${discovered.source} probe`,
					"probe egress",
				);
			}
		} else if (options.egress === "monitor") {
			egressConfig = { policy: "monitor", failClosed: false };
			egressPlan = "monitor";
		} else {
			egressBlock = hasConfig ? extractManagedEgressBlock(configText) : undefined;
			if (egressBlock !== undefined) {
				egressPlan = "reusing the existing managed egress block";
			} else {
				egressConfig = { policy: "monitor", failClosed: false };
				egressPlan = "monitor";
			}
		}

		// -- dry run ----------------------------------------------------------
		const existingPorts: Partial<ConnectPorts> = {
			...portsFromExistingFiles({ config: configText, toolsConfig: toolsConfigText, authEnv }),
			...(manifestInfo?.ports ?? {}),
		};
		const stateDir = path.join(context.remoteHome, context.id);
		if (options.dryRun === true) {
			const inputs = await inputsPromise;
			const ports = allocatePorts({
				preferred: options.preferredPorts,
				existing: existingPorts,
				listening: listeningBefore,
				upgrade: hasConfig,
			});
			const modelTokenFile =
				options.tokenFile === undefined
					? path.join(stateDir, "model.token")
					: resolveLocalPath(options.tokenFile, "tokenFile", context.env);
			const localToolsTokenFile = path.join(stateDir, "tools.token");
			const planLines = await buildInstallDryRunPlan({
				context,
				target,
				resolvedHost,
				system,
				service,
				publicHostname,
				hasConfig,
				ingress: ingressPlan,
				legacy,
				keepLegacy: options.keepLegacyOmp === true,
				ports,
				bridge,
				addon: inputs.addon,
				artifacts: inputs.artifactPlan,
				egress: egressPlan,
				tokenState: {
					modelTokenPresent: await fileExists(modelTokenFile),
					brokerTokenPresent:
						firstNonEmpty(
							authEnv.OMP_AUTH_BROKER_TOKEN,
							await readRemoteTextFile(conn, remoteBrokerTokenPath()),
						) !== undefined,
					gatewayTokenPresent:
						firstNonEmpty(edgeEnv.OMP_GATEWAY_TOKEN, await readRemoteTextFile(conn, remoteGatewayTokenPath())) !==
						undefined,
					providerEventsTokenPresent:
						firstNonEmpty(authEnv.OMP_PROVIDER_EVENTS_TOKEN, edgeEnv.OMP_PROVIDER_EVENTS_TOKEN) !== undefined,
					toolsTokenPresent:
						(await fileExists(localToolsTokenFile)) ||
						firstNonEmpty(toolsEnv.OMP_REMOTE_TOOLS_BRIDGE_TOKEN, edgeEnv.OMP_REMOTE_TOOLS_BRIDGE_TOKEN) !==
							undefined,
				},
			});
			reporter.done("ssh", "dry-run plan ready; no upload, install, or local write was performed");
			return { dryRun: true, plan: planLines };
		}
		reporter.done(
			"ssh",
			`${system.os} ${system.arch}${system.version === undefined ? "" : ` (${system.version})`}; ` +
				`user ${system.user}; service ${service.user}:${service.group}; passwordless sudo confirmed`,
		);

		// -- upload -----------------------------------------------------------
		throwIfAborted(options.signal);
		// The local build may still be compiling while the SSH preflight runs.
		// Await it only here: a failure aborts before any remote mutation.
		const inputs = await inputsPromise;
		if (inputs.built === true) {
			context.warnings.push(`local artifacts were rebuilt for this connect (${inputs.artifactPlan})`);
		}
		reporter.start("upload", "uploading precompiled omp-relay, omp-auth and the native addon (no remote build)");
		const pathInfo = installPaths();
		const staged = stagePaths(context.id);
		stage = staged.stage;
		// Both the artifact upload and PKI issuance write into the same staging
		// directory, so create it once before starting them concurrently.
		await conn.must(`umask 077; mkdir -p ${quoteShellWord(stage)}`, "cannot create the staging directory", "upload");
		const uploadPromise = uploadStage({
			context,
			conn,
			stage,
			relayBinary: inputs.relayBinary,
			authBinary: inputs.authBinary,
			addon: inputs.addon,
			serviceHome: service.home,
			uploadConcurrency: options.uploadConcurrency,
		});

		// -- certs (overlaps the upload) -------------------------------------
		const certsPromise = (async (): Promise<InstallPki> => {
			throwIfAborted(options.signal);
			reporter.start(
				"certs",
				"creating the CA, server/client certificates and bearer token",
				"prepare mTLS material",
			);
			localMutated = true;
			const localPki = await prepareLocalPki(context, publicHostname);
			await issueServerCertificate({ context, conn, pki: localPki, stage, publicHost: publicHostname });
			reporter.done("certs", "mTLS material and the bearer token are ready");
			return localPki;
		})();

		const parallel = await Promise.allSettled([uploadPromise, certsPromise]);
		const uploadResult = parallel[0]!;
		const certsResult = parallel[1]!;
		if (uploadResult.status === "rejected" && certsResult.status === "rejected") {
			// Both stages overlap, so settle first and then attribute each error
			// to its own stage: the shared reporter's "current" stage is whichever
			// started last, not necessarily the one that failed. Keep both
			// messages; the upload error stays the primary result code.
			reporter.failAt("upload", context.redactor.redact(errorText(uploadResult.reason)));
			reporter.failAt("certs", context.redactor.redact(errorText(certsResult.reason)));
			context.warnings.push(`certs also failed: ${context.redactor.redact(errorText(certsResult.reason))}`);
			throw uploadResult.reason;
		}
		if (uploadResult.status === "rejected") {
			reporter.failAt("upload", context.redactor.redact(errorText(uploadResult.reason)));
			throw uploadResult.reason;
		}
		if (certsResult.status === "rejected") {
			reporter.failAt("certs", context.redactor.redact(errorText(certsResult.reason)));
			throw certsResult.reason;
		}
		const unchanged = uploadResult.value;
		pki = certsResult.value;

		// -- install ----------------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start("install", "stopping the old relay services and installing the four v7 units", "prepare install");
		mutated = true;
		await stopServices(conn, beforeStack);
		reporter.emit("install", "start", "old relay services stopped", "stop old services");

		if (legacy.units.length > 0 || legacy.artifacts.length > 0) {
			reporter.emit("install", "start", "backing up the legacy relay layout", "back up legacy relay");
			legacyBackup = await backupLegacy(conn, legacy);
			context.warnings.push(`backed up the legacy relay layout to ${legacyBackup.dir}`);
			reporter.emit(
				"install",
				"start",
				`legacy backup written to ${legacyBackup.dir}; stopping the old services`,
				"back up legacy relay",
			);
			legacyStopAttempted = true;
			await stopLegacy(conn, legacy);
			const cleanup = await removeLegacy(conn, legacy, options.keepLegacyOmp === true);
			removedPaths = cleanup.removed;
			keptPaths = cleanup.kept;
			legacyRemoved = true;
			if (removedPaths.length > 0) {
				reporter.emit(
					"install",
					"start",
					`removed the legacy relay layout (${removedPaths.length} path(s))`,
					"remove legacy relay",
				);
			}
			if (keptPaths.length > 0) {
				context.warnings.push(
					"kept /opt/omp-uk and its unit files (--keep-legacy-omp); those services remain stopped/disabled",
				);
			}
		}

		// Ports are chosen after the legacy services released the loopback
		// ports; upgrades keep the manifest/config values.
		const listening = await readListeningPorts(conn);
		const ports = allocatePorts({
			preferred: options.preferredPorts,
			existing: existingPorts,
			listening,
			upgrade: hasConfig,
		});

		const brokerToken =
			firstNonEmpty(authEnv.OMP_AUTH_BROKER_TOKEN, await readRemoteTextFile(conn, remoteBrokerTokenPath())) ??
			randomBytes(32).toString("base64url");
		const gatewayToken =
			firstNonEmpty(edgeEnv.OMP_GATEWAY_TOKEN, await readRemoteTextFile(conn, remoteGatewayTokenPath())) ??
			randomBytes(32).toString("base64url");
		const providerEventsToken =
			firstNonEmpty(authEnv.OMP_PROVIDER_EVENTS_TOKEN, edgeEnv.OMP_PROVIDER_EVENTS_TOKEN) ??
			randomBytes(32).toString("base64url");
		const toolsClientToken = bridge
			? ((await readLocalToken(path.join(stateDir, "tools.token"))) ?? randomBytes(32).toString("base64url"))
			: undefined;
		let toolsBridgeToken = bridge
			? (firstNonEmpty(toolsEnv.OMP_REMOTE_TOOLS_BRIDGE_TOKEN, edgeEnv.OMP_REMOTE_TOOLS_BRIDGE_TOKEN) ??
				randomBytes(32).toString("base64url"))
			: undefined;
		// The edge tools clients token and the edge→tools upstream token must differ.
		if (toolsClientToken !== undefined && toolsBridgeToken === toolsClientToken) {
			toolsBridgeToken = randomBytes(32).toString("base64url");
		}
		context.redactor.add(brokerToken);
		context.redactor.add(gatewayToken);
		context.redactor.add(providerEventsToken);
		if (toolsClientToken !== undefined) context.redactor.add(toolsClientToken);
		if (toolsBridgeToken !== undefined) context.redactor.add(toolsBridgeToken);

		const clientTokenEnv = defaultClientTokenEnv(context.id);
		const toolsClientTokenEnv = defaultToolsClientTokenEnv(context.id);
		const serverConfig = buildGeneratedServerConfig({
			id: context.id,
			tokenEnv: clientTokenEnv,
			gatewayBaseUrl: `http://127.0.0.1:${ports.gateway}`,
			gatewayTokenEnv: "OMP_GATEWAY_TOKEN",
			...(bridge ? { tools: { port: ports.tools, clientTokenEnv: toolsClientTokenEnv } } : {}),
			...(egressBlock === undefined
				? { egress: egressConfig ?? { policy: "monitor", failClosed: false } }
				: { egressBlock }),
		});

		await writeInstallStageFiles({
			context,
			conn,
			stage,
			serviceUser: service.user,
			serviceGroup: service.group,
			serviceHome: service.home,
			clientTokenEnv,
			clientToken: pki.token,
			...(bridge ? { toolsClientTokenEnv, toolsClientToken, toolsBridgeToken } : {}),
			brokerToken,
			gatewayToken,
			providerEventsToken,
			ports,
			serverConfig,
			pki,
		});

		const specs = unitSpecs(ports, bridge);
		const installFilePaths = [
			pathInfo.relay,
			pathInfo.auth,
			pathInfo.addon,
			pathInfo.brokerToken,
			pathInfo.gatewayTokenFile,
			...Object.values(pathInfo.units),
			pathInfo.config,
			pathInfo.toolsConfig,
			pathInfo.authEnv,
			pathInfo.edgeEnv,
			pathInfo.toolsEnv,
			pathInfo.serverKey,
			pathInfo.serverCrt,
			pathInfo.clientCa,
			pathInfo.manifest,
		];
		newBackup = await backupRemoteFiles(
			conn,
			stage,
			installFilePaths.filter(file => !unchanged.has(file)),
			beforeStack,
		);
		reporter.emit("install", "start", "previous install backed up", "back up previous install");
		await installStageFiles({
			conn,
			stage,
			paths: pathInfo,
			specs,
			serviceUser: service.user,
			serviceGroup: service.group,
			serviceHome: service.home,
			bridge,
			unchanged,
		});
		reporter.emit("install", "start", "binaries, config, tokens and units installed", "install binaries and units");
		if (!bridge) await removeToolsService(conn);
		await startServices({ conn, specs, ports, bridge, warnings: context.warnings });
		reporter.emit("install", "start", "relay services started", "start relay services");
		reporter.done(
			"install",
			`${specs.length} relay units installed and running` +
				(bridge ? "; tools broker listening on 127.0.0.1:" + ports.tools : "; bridge disabled"),
		);

		// -- health -----------------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start(
			"health",
			`waiting for https://${publicHost}/healthz and an mTLS /v1/pi/models call`,
			"wait for relay health",
		);
		const probe = await waitForHealth(context, pki);
		reporter.emit(
			"health",
			"start",
			`healthz and mTLS probe passed; ${probe.models} model(s) discovered`,
			"probe mTLS and catalog",
		);
		if (!probe.ready) context.warnings.push("relay healthz reports one or more upstreams not ready");
		await probePublicRejections({
			baseUrl: context.baseUrl,
			certs: { caFile: pki.caPem, certFile: pki.clientCrt, keyFile: pki.clientKey },
			fetchImpl: context.fetchImpl,
			timeoutMs: options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS,
			warnings: context.warnings,
			...(options.signal === undefined ? {} : { signal: options.signal }),
		});
		reporter.done("health", `healthz ok; mTLS verified; ${probe.models} model${probe.models === 1 ? "" : "s"}`);

		// -- manifest + local -------------------------------------------------
		throwIfAborted(options.signal);
		reporter.start("local", `writing ${REMOTE_MANIFEST} and remotes/${context.id}.json`, "write remote setup files");
		const services: Record<string, string> = {
			edge: REMOTE_SERVICE_EDGE,
			broker: REMOTE_SERVICE_BROKER,
			gateway: REMOTE_SERVICE_GATEWAY,
		};
		if (bridge) services.tools = REMOTE_SERVICE_TOOLS;
		const portsRecord: Record<string, number> = { gateway: ports.gateway, broker: ports.broker };
		if (bridge) portsRecord.tools = ports.tools;
		const manifest: RemoteInstallManifest = {
			schema: 2,
			profile: "relay",
			remoteId: context.id,
			binaries: { relay: REMOTE_RELAY_BINARY, auth: REMOTE_AUTH_BINARY },
			login: { command: [REMOTE_RELAY_BINARY, "login"] },
			service: { user: service.user, home: SERVICE_HOME },
			services,
			ports: portsRecord,
			legacyCleanup: {
				removed: removedPaths,
				...(legacyBackup === undefined ? {} : { backup: legacyBackup.dir }),
			},
		};
		await installRemoteManifest(conn, stage, manifest);
		reporter.emit("local", "start", "remote install manifest written", "write remote manifest");

		let bridgeEntry: RemoteEntry["bridge"] | undefined;
		if (bridge && toolsClientToken !== undefined) {
			const toolsTokenFile = path.join(stateDir, "tools.token");
			await context.tx.track(toolsTokenFile);
			await writeLocalFile(toolsTokenFile, `${toolsClientToken}\n`, SECRET_MODE);
			bridgeEntry = {
				enabled: true,
				url: `wss://${publicHost}/v1/tools/bridge`,
				tokenFile: toolsTokenFile,
			};
		} else if (existing?.entry.bridge !== undefined) {
			bridgeEntry = { ...existing.entry.bridge, enabled: false };
		}

		const install: RemoteInstallEntry = {
			schema: 2,
			binaries: { relay: REMOTE_RELAY_BINARY, auth: REMOTE_AUTH_BINARY },
			login: { command: [REMOTE_RELAY_BINARY, "login"] },
			service: { user: service.user, home: SERVICE_HOME },
			services,
			ports: portsRecord,
		};
		const entry = buildRemoteEntry({
			context,
			existing: existing?.entry,
			baseUrl: context.baseUrl,
			tokenFile: pki.tokenFile,
			tls: { caFile: pki.caPem, certFile: pki.clientCrt, keyFile: pki.clientKey, pinFile: pki.serverPin },
			ssh: sshEntryFor(target, existing?.entry),
			...(bridgeEntry === undefined ? {} : { bridge: bridgeEntry }),
			install,
		});
		const remoteFile = await writeRemoteEntryAtomic(entry, {
			env: context.env,
			home: context.remoteHome,
			forceProvider: options.forceProvider === true,
		});
		reporter.emit("local", "start", "local inventory entry written", "write local inventory");
		reporter.done("local", `remote "${context.id}" is configured`);
		context.tx.commit();

		if (!bridge) {
			context.warnings.push("tool bridge is disabled (--bridge off); omp-relay-tools is not installed");
		}
		if (probe.models === 0) {
			context.warnings.push(
				`relay model catalog is empty; run /remote-models login ${context.id} <provider> to add credentials`,
			);
		}
		if (hasConfig) {
			context.warnings.push(
				"regenerated the managed config and the four units; gateway/tools tokens were preserved from the existing env files",
			);
		} else {
			const gatewayNote =
				egressConfig?.policy === "enforce" ? `; egress is pinned to ${egressConfig.allowed?.join(", ")}` : "";
			context.warnings.push(
				`generated a managed pi-native forward config pointing at http://127.0.0.1:${ports.gateway}${gatewayNote}`,
			);
		}
		context.warnings.push(
			`CA private keys kept locally at ${pki.caKey} and ${pki.clientCaKey} (mode 600); ` +
				"back them up if you need to reissue certificates",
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
		let remoteOk = true;
		let legacyOk = true;
		if (mutated) {
			if (newBackup !== undefined) {
				remoteOk = await rollbackRemoteFiles(conn, newBackup).catch(() => false);
			} else if (beforeStack !== undefined) {
				remoteOk = await restoreServiceStates(conn, beforeStack).catch(() => false);
			}
			if (legacyStopAttempted && legacyBackup !== undefined) {
				legacyOk = await restoreLegacy(conn, legacyBackup).catch(() => false);
			}
			if (!remoteOk) {
				context.warnings.push(
					"remote rollback did not complete; inspect the relay and the staging backup before retrying",
				);
			}
			if (!legacyOk) {
				context.warnings.push(
					`legacy rollback did not complete; restore with: sudo tar -C / -xzf ${legacyBackup?.dir}/legacy-files.tar.gz && sudo systemctl daemon-reload`,
				);
			}
		}
		if (localMutated) await context.tx.rollback();
		context.tx.commit();
		if (mutated) context.rolledBack = remoteOk && legacyOk;
		else if (localMutated) context.rolledBack = true;
		throw error;
	} finally {
		// An incomplete rollback leaves the backup under <stage>/backup as the
		// only copy of the files the install replaced. Deleting the stage there
		// would destroy the evidence and the restore source, so keep it.
		const keepStage = stage !== undefined && context.rolledBack === false;
		if (stage !== undefined && keepStage) {
			context.warnings.push(
				`remote rollback did not complete; kept the staging directory ${stage} for recovery ` +
					`(any pre-install file backup is under ${stage}/backup)`,
			);
		} else if (stage !== undefined) {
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
 * Operational failures (bad target, untrusted host key, upload/health/install
 * errors) are returned as `{ ok: false, error, errorCode }`; the result also
 * carries the full progress history and whether mutated state was rolled
 * back. Callbacks are optional and never receive tokens, passwords or
 * certificate contents.
 */
export async function connectRemote(options: ConnectOptions, callbacks: ConnectCallbacks = {}): Promise<ConnectResult> {
	const env = options.env ?? process.env;
	const reporter = new StageReporter(callbacks.onProgress, callbacks.onTransfer);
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
			// Start the local artifact preflight before the SSH handshake so a
			// rebuild overlaps the remote inspection. Rejections are consumed
			// again when installRemote awaits it before upload.
			const inputs = prepareInstallInputs(options, env, reporter, options.dryRun === true);
			void inputs.catch(() => {});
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
