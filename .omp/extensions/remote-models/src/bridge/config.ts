/**
 * `bridge` section of the external remote-models config.
 *
 * The bridge dials the edge at `wss://<gateway>/v1/tools/bridge`; the edge
 * terminates mTLS on the same 443 listener as the model API and proxies to a
 * loopback tool broker. `tokenEnv` names the device's edge **tools** token
 * (or `tokenFile` points at a local file holding it), which is independent
 * from the model token and is only ever sent on this WebSocket.
 *
 * The bridge is enabled by default (`enabled: true`); a remote opts out with
 * `bridge.enabled: false`. Execution is permissive by design: `allowlist`,
 * `cwdRoot` and `safePath` are optional, and an omitted/empty value means
 * "no restriction" rather than a static allowlist. Timeouts, the output cap,
 * concurrency, audit and pause/resume remain enforced.
 *
 * TLS: `bridge.tls.caFile/certFile/keyFile` (absolute paths, cert/key paired)
 * carry the device mTLS identity. When the bridge section omits them the
 * top-level `tls` files are inherited, so one device certificate serves both
 * the model API and the tools route. Any configured TLS file requires `wss`.
 */
import * as path from "node:path";
import { isRecord } from "./protocol";

export interface BridgeTlsConfig {
	caFile?: string;
	/** PEM client certificate presented to the edge (requires keyFile). */
	certFile?: string;
	/** PEM private key for `certFile` (requires certFile). */
	keyFile?: string;
	rejectUnauthorized?: boolean;
}

/** Top-level TLS files inherited when the bridge section has none. */
export interface BridgeTlsFallback {
	caFile?: string;
	certFile?: string;
	keyFile?: string;
}

/**
 * Reserved local-classifier guard. v1 parses and exposes this configuration
 * but never runs a classifier; `mode` is accepted so a future enforce pass
 * can tighten execution without a config change. A classifier runs locally,
 * sees only a summary (argv, relative cwd, job id), and may only tighten the
 * transport/resource rules — never relax them.
 */
export type BridgeGuardMode = "off" | "monitor" | "enforce";

export interface BridgeClassifierGuardConfig {
	/** `off` in v1; `monitor`/`enforce` are reserved for a future classifier. */
	mode: BridgeGuardMode;
	/** Local model endpoint (placeholder; never a relay endpoint). */
	endpoint?: string;
	timeoutMs: number;
	/** A timeout or classifier failure denies the job when true. */
	failClosed: boolean;
}

export interface BridgeGuardConfig {
	classifier: BridgeClassifierGuardConfig;
}

/** Request a future local classifier would receive. No classifier runs in v1. */
export interface BridgeGuardRequest {
	jobId: string;
	argv: string[];
	/** Path relative to the cwd root, or the absolute cwd when unrestricted. */
	cwd: string;
}

export type BridgeGuardVerdict = "allow" | "ask" | "deny";

/** Reserved hook for a future local classifier; not invoked in v1. */
export type BridgeGuardCheck = (request: BridgeGuardRequest) => BridgeGuardVerdict | Promise<BridgeGuardVerdict>;

export interface BridgeConfig {
	/** Auto-connect on session_start. Defaults to true (always-on bridge). */
	enabled: boolean;
	/** wss://<gateway>/v1/tools/bridge endpoint (edge, not the broker). */
	url: string;
	/** Environment variable that holds the device's edge tools token. */
	tokenEnv?: string;
	/** Local file that holds the edge tools token (exclusive with tokenEnv). */
	tokenFile?: string;
	/**
	 * Resolved tools-token value handed in by the runtime (from tokenEnv or
	 * tokenFile). Internal only: defined non-enumerably so JSON serialization,
	 * object spreads, logs and status never carry it. `RemoteBridge` reads
	 * tokenEnv/tokenFile as a fallback for standalone use.
	 */
	resolvedToken?: string;
	/** Stable id; generated per process when omitted. */
	bridgeId?: string;
	/**
	 * Optional argv[0] restrictor. Empty (the default) means permissive: any
	 * executable reachable from PATH may run.
	 */
	allowlist: string[];
	/** Optional cwd root. Omitted means no working-directory restriction. */
	cwdRoot?: string;
	/** Search path for bare programs and the child PATH; defaults to process PATH. */
	safePath?: string;
	defaultTimeoutMs: number;
	maxTimeoutMs: number;
	maxOutputBytes: number;
	maxConcurrentJobs: number;
	/** Local-only JSONL audit file. */
	auditLog?: string;
	/** Env keys the broker may set per request. Everything else is dropped. */
	envAllowlist: string[];
	/** Static environment for every child; PATH is always forced to safePath/PATH. */
	env: Record<string, string>;
	/** Reserved local-classifier guard; parsed but not enforced in v1. */
	guard?: BridgeGuardConfig;
	tls?: BridgeTlsConfig;
	reconnectMinMs: number;
	reconnectMaxMs: number;
	/** Escape hatch for local development only; production must use wss. */
	allowInsecureWs: boolean;
}

export interface ParsedBridgeSection {
	present: boolean;
	enabled: boolean;
	config?: BridgeConfig;
	error?: string;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const BRIDGE_ID = /^[A-Za-z0-9._-]{1,64}$/;
/** Fields that make a legacy section an actual bridge definition. */
const CONFIG_FIELDS = ["url", "tokenEnv", "tokenFile"] as const;

/**
 * Parse the optional legacy `bridge` object. A missing section or a bare
 * `{ "enabled": false }` marker is a clean "disabled" state; malformed
 * sections report an error without failing the provider registration.
 * A configured section defaults to enabled, matching inventory entries.
 */
export function parseBridgeSection(section: unknown, fallbackTls?: BridgeTlsFallback): ParsedBridgeSection {
	if (section === undefined) return { present: false, enabled: false };
	if (!isRecord(section)) return { present: true, enabled: false, error: "bridge must be a JSON object" };

	const enabledExplicit = section.enabled !== undefined;
	let enabled: boolean;
	try {
		enabled = optionalBool(section, "enabled", true);
	} catch (error) {
		return {
			present: true,
			enabled: false,
			error: error instanceof Error ? error.message : String(error),
		};
	}

	if (!CONFIG_FIELDS.some(field => section[field] !== undefined)) {
		if (enabledExplicit && enabled) {
			return {
				present: true,
				enabled,
				error: "bridge.enabled is true but url and a token source are missing",
			};
		}
		// Nothing to connect: a bare marker (or an empty object) is inert.
		return { present: true, enabled: false, config: undefined };
	}

	try {
		return { present: true, enabled, config: parseBridgeConfig(section, fallbackTls) };
	} catch (error) {
		return {
			present: true,
			enabled,
			error: error instanceof Error ? error.message : String(error),
		};
	}
}

/**
 * Parse the per-remote bridge definition. `url` and one token source are
 * required; policy fields (`allowlist`, `cwdRoot`, `safePath`) are optional
 * and omitted values mean "no restriction".
 */
export function parseBridgeConfig(
	section: Record<string, unknown>,
	fallbackTls?: BridgeTlsFallback,
): BridgeConfig {
	const url = requireString(section, "url");
	let parsedUrl: URL;
	try {
		parsedUrl = new URL(url);
	} catch {
		throw new Error("url is not a valid URL");
	}
	if (parsedUrl.username.length > 0 || parsedUrl.password.length > 0) {
		throw new Error("url must not embed credentials");
	}
	if (parsedUrl.search.length > 0 || parsedUrl.hash.length > 0) {
		throw new Error("url must not carry a query or fragment");
	}
	const allowInsecureWs = optionalBool(section, "allowInsecureWs", false);
	const tls = parseBridgeTls(section.tls, fallbackTls);
	assertBridgeTransport(parsedUrl, tls, allowInsecureWs);

	// Tools token: independent from the model token; exactly one source.
	const tokenEnv = optionalString(section, "tokenEnv");
	if (tokenEnv !== undefined && !ENV_NAME.test(tokenEnv)) {
		throw new Error("tokenEnv must be an environment variable name");
	}
	const tokenFile = optionalString(section, "tokenFile");
	if (tokenFile !== undefined && !path.isAbsolute(tokenFile)) {
		throw new Error("tokenFile must be an absolute path");
	}
	if (tokenEnv !== undefined && tokenFile !== undefined) {
		throw new Error("tokenEnv and tokenFile are mutually exclusive");
	}
	if (tokenEnv === undefined && tokenFile === undefined) {
		throw new Error("tokenEnv or tokenFile is required (the edge tools token is separate from the model token)");
	}

	const bridgeId = optionalString(section, "bridgeId");
	if (bridgeId !== undefined && !BRIDGE_ID.test(bridgeId)) {
		throw new Error("bridgeId must match [A-Za-z0-9._-]{1,64}");
	}

	// Optional static allowlist; empty means permissive execution.
	const allowlist = optionalStringArray(section, "allowlist", 128);
	for (const entry of allowlist) {
		if (entry.includes("\0")) throw new Error("allowlist entries must not contain NUL");
		if (entry.includes("/") && !path.isAbsolute(entry)) {
			throw new Error("allowlist program paths must be absolute");
		}
	}

	const cwdRoot = optionalString(section, "cwdRoot");
	if (cwdRoot !== undefined && !path.isAbsolute(cwdRoot)) throw new Error("cwdRoot must be an absolute path");

	const safePath = optionalString(section, "safePath");
	if (safePath !== undefined && safePath.includes("\0")) throw new Error("safePath must not contain NUL");

	const defaultTimeoutMs = optionalInt(section, "defaultTimeoutMs", 10_000, 1, 10 * 60_000);
	const maxTimeoutMs = optionalInt(section, "maxTimeoutMs", 30_000, 1, 10 * 60_000);
	if (maxTimeoutMs < defaultTimeoutMs) throw new Error("maxTimeoutMs must be at least defaultTimeoutMs");
	const maxOutputBytes = optionalInt(section, "maxOutputBytes", 256 * 1024, 1, 16 * 1024 * 1024);
	const maxConcurrentJobs = optionalInt(section, "maxConcurrentJobs", 2, 1, 32);

	const auditLog = optionalString(section, "auditLog");
	if (auditLog !== undefined && !path.isAbsolute(auditLog)) throw new Error("auditLog must be an absolute path");

	const envAllowlist = optionalStringArray(section, "envAllowlist", 64);
	for (const key of envAllowlist) {
		if (!ENV_NAME.test(key)) throw new Error(`envAllowlist entry ${key} is not an environment variable name`);
	}

	let env: Record<string, string> = {};
	if (section.env !== undefined) {
		if (!isRecord(section.env)) throw new Error("env must be a JSON object");
		env = {};
		for (const [key, value] of Object.entries(section.env)) {
			if (!ENV_NAME.test(key) || typeof value !== "string" || value.length > 4096 || value.includes("\0")) {
				throw new Error("env keys and values are invalid");
			}
			env[key] = value;
		}
	}

	const guard = parseBridgeGuard(section.guard);

	const reconnectMinMs = optionalInt(section, "reconnectMinMs", 1_000, 100, 5 * 60_000);
	const reconnectMaxMs = optionalInt(section, "reconnectMaxMs", 30_000, 100, 30 * 60_000);
	if (reconnectMaxMs < reconnectMinMs) throw new Error("reconnectMaxMs must be at least reconnectMinMs");

	return {
		enabled: optionalBool(section, "enabled", true),
		url,
		tokenEnv,
		tokenFile,
		bridgeId,
		allowlist,
		cwdRoot,
		safePath,
		defaultTimeoutMs,
		maxTimeoutMs,
		maxOutputBytes,
		maxConcurrentJobs,
		auditLog,
		envAllowlist,
		env,
		guard,
		tls,
		reconnectMinMs,
		reconnectMaxMs,
		allowInsecureWs,
	};
}

/**
 * Parse the reserved `bridge.guard` object. Only the shape is validated; no
 * classifier runs in v1 and the parsed mode has no effect yet.
 */
export function parseBridgeGuard(raw: unknown): BridgeGuardConfig | undefined {
	if (raw === undefined) return undefined;
	if (!isRecord(raw)) throw new Error("guard must be a JSON object");
	const classifierRaw = raw.classifier;
	if (classifierRaw === undefined) {
		return { classifier: { mode: "off", timeoutMs: 2_000, failClosed: true } };
	}
	if (!isRecord(classifierRaw)) throw new Error("guard.classifier must be a JSON object");

	const modeRaw = classifierRaw.mode;
	let mode: BridgeGuardMode = "off";
	if (modeRaw !== undefined) {
		if (modeRaw !== "off" && modeRaw !== "monitor" && modeRaw !== "enforce") {
			throw new Error('guard.classifier.mode must be "off", "monitor" or "enforce"');
		}
		mode = modeRaw;
	}
	const endpoint = optionalString(classifierRaw, "endpoint");
	const timeoutMs = optionalInt(classifierRaw, "timeoutMs", 2_000, 100, 60_000);
	const failClosed = optionalBool(classifierRaw, "failClosed", true);

	const classifier: BridgeClassifierGuardConfig = { mode, timeoutMs, failClosed };
	if (endpoint !== undefined) classifier.endpoint = endpoint;
	return { classifier };
}

/** True when the bridge presents any TLS material (CA or client identity). */
export function bridgeTlsConfigured(tls: BridgeTlsConfig | undefined): boolean {
	return tls !== undefined && (tls.caFile !== undefined || tls.certFile !== undefined || tls.keyFile !== undefined);
}

/** Hostnames that may use plain ws with `allowInsecureWs` (development). */
function isLoopbackHostname(hostname: string): boolean {
	const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
	return host === "localhost" || host === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Transport floor for the bridge socket: wss by default; plain ws only for a
 * loopback host explicitly opted in with allowInsecureWs. Any configured TLS
 * file requires wss so a device certificate is never silently bypassed.
 */
function assertBridgeTransport(url: URL, tls: BridgeTlsConfig | undefined, allowInsecureWs: boolean): void {
	if (url.protocol !== "wss:" && url.protocol !== "ws:") {
		throw new Error("url must use wss or ws");
	}
	if (bridgeTlsConfigured(tls) && url.protocol !== "wss:") {
		throw new Error("url must use wss when tls.caFile/tls.certFile/tls.keyFile is configured");
	}
	if (url.protocol === "ws:") {
		if (!allowInsecureWs) {
			throw new Error("url must use wss (ws is allowed only with allowInsecureWs: true)");
		}
		if (!isLoopbackHostname(url.hostname)) {
			throw new Error("allowInsecureWs is only allowed for a loopback host");
		}
	}
}

/**
 * Parse `bridge.tls`, inheriting top-level device TLS files when the bridge
 * section does not set its own. Paths must be absolute and certFile/keyFile
 * must stay paired after inheritance.
 */
export function parseBridgeTls(raw: unknown, fallback?: BridgeTlsFallback): BridgeTlsConfig | undefined {
	if (raw === undefined && fallback === undefined) return undefined;
	if (raw !== undefined && !isRecord(raw)) throw new Error("tls must be a JSON object");
	const record = (raw ?? {}) as Record<string, unknown>;

	let caFile = optionalString(record, "caFile");
	if (caFile !== undefined && !path.isAbsolute(caFile)) throw new Error("tls.caFile must be an absolute path");
	let certFile = optionalString(record, "certFile");
	if (certFile !== undefined && !path.isAbsolute(certFile)) {
		throw new Error("tls.certFile must be an absolute path");
	}
	let keyFile = optionalString(record, "keyFile");
	if (keyFile !== undefined && !path.isAbsolute(keyFile)) {
		throw new Error("tls.keyFile must be an absolute path");
	}

	caFile ??= fallback?.caFile;
	certFile ??= fallback?.certFile;
	keyFile ??= fallback?.keyFile;
	if ((certFile === undefined) !== (keyFile === undefined)) {
		throw new Error("tls.certFile and tls.keyFile must be provided together");
	}
	if (raw === undefined && caFile === undefined && certFile === undefined && keyFile === undefined) {
		return undefined;
	}

	const tls: BridgeTlsConfig = { rejectUnauthorized: optionalBool(record, "rejectUnauthorized", true) };
	if (caFile !== undefined) tls.caFile = caFile;
	if (certFile !== undefined) tls.certFile = certFile;
	if (keyFile !== undefined) tls.keyFile = keyFile;
	return tls;
}

function requireString(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	if (typeof value !== "string" || value.length === 0) throw new Error(`${key} must be a non-empty string`);
	return value;
}

function optionalString(record: Record<string, unknown>, key: string): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.length === 0) throw new Error(`${key} must be a non-empty string`);
	return value;
}

function optionalStringArray(record: Record<string, unknown>, key: string, max: number): string[] {
	const value = record[key];
	if (value === undefined) return [];
	if (!Array.isArray(value) || value.length > max)
		throw new Error(`${key} must be an array of at most ${max} strings`);
	if (!value.every(item => typeof item === "string" && item.length > 0)) {
		throw new Error(`${key} must contain non-empty strings`);
	}
	return value as string[];
}

function optionalBool(record: Record<string, unknown>, key: string, fallback: boolean): boolean {
	const value = record[key];
	if (value === undefined) return fallback;
	if (typeof value !== "boolean") throw new Error(`${key} must be a boolean`);
	return value;
}

function optionalInt(record: Record<string, unknown>, key: string, fallback: number, min: number, max: number): number {
	const value = record[key];
	if (value === undefined) return fallback;
	if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
		throw new Error(`${key} must be an integer between ${min} and ${max}`);
	}
	return value as number;
}
