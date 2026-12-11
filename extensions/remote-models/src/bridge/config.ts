/**
 * `bridge` section of the external remote-models config.
 *
 * The bridge dials the edge at `wss://<gateway>/v1/tools/bridge`; the edge
 * terminates mTLS on the same 443 listener as the model API and proxies to a
 * loopback tool broker. `tokenEnv` names the device's edge **tools** token,
 * which is independent from the model token and is only ever sent on this
 * WebSocket. The section is disabled by default (`enabled: false`); the
 * provider works without it.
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

export interface BridgeConfig {
	/** Auto-connect on session_start. Manual connect works regardless. */
	enabled: boolean;
	/** wss://<gateway>/v1/tools/bridge endpoint (edge, not the broker). */
	url: string;
	/** Environment variable that holds the device's edge tools token. */
	tokenEnv: string;
	/** Stable id; generated per process when omitted. */
	bridgeId?: string;
	/** argv[0] values the broker may run: bare names resolved on safePath, or exact program paths. */
	allowlist: string[];
	/** Every requested cwd must resolve inside this directory. */
	cwdRoot: string;
	/** Search path used to resolve bare allowlist entries; also the child PATH. */
	safePath: string;
	defaultTimeoutMs: number;
	maxTimeoutMs: number;
	maxOutputBytes: number;
	maxConcurrentJobs: number;
	/** Local-only JSONL audit file. */
	auditLog?: string;
	/** Env keys the broker may set per request. Everything else is dropped. */
	envAllowlist: string[];
	/** Static environment for every child; PATH is always forced to safePath. */
	env: Record<string, string>;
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
const CORE_FIELDS = ["url", "tokenEnv", "allowlist", "cwdRoot", "safePath"] as const;

/**
 * Parse the optional `bridge` object. A missing section or a bare
 * `{ "enabled": false }` marker is a clean "disabled" state; malformed
 * sections report an error without failing the provider registration.
 */
export function parseBridgeSection(section: unknown, fallbackTls?: BridgeTlsFallback): ParsedBridgeSection {
	if (section === undefined) return { present: false, enabled: false };
	if (!isRecord(section)) return { present: true, enabled: false, error: "bridge must be a JSON object" };

	let enabled = false;
	if (section.enabled !== undefined) {
		if (typeof section.enabled !== "boolean") {
			return { present: true, enabled: false, error: "bridge.enabled must be a boolean" };
		}
		enabled = section.enabled;
	}

	if (!CORE_FIELDS.some(field => section[field] !== undefined)) {
		if (enabled) {
			return {
				present: true,
				enabled,
				error: "bridge.enabled is true but url/tokenEnv/allowlist/cwdRoot/safePath are missing",
			};
		}
		return { present: true, enabled, config: undefined };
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

	const tokenEnv = requireString(section, "tokenEnv");
	if (!ENV_NAME.test(tokenEnv)) throw new Error("tokenEnv must be an environment variable name");

	const bridgeId = optionalString(section, "bridgeId");
	if (bridgeId !== undefined && !BRIDGE_ID.test(bridgeId)) {
		throw new Error("bridgeId must match [A-Za-z0-9._-]{1,64}");
	}

	const allowlist = requireStringArray(section, "allowlist", 128);
	for (const entry of allowlist) {
		if (entry.includes("\0")) throw new Error("allowlist entries must not contain NUL");
		if (entry.includes("/") && !path.isAbsolute(entry)) {
			throw new Error("allowlist program paths must be absolute");
		}
	}

	const cwdRoot = requireString(section, "cwdRoot");
	if (!path.isAbsolute(cwdRoot)) throw new Error("cwdRoot must be an absolute path");

	const safePath = requireString(section, "safePath");
	if (safePath.includes("\0")) throw new Error("safePath must not contain NUL");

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


	const reconnectMinMs = optionalInt(section, "reconnectMinMs", 1_000, 100, 5 * 60_000);
	const reconnectMaxMs = optionalInt(section, "reconnectMaxMs", 30_000, 100, 30 * 60_000);
	if (reconnectMaxMs < reconnectMinMs) throw new Error("reconnectMaxMs must be at least reconnectMinMs");

	return {
		enabled: optionalBool(section, "enabled", false),
		url,
		tokenEnv,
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
		tls,
		reconnectMinMs,
		reconnectMaxMs,
		allowInsecureWs,
	};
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

function requireStringArray(record: Record<string, unknown>, key: string, max: number): string[] {
	const value = record[key];
	if (!Array.isArray(value) || value.length === 0 || value.length > max) {
		throw new Error(`${key} must be an array of 1..${max} strings`);
	}
	if (!value.every(item => typeof item === "string" && item.length > 0)) {
		throw new Error(`${key} must contain non-empty strings`);
	}
	return value as string[];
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
