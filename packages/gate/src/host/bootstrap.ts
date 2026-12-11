/**
 * First-run gate config bootstrap.
 *
 * A fresh checkout has no `~/.config/omp/gate/config.json`, so
 * `packages/coding-agent/scripts/omp` cannot start the gate. This module
 * derives a safe starting config from values it can observe on the host:
 *
 * - upstream DNS from `resolvectl status` / systemd-resolved's resolv.conf,
 *   then non-loopback `/etc/resolv.conf` servers, then public resolvers;
 * - the direct egress IP from Cloudflare's `cdn-cgi/trace`, requested through
 *   `node:https` rather than `fetch` so a stale `HTTP(S)_PROXY` in the
 *   environment cannot route the probe through the very proxy being checked.
 *
 * An existing config is never overwritten. When the egress probe fails the
 * config is still written with `defaultMode: "off"` and an empty allow-list:
 * the gate runs but cannot block provider traffic before a human tunes it.
 */

import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as https from "node:https";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import type { ConfigStore, GateLogger, LoadedGateConfig } from "../shared/interfaces";
import { parseIp } from "../shared/net";
import { type GatePaths, resolveGatePaths } from "../shared/paths";
import { parseTraceText } from "../shared/purity";
import { type Clock, type GateConfig, type GateMode, SYSTEM_CLOCK, createDefaultGateConfig } from "../shared/types";
import { createFileConfigStore, formatGateConfig, readIntegrityMarker } from "./config";

/** Trace endpoints tried in order; both answer with a `cdn-cgi/trace` body. */
export const BOOTSTRAP_TRACE_URLS = ["https://chatgpt.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"] as const;

export const CLOUDFLARE_DNS_SERVERS = ["1.1.1.1", "1.0.0.1"] as const;
export const SINGAPORE_DNS_SERVERS = ["165.21.83.88", "165.21.100.88"] as const;
export const GOOGLE_DNS_SERVERS = ["8.8.8.8", "8.8.4.4"] as const;
/** Last-resort resolvers when the host exposes none of its own. */
export const PUBLIC_DNS_SERVERS = ["1.1.1.1", "8.8.8.8"] as const;
export const RESOLV_CONF_PATHS = ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] as const;

export const DEFAULT_BOOTSTRAP_TRACE_TIMEOUT_MS = 5_000;
const MAX_TRACE_BODY_BYTES = 64 * 1024;
const RESOLVECTL_TIMEOUT_MS = 2_000;

/* ------------------------------------------------------------------------- */
/* Errors and result                                                          */
/* ------------------------------------------------------------------------- */

export type GateBootstrapErrorCode = "invalid_args" | "integrity";

/** Thrown when bootstrap cannot leave a valid, signed config behind. */
export class GateBootstrapError extends Error {
	readonly code: GateBootstrapErrorCode;

	constructor(code: GateBootstrapErrorCode, message: string) {
		super(message);
		this.name = "GateBootstrapError";
		this.code = code;
	}
}

/** Direct egress observation; `loc` is the trace's Cloudflare country code. */
export interface EgressObservation {
	ip: string;
	loc: string;
	url: string;
}

export interface BootstrapResult {
	created: boolean;
	path: string;
	defaultMode: GateMode | null;
	dnsServers: string[];
	egress: EgressObservation | null;
	hash: string | null;
}

/* ------------------------------------------------------------------------- */
/* DNS detection                                                              */
/* ------------------------------------------------------------------------- */

export interface DnsDetectionDependencies {
	/** `resolvectl status` output, or null when the command is unavailable. */
	runResolvectl?: () => Promise<string | null>;
	/** Read a resolv.conf-style file. Return null (or throw) when it is absent. */
	readFile?: (filePath: string) => Promise<string | null>;
}

function isLoopbackAddress(value: string): boolean {
	const parsed = parseIp(value);
	if (!parsed) return false;
	// 127.0.0.0/8 and ::1 are stub/local nameservers, never a usable upstream.
	return parsed.version === 4 ? parsed.address >> 24n === 127n : parsed.address === 1n;
}

/** Trim, drop invalid/loopback stub entries, and deduplicate while keeping order. */
function uniqueNameservers(values: readonly string[]): string[] {
	const seen = new Set<string>();
	const result: string[] = [];
	for (const raw of values) {
		const value = raw.trim();
		if (value.length === 0 || net.isIP(value) === 0 || isLoopbackAddress(value)) continue;
		if (seen.has(value)) continue;
		seen.add(value);
		result.push(value);
	}
	return result;
}

/** Extract and normalize `DNS Servers:` rows from `resolvectl status`. */
export function parseResolvectlStatus(text: string): string[] {
	const servers: string[] = [];
	for (const line of text.split(/\r?\n/)) {
		const match = /^\s*DNS Servers:\s*(.*?)\s*$/i.exec(line);
		if (!match) continue;
		servers.push(...match[1].split(/\s+/));
	}
	return uniqueNameservers(servers);
}

/** Extract and normalize `nameserver` rows from a resolv.conf document. */
export function parseResolvConfNameservers(text: string): string[] {
	const servers: string[] = [];
	for (const line of text.split(/\r?\n/)) {
		const match = /^\s*nameserver\s+(\S+)/i.exec(line);
		if (match) servers.push(match[1]);
	}
	return uniqueNameservers(servers);
}

function runResolvectlStatus(): Promise<string | null> {
	return new Promise(resolve => {
		execFile(
			"resolvectl",
			["status"],
			{ timeout: RESOLVECTL_TIMEOUT_MS, maxBuffer: 1024 * 1024 },
			(error, stdout) => {
				resolve(error ? null : stdout);
			},
		);
	});
}

function readResolvFile(filePath: string): Promise<string | null> {
	return fs.readFile(filePath, "utf8").catch(() => null);
}

/**
 * Upstream DNS servers for this host, in preference order:
 * `resolvectl status`, `/run/systemd/resolve/resolv.conf`, non-loopback
 * `/etc/resolv.conf`, then public Cloudflare/Google resolvers.
 */
export async function detectDnsServers(deps: DnsDetectionDependencies = {}): Promise<string[]> {
	const runResolvectl = deps.runResolvectl ?? runResolvectlStatus;
	const readFile = deps.readFile ?? readResolvFile;
	try {
		const status = await runResolvectl();
		const servers = status === null ? [] : parseResolvectlStatus(status);
		if (servers.length > 0) return servers;
	} catch {
		// resolvectl is optional; fall through to the files.
	}
	for (const filePath of RESOLV_CONF_PATHS) {
		try {
			const text = await readFile(filePath);
			if (text === null) continue;
			const servers = parseResolvConfNameservers(text);
			if (servers.length > 0) return servers;
		} catch {
			// Unreadable resolv.conf: try the next source.
		}
	}
	return [...PUBLIC_DNS_SERVERS];
}

/* ------------------------------------------------------------------------- */
/* Direct egress probe                                                        */
/* ------------------------------------------------------------------------- */

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/**
 * One no-proxy HTTPS GET. `agent: false` gives the request its own agent and,
 * together with `node:https` itself, ignores `HTTP(S)_PROXY` / `ALL_PROXY`.
 */
function requestTraceBody(url: string, timeoutMs: number): Promise<string> {
	return new Promise((resolve, reject) => {
		const request = https.request(
			url,
			{
				agent: false,
				headers: { "cache-control": "no-store", "user-agent": "omp-gate-bootstrap" },
			},
			response => {
				const status = response.statusCode ?? 0;
				if (status < 200 || status >= 300) {
					response.resume();
					reject(new Error(`HTTP ${status}`));
					return;
				}
				const chunks: Buffer[] = [];
				let size = 0;
				response.on("data", (chunk: Buffer) => {
					size += chunk.length;
					if (size > MAX_TRACE_BODY_BYTES) {
						request.destroy(new Error(`trace body exceeds ${MAX_TRACE_BODY_BYTES} bytes`));
						return;
					}
					chunks.push(chunk);
				});
				response.on("error", reject);
				response.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
			},
		);
		request.setTimeout(timeoutMs, () => request.destroy(new Error(`timeout after ${timeoutMs}ms`)));
		request.on("error", reject);
		request.end();
	});
}

export interface DirectEgressOptions {
	urls?: readonly string[];
	timeoutMs?: number;
	clock?: Clock;
	logger?: GateLogger;
}

/** Ask each trace URL directly which IP/country the internet sees. */
export async function probeDirectEgress(options: DirectEgressOptions = {}): Promise<EgressObservation | null> {
	const urls = options.urls ?? BOOTSTRAP_TRACE_URLS;
	const timeoutMs = options.timeoutMs ?? DEFAULT_BOOTSTRAP_TRACE_TIMEOUT_MS;
	const clock = options.clock ?? SYSTEM_CLOCK;
	for (const url of urls) {
		try {
			const body = await requestTraceBody(url, timeoutMs);
			const trace = parseTraceText(body, clock.isoNow());
			if (trace && net.isIP(trace.ip) !== 0) {
				return { ip: trace.ip, loc: trace.loc, url };
			}
			options.logger?.debug("egress trace returned no IP", { url });
		} catch (error) {
			options.logger?.debug("egress trace failed", { url, error: errorMessage(error) });
		}
	}
	return null;
}

/* ------------------------------------------------------------------------- */
/* Config construction                                                        */
/* ------------------------------------------------------------------------- */

export interface BootstrapConfigOptions {
	dnsServers?: readonly string[];
	egress?: EgressObservation | null;
}

function dedupeCandidateGroups(groups: readonly (readonly string[])[]): string[][] {
	const seen = new Set<string>();
	const result: string[][] = [];
	for (const group of groups) {
		const servers = uniqueNameservers(group);
		if (servers.length === 0) continue;
		const key = servers.join(",");
		if (seen.has(key)) continue;
		seen.add(key);
		result.push(servers);
	}
	return result;
}

/**
 * Starting config for a fresh host. Guardrails not named here keep
 * `createDefaultGateConfig()` values; only host-derived inputs and the
 * ip.net.coffee limitation documented in `docs/custom/omp-gate.md` change.
 */
export function createBootstrapGateConfig(options: BootstrapConfigOptions = {}): GateConfig {
	const detected = uniqueNameservers(options.dnsServers ?? []);
	const egress = options.egress && net.isIP(options.egress.ip) !== 0 ? options.egress : null;
	// A Singapore egress must not inherit an upstream resolver that forwards
	// through CN. Prefer Singtel's Singapore resolvers, then the detected
	// host set. This is what BrowserLeaks observes as the standard SG path.
	const singapore = egress?.loc?.trim().toUpperCase() === "SG" ? [...SINGAPORE_DNS_SERVERS] : [];
	const ordered = uniqueNameservers([...singapore, ...detected]);
	const dnsServers = ordered.length > 0 ? ordered : [...PUBLIC_DNS_SERVERS];

	const config = createDefaultGateConfig();
	config.gate.defaultMode = egress ? "dry-run" : "off";
	config.dns.servers = dnsServers;
	config.dns.candidates = dedupeCandidateGroups([
		[...SINGAPORE_DNS_SERVERS],
		...((options.dnsServers ?? []).length > 0 ? [detected] : []),
		[...CLOUDFLARE_DNS_SERVERS],
		[...GOOGLE_DNS_SERVERS],
	]);
	// BrowserLeaks is the primary leak source; require an observed resolver
	// when the gate is enabled so a hidden/leaking DNS path fails closed.
	config.dns.leak.requireAnyResolver = true;
	config.egress.probeUrls = [...BOOTSTRAP_TRACE_URLS];
	config.egress.allowed = egress ? [egress.ip] : [];
	config.purity.requireSources = ["cdnping", "ip125"];
	return config;
}

/* ------------------------------------------------------------------------- */
/* Bootstrap                                                                  */
/* ------------------------------------------------------------------------- */

export interface BootstrapOptions {
	paths?: GatePaths;
	env?: Record<string, string | undefined>;
	clock?: Clock;
	logger?: GateLogger;
	/** Upstream DNS detection; defaults to `detectDnsServers()`. */
	detectDns?: () => Promise<string[]>;
	/** Direct egress trace probe; defaults to `probeDirectEgress()`. */
	probeEgress?: () => Promise<EgressObservation | null>;
	/** Filesystem existence probe; defaults to `fs.access`. */
	fileExists?: (filePath: string) => Promise<boolean>;
	/** Injected config store; defaults to `createFileConfigStore()`. */
	store?: ConfigStore;
	/** Per-URL trace timeout. */
	timeoutMs?: number;
}

const SILENT_GATE_LOGGER: GateLogger = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

function defaultFileExists(filePath: string): Promise<boolean> {
	return fs.access(filePath).then(
		() => true,
		() => false,
	);
}

function existingResult(paths: GatePaths): BootstrapResult {
	return {
		created: false,
		path: paths.configPath,
		defaultMode: null,
		dnsServers: [],
		egress: null,
		hash: null,
	};
}

async function safeDetectDns(detect: () => Promise<string[]>, logger: GateLogger): Promise<string[]> {
	try {
		return await detect();
	} catch (error) {
		logger.warn("DNS detection failed; falling back to public resolvers", { error: errorMessage(error) });
		return [...PUBLIC_DNS_SERVERS];
	}
}

async function safeProbeEgress(
	probe: () => Promise<EgressObservation | null>,
	logger: GateLogger,
): Promise<EgressObservation | null> {
	try {
		return await probe();
	} catch (error) {
		logger.warn("egress probe failed; gate config will default to off", { error: errorMessage(error) });
		return null;
	}
}

/**
 * Write through the config store's atomic path. `restore()` validates the
 * document, writes config.json with mode 0600, and refreshes `config.json.sig`
 * with the same clock/hash contract used by tuning applies.
 */
async function writeThroughRestore(store: ConfigStore, config: GateConfig): Promise<LoadedGateConfig> {
	const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-bootstrap-"));
	try {
		const draftPath = path.join(tempDir, "config.json");
		await fs.writeFile(draftPath, formatGateConfig(config), { mode: 0o600 });
		return await store.restore(draftPath);
	} finally {
		await fs.rm(tempDir, { recursive: true, force: true });
	}
}

/**
 * Create `paths.configPath` when it does not exist. Existing configs are left
 * untouched (`created: false`), even when they are invalid: this path must
 * never overwrite a live host's tuning work.
 */
export async function bootstrapGateConfig(options: BootstrapOptions = {}): Promise<BootstrapResult> {
	const env = options.env ?? process.env;
	const paths = options.paths ?? resolveGatePaths({ env });
	const clock = options.clock ?? SYSTEM_CLOCK;
	const logger = options.logger ?? SILENT_GATE_LOGGER;
	const exists = options.fileExists ?? defaultFileExists;

	if (await exists(paths.configPath)) return existingResult(paths);

	const detectDns = options.detectDns ?? (() => detectDnsServers());
	const probeEgress =
		options.probeEgress ?? (() => probeDirectEgress({ timeoutMs: options.timeoutMs, clock, logger }));
	const [dnsServers, egress] = await Promise.all([
		safeDetectDns(detectDns, logger),
		safeProbeEgress(probeEgress, logger),
	]);

	// The probes above take a few seconds; a concurrent `omp` may have created
	// the config meanwhile. First writer wins.
	if (await exists(paths.configPath)) return existingResult(paths);

	const config = createBootstrapGateConfig({ dnsServers, egress });
	const directory = path.dirname(paths.configPath);
	await fs.mkdir(directory, { recursive: true, mode: 0o700 });
	await fs.chmod(directory, 0o700);

	const store = options.store ?? createFileConfigStore({ paths, clock });
	const loaded = await writeThroughRestore(store, config);

	const marker = await readIntegrityMarker(paths.configPath);
	if (!marker || marker.hash !== loaded.hash || marker.guardrailHash !== loaded.guardrailHash) {
		throw new GateBootstrapError(
			"integrity",
			`wrote ${paths.configPath} but its integrity marker is missing or stale`,
		);
	}
	await fs.chmod(paths.configPath, 0o600);

	if (!egress) {
		logger.warn("no direct egress IP detected; gate config defaults to off", { path: paths.configPath });
	}
	logger.info("created gate config", {
		path: paths.configPath,
		mode: config.gate.defaultMode,
		dnsServers: config.dns.servers.length,
		egress: egress?.ip ?? null,
	});

	return {
		created: true,
		path: paths.configPath,
		defaultMode: config.gate.defaultMode,
		dnsServers: config.dns.servers,
		egress,
		hash: loaded.hash,
	};
}

/* ------------------------------------------------------------------------- */
/* CLI                                                                        */
/* ------------------------------------------------------------------------- */

export interface BootstrapCliOptions {
	json: boolean;
}

export function parseBootstrapArgv(argv: readonly string[]): BootstrapCliOptions {
	let json = false;
	for (const arg of argv) {
		if (arg === "--json") {
			json = true;
			continue;
		}
		throw new GateBootstrapError("invalid_args", `unknown bootstrap argument: ${arg}`);
	}
	return { json };
}

export function formatBootstrapResult(result: BootstrapResult): string {
	if (!result.created) return `config already exists: ${result.path} (left untouched)`;
	const egress = result.egress ? `${result.egress.ip}${result.egress.loc ? ` (${result.egress.loc})` : ""}` : "none";
	return `wrote ${result.path} mode=${result.defaultMode ?? "unknown"} dns=${result.dnsServers.join(",")} egress=${egress}`;
}

function logGateCliLine(level: string, message: string, fields?: Record<string, unknown>): void {
	const detail = fields && Object.keys(fields).length > 0 ? ` ${JSON.stringify(fields)}` : "";
	console.error(`omp-gate: ${level}: ${message}${detail}`);
}

const STDERR_GATE_LOGGER: GateLogger = {
	debug: () => {},
	info: (message, fields) => logGateCliLine("info", message, fields),
	warn: (message, fields) => logGateCliLine("warn", message, fields),
	error: (message, fields) => logGateCliLine("error", message, fields),
};

/**
 * `bun packages/gate/src/host/bootstrap.ts [--json]`
 *
 * Exits nonzero only when no safe config could be created (write or integrity
 * failure). An existing config and a failed egress probe both exit 0.
 */
export async function runBootstrapCli(argv: readonly string[], options: BootstrapOptions = {}): Promise<number> {
	try {
		const parsed = parseBootstrapArgv(argv);
		const result = await bootstrapGateConfig(options);
		if (parsed.json) {
			process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
		} else {
			process.stdout.write(`${formatBootstrapResult(result)}\n`);
		}
		return 0;
	} catch (error) {
		console.error(`omp-gate bootstrap: ${errorMessage(error)}`);
		return 1;
	}
}

if (import.meta.main) {
	runBootstrapCli(process.argv.slice(2), { logger: STDERR_GATE_LOGGER }).then(
		code => {
			if (code !== 0) process.exit(code);
		},
		error => {
			console.error(`omp-gate bootstrap: ${errorMessage(error)}`);
			process.exit(1);
		},
	);
}
