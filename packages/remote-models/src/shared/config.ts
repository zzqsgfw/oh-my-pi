/**
 * YAML config loading and strict validation.
 *
 * `parseConfig(text)` is pure and synchronous; `loadConfig(path)` reads a file
 * and delegates to it. Every error is a `ConfigError` whose message carries a
 * dotted config path.
 *
 * Secret policy: config only names environment variables (`tokenEnv`); tokens
 * themselves are read from the server environment at startup.
 */

import { readFile } from "node:fs/promises";
import { isValidEgressEntry } from "@oh-my-pi/omp-gate/shared/net";
import { parse as parseYaml } from "yaml";
import { DEFAULT_DISCOVERY_PATH, exposedModelId } from "./models";
import {
	CONFIG_VERSION,
	type AuthClientConfig,
	type EgressPolicy,
	type HealthConfig,
	type IngressConfig,
	type LifecycleConfig,
	type ModelsConfig,
	type RemoteModelCost,
	type RemoteModelInput,
	type RemoteModelSpec,
	type ServerAuthConfig,
	type ServerConfig,
	type ServerLimits,
	type ServerSection,
	type TlsConfig,
	type ToolsClientConfig,
	type ToolsConfig,
	type UpstreamAuth,
	type UpstreamConfig,
	type UpstreamEgressConfig,
	type UpstreamLifecycleType,
	type UpstreamType,
} from "./types";

export const RESERVED_V1_MESSAGE = "reserved but not implemented in v1";

export const DEFAULT_SERVER_LIMITS: Readonly<ServerLimits> = Object.freeze({
	maxBodyBytes: 32 * 1024 * 1024,
	maxConcurrentStreams: 8,
	requestsPerMinute: 120,
	upstreamTimeoutMs: 600_000,
});

export const DEFAULT_EGRESS_INTERVAL_MS = 10_000;
export const DEFAULT_EGRESS_FRESHNESS_MS = 15_000;
export const DEFAULT_HEALTH_INTERVAL_MS = 30_000;
export const DEFAULT_HEALTH_TIMEOUT_MS = 5_000;

/** Hostnames treated as loopback for the TLS/bearer requirement. */
export const LOOPBACK_HOSTNAMES: readonly string[] = ["localhost", "127.0.0.1", "::1"];

/** True for a loopback hostname literal (localhost, ::1, 127.0.0.0/8). */
export function isLoopbackHostname(hostname: string): boolean {
	const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
	return LOOPBACK_HOSTNAMES.includes(host) || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

const UPSTREAM_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
/** Default WebSocket route for the optional tool bridge. */
export const DEFAULT_TOOLS_PATH = "/v1/tools/bridge";
/** Routes owned by the model API; the tools path may not shadow them. */
const RESERVED_TOOLS_PATHS: readonly string[] = ["/healthz", "/v1/models", "/v1/chat/completions"];
const MODEL_PREFIX_RE = /^[A-Za-z0-9._/-]*$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const FORBIDDEN_INJECT_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection"]);

export class ConfigError extends Error {
	constructor(
		readonly path: string,
		message: string,
	) {
		super(`${path}: ${message}`);
		this.name = "ConfigError";
	}
}

function fail(path: string, message: string): never {
	throw new ConfigError(path, message);
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown, path: string): Record<string, unknown> {
	if (!isRecord(value)) fail(path, "must be a mapping");
	return value;
}

function assertKnownKeys(record: Record<string, unknown>, allowed: readonly string[], path: string): void {
	for (const key of Object.keys(record)) {
		if (!allowed.includes(key)) fail(`${path}.${key}`, "unknown field");
	}
}

function requireString(record: Record<string, unknown>, key: string, path: string): string {
	const value = record[key];
	if (typeof value !== "string" || value.trim().length === 0) {
		fail(`${path}.${key}`, "must be a non-empty string");
	}
	return value.trim();
}

function optionalString(record: Record<string, unknown>, key: string, path: string): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.trim().length === 0) {
		fail(`${path}.${key}`, "must be a non-empty string");
	}
	return value.trim();
}

function optionalBool(record: Record<string, unknown>, key: string, path: string, fallback: boolean): boolean {
	const value = record[key];
	if (value === undefined) return fallback;
	if (typeof value !== "boolean") fail(`${path}.${key}`, "must be a boolean");
	return value;
}

function optionalInt(
	record: Record<string, unknown>,
	key: string,
	path: string,
	min: number,
	max: number,
): number | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
		fail(`${path}.${key}`, `must be an integer between ${min} and ${max}`);
	}
	return value;
}

function intOr(
	record: Record<string, unknown>,
	key: string,
	path: string,
	min: number,
	max: number,
	fallback: number,
): number {
	return optionalInt(record, key, path, min, max) ?? fallback;
}

function assertHttpUrl(text: string, path: string, allowQuery: boolean): void {
	let url: URL;
	try {
		url = new URL(text);
	} catch {
		fail(path, "must be an absolute http(s) URL");
	}
	if (url.protocol !== "http:" && url.protocol !== "https:") {
		fail(path, "protocol must be http or https");
	}
	if (url.username.length > 0 || url.password.length > 0) {
		fail(path, "must not embed credentials");
	}
	if (url.hash.length > 0) fail(path, "must not contain a fragment");
	if (!allowQuery && url.search.length > 0) fail(path, "must not contain a query string");
	if (url.hostname.length === 0) fail(path, "must contain a host");
}

/** Split `host:port` (IPv6 hosts in brackets) and validate the port. */
export interface ListenAddress {
	hostname: string;
	port: number;
}

export function parseListenAddress(listen: string): ListenAddress {
	const text = listen.trim();
	let hostname: string;
	let portText: string;
	if (text.startsWith("[")) {
		const end = text.indexOf("]");
		if (end < 0 || text[end + 1] !== ":") fail("server.listen", "must be host:port");
		hostname = text.slice(1, end);
		portText = text.slice(end + 2);
	} else {
		const colon = text.lastIndexOf(":");
		if (colon <= 0) fail("server.listen", "must be host:port");
		hostname = text.slice(0, colon);
		portText = text.slice(colon + 1);
	}
	if (hostname.trim().length === 0) fail("server.listen", "host must not be empty");
	const port = Number(portText);
	if (!Number.isInteger(port) || port < 1 || port > 65_535) fail("server.listen", "port must be 1..65535");
	return { hostname: hostname.trim(), port };
}

/* ------------------------------------------------------------------------- */
/* Server section                                                             */
/* ------------------------------------------------------------------------- */

function parseTls(raw: unknown, path: string): TlsConfig {
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["certPath", "keyPath", "clientCaPath", "requireClientCert"], path);
	const tls: TlsConfig = {
		certPath: requireString(record, "certPath", path),
		keyPath: requireString(record, "keyPath", path),
		requireClientCert: optionalBool(record, "requireClientCert", path, false),
	};
	const clientCaPath = optionalString(record, "clientCaPath", path);
	if (clientCaPath !== undefined) tls.clientCaPath = clientCaPath;
	if (tls.requireClientCert === true && clientCaPath === undefined) {
		fail(`${path}.clientCaPath`, "is required when requireClientCert is true");
	}
	return tls;
}

function parseAuthClient(raw: unknown, path: string): AuthClientConfig {
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["id", "tokenEnv", "allowModels"], path);
	const id = requireString(record, "id", path);
	if (!CLIENT_ID_RE.test(id)) fail(`${path}.id`, "may only contain letters, digits, '.', '_', '-'");
	const tokenEnv = requireString(record, "tokenEnv", path);
	if (!ENV_NAME_RE.test(tokenEnv)) fail(`${path}.tokenEnv`, "must be an environment variable name");
	const client: AuthClientConfig = { id, tokenEnv };
	const allowModelsRaw = record.allowModels;
	if (allowModelsRaw !== undefined) {
		if (!Array.isArray(allowModelsRaw) || allowModelsRaw.length === 0) {
			fail(`${path}.allowModels`, "must be a non-empty array");
		}
		const allowModels: string[] = [];
		for (const entry of allowModelsRaw) {
			if (typeof entry !== "string" || entry.trim().length === 0) {
				fail(`${path}.allowModels`, "entries must be non-empty strings");
			}
			const modelId = entry.trim();
			if (!allowModels.includes(modelId)) allowModels.push(modelId);
		}
		client.allowModels = allowModels;
	}
	return client;
}

function parseServerAuth(raw: unknown): ServerAuthConfig {
	if (raw === undefined) return { mode: "none", clients: [] };
	const path = "server.auth";
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["mode", "clients"], path);
	const mode = requireString(record, "mode", path);
	if (mode !== "bearer" && mode !== "none" && mode !== "mtls+bearer") {
		fail(`${path}.mode`, 'must be "bearer", "none", or "mtls+bearer"');
	}

	const clients: AuthClientConfig[] = [];
	const clientsRaw = record.clients;
	if (clientsRaw !== undefined) {
		if (!Array.isArray(clientsRaw)) fail(`${path}.clients`, "must be an array");
		clientsRaw.forEach((entry, index) => {
			clients.push(parseAuthClient(entry, `${path}.clients[${index}]`));
		});
	}
	const seen = new Set<string>();
	for (const client of clients) {
		if (seen.has(client.id)) fail(`${path}.clients`, `duplicate client id "${client.id}"`);
		seen.add(client.id);
	}
	if (mode === "none" && clients.length > 0) {
		fail(`${path}.clients`, 'must be empty when auth.mode is "none"');
	}
	if (mode !== "none" && clients.length === 0) {
		fail(`${path}.clients`, `must list at least one client when auth.mode is "${mode}"`);
	}
	return { mode, clients };
}

function parseLimits(raw: unknown): ServerLimits {
	if (raw === undefined) return { ...DEFAULT_SERVER_LIMITS };
	const path = "server.limits";
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["maxBodyBytes", "maxConcurrentStreams", "requestsPerMinute", "upstreamTimeoutMs"], path);
	return {
		maxBodyBytes: intOr(record, "maxBodyBytes", path, 256, 64 * 1024 * 1024, DEFAULT_SERVER_LIMITS.maxBodyBytes),
		maxConcurrentStreams: intOr(
			record,
			"maxConcurrentStreams",
			path,
			1,
			256,
			DEFAULT_SERVER_LIMITS.maxConcurrentStreams,
		),
		requestsPerMinute: intOr(record, "requestsPerMinute", path, 1, 100_000, DEFAULT_SERVER_LIMITS.requestsPerMinute),
		upstreamTimeoutMs: intOr(
			record,
			"upstreamTimeoutMs",
			path,
			1_000,
			3_600_000,
			DEFAULT_SERVER_LIMITS.upstreamTimeoutMs,
		),
	};
}

function parseServer(raw: unknown): ServerSection {
	const record = asRecord(raw, "server");
	assertKnownKeys(record, ["listen", "tls", "auth", "limits"], "server");
	const listen = requireString(record, "listen", "server");
	const address = parseListenAddress(listen);
	const tls = record.tls === undefined ? undefined : parseTls(record.tls, "server.tls");
	const auth = parseServerAuth(record.auth);
	const limits = parseLimits(record.limits);

	const loopback = LOOPBACK_HOSTNAMES.includes(address.hostname.toLowerCase());
	if (!loopback) {
		if (tls === undefined) {
			fail("server.tls", "is required when server.listen is not loopback");
		}
		if (tls.requireClientCert !== true) {
			fail("server.tls.requireClientCert", "must be true when server.listen is not loopback");
		}
		if (tls.clientCaPath === undefined) {
			fail("server.tls.clientCaPath", "is required when server.listen is not loopback");
		}
		if (auth.mode !== "mtls+bearer") {
			fail("server.auth.mode", 'must be "mtls+bearer" when server.listen is not loopback');
		}
		if (auth.clients.length === 0) {
			fail("server.auth.clients", "must list at least one client when server.listen is not loopback");
		}
	}

	const section: ServerSection = { listen, auth, limits };
	if (tls !== undefined) section.tls = tls;
	return section;
}

/* ------------------------------------------------------------------------- */
/* Upstream sections                                                          */
/* ------------------------------------------------------------------------- */

function parseUpstreamAuth(raw: unknown, path: string): UpstreamAuth {
	if (raw === undefined) return { type: "none" };
	const record = asRecord(raw, path);
	const type = requireString(record, "type", path);
	switch (type) {
		case "none": {
			assertKnownKeys(record, ["type"], path);
			return { type: "none" };
		}
		case "bearer": {
			assertKnownKeys(record, ["type", "tokenEnv"], path);
			const tokenEnv = requireString(record, "tokenEnv", path);
			if (!ENV_NAME_RE.test(tokenEnv)) fail(`${path}.tokenEnv`, "must be an environment variable name");
			return { type: "bearer", tokenEnv };
		}
		case "inject": {
			assertKnownKeys(record, ["type", "tokenEnv", "header"], path);
			const tokenEnv = requireString(record, "tokenEnv", path);
			if (!ENV_NAME_RE.test(tokenEnv)) fail(`${path}.tokenEnv`, "must be an environment variable name");
			const header = requireString(record, "header", path);
			if (!HEADER_NAME_RE.test(header)) fail(`${path}.header`, "must be a valid HTTP header name");
			if (FORBIDDEN_INJECT_HEADERS.has(header.toLowerCase())) {
				fail(`${path}.header`, `must not overwrite "${header}"`);
			}
			return { type: "inject", tokenEnv, header };
		}
		default:
			fail(`${path}.type`, 'must be "none", "bearer", or "inject"');
	}
}

const MODEL_INPUTS: readonly RemoteModelInput[] = ["text", "image"];
const MODEL_COST_KEYS = ["input", "output", "cacheRead", "cacheWrite"] as const;

function parseModelSpec(raw: unknown, path: string): RemoteModelSpec {
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["id", "name", "ownedBy", "input", "contextWindow", "maxTokens", "cost", "created"], path);
	const spec: RemoteModelSpec = { id: requireString(record, "id", path) };

	const name = optionalString(record, "name", path);
	if (name !== undefined) spec.name = name;
	const ownedBy = optionalString(record, "ownedBy", path);
	if (ownedBy !== undefined) spec.ownedBy = ownedBy;

	const inputRaw = record.input;
	if (inputRaw !== undefined) {
		if (!Array.isArray(inputRaw) || inputRaw.length === 0) fail(`${path}.input`, "must be a non-empty array");
		const input: RemoteModelInput[] = [];
		for (const entry of inputRaw) {
			if (typeof entry !== "string" || !MODEL_INPUTS.includes(entry as RemoteModelInput)) {
				fail(`${path}.input`, 'entries must be "text" or "image"');
			}
			const value = entry as RemoteModelInput;
			if (!input.includes(value)) input.push(value);
		}
		spec.input = input;
	}

	const contextWindow = optionalInt(record, "contextWindow", path, 1, 100_000_000);
	if (contextWindow !== undefined) spec.contextWindow = contextWindow;
	const maxTokens = optionalInt(record, "maxTokens", path, 1, 100_000_000);
	if (maxTokens !== undefined) spec.maxTokens = maxTokens;
	const created = optionalInt(record, "created", path, 0, 2_147_483_647);
	if (created !== undefined) spec.created = created;

	const costRaw = record.cost;
	if (costRaw !== undefined) {
		const costPath = `${path}.cost`;
		const costRecord = asRecord(costRaw, costPath);
		assertKnownKeys(costRecord, MODEL_COST_KEYS, costPath);
		const cost: RemoteModelCost = {};
		for (const key of MODEL_COST_KEYS) {
			const value = costRecord[key];
			if (value === undefined) continue;
			if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
				fail(`${costPath}.${key}`, "must be a non-negative number");
			}
			cost[key] = value;
		}
		spec.cost = cost;
	}

	return spec;
}

function parseModels(raw: unknown, path: string, defaultDiscoveryPath = DEFAULT_DISCOVERY_PATH): ModelsConfig {
	const modelsPath = `${path}.models`;
	const record = asRecord(raw, modelsPath);
	assertKnownKeys(record, ["source", "prefix", "entries", "discoveryPath"], modelsPath);
	const source = requireString(record, "source", modelsPath);
	if (source !== "static" && source !== "discover") {
		fail(`${modelsPath}.source`, 'must be "static" or "discover"');
	}
	const prefix = optionalString(record, "prefix", modelsPath) ?? "";
	if (!MODEL_PREFIX_RE.test(prefix)) {
		fail(`${modelsPath}.prefix`, "may only contain letters, digits, '.', '_', '/', '-'");
	}

	if (source === "static") {
		if (record.discoveryPath !== undefined) {
			fail(`${modelsPath}.discoveryPath`, 'is only allowed when models.source is "discover"');
		}
		const entriesRaw = record.entries;
		if (!Array.isArray(entriesRaw) || entriesRaw.length === 0) {
			fail(`${modelsPath}.entries`, "must be a non-empty array");
		}
		const entries = entriesRaw.map((entry, index) => parseModelSpec(entry, `${modelsPath}.entries[${index}]`));
		const seen = new Set<string>();
		for (const entry of entries) {
			if (seen.has(entry.id)) fail(`${modelsPath}.entries`, `duplicate model id "${entry.id}"`);
			seen.add(entry.id);
		}
		return { source: "static", prefix, entries };
	}

	if (record.entries !== undefined) {
		fail(`${modelsPath}.entries`, 'is only allowed when models.source is "static"');
	}
	const discoveryPath = optionalString(record, "discoveryPath", modelsPath) ?? defaultDiscoveryPath;
	if (!discoveryPath.startsWith("/")) fail(`${modelsPath}.discoveryPath`, 'must start with "/"');
	if (/\s/.test(discoveryPath)) fail(`${modelsPath}.discoveryPath`, "must not contain whitespace");
	return { source: "discover", prefix, discoveryPath };
}

function parseHealth(raw: unknown, path: string): HealthConfig {
	const healthPath = `${path}.health`;
	const record = asRecord(raw, healthPath);
	assertKnownKeys(record, ["path", "intervalMs", "timeoutMs"], healthPath);
	const requestPath = requireString(record, "path", healthPath);
	if (!requestPath.startsWith("/")) fail(`${healthPath}.path`, 'must start with "/"');
	return {
		path: requestPath,
		intervalMs: intOr(record, "intervalMs", healthPath, 250, 3_600_000, DEFAULT_HEALTH_INTERVAL_MS),
		timeoutMs: intOr(record, "timeoutMs", healthPath, 100, 300_000, DEFAULT_HEALTH_TIMEOUT_MS),
	};
}

const EGRESS_POLICIES: readonly EgressPolicy[] = ["enforce", "monitor", "off"];

function isEgressPolicy(value: string): value is EgressPolicy {
	return (EGRESS_POLICIES as readonly string[]).includes(value);
}

function parseEgress(raw: unknown, path: string, type: UpstreamType): UpstreamEgressConfig {
	const egressPath = `${path}.egress`;
	const defaultPolicy: EgressPolicy = type === "forward" ? "enforce" : "monitor";
	if (raw === undefined) {
		return {
			policy: defaultPolicy,
			failClosed: defaultPolicy === "enforce",
			probeUrls: [],
			allowed: [],
			intervalMs: DEFAULT_EGRESS_INTERVAL_MS,
			freshnessMs: DEFAULT_EGRESS_FRESHNESS_MS,
		};
	}
	const record = asRecord(raw, egressPath);
	assertKnownKeys(record, ["policy", "failClosed", "probeUrls", "allowed", "intervalMs", "freshnessMs"], egressPath);

	const policyText = optionalString(record, "policy", egressPath) ?? defaultPolicy;
	if (!isEgressPolicy(policyText)) fail(`${egressPath}.policy`, 'must be "enforce", "monitor", or "off"');
	const failClosed = optionalBool(record, "failClosed", egressPath, policyText === "enforce");

	const probeUrls: string[] = [];
	const probeUrlsRaw = record.probeUrls;
	if (probeUrlsRaw !== undefined) {
		if (!Array.isArray(probeUrlsRaw)) fail(`${egressPath}.probeUrls`, "must be an array");
		probeUrlsRaw.forEach((entry, index) => {
			const entryPath = `${egressPath}.probeUrls[${index}]`;
			if (typeof entry !== "string" || entry.trim().length === 0) {
				fail(entryPath, "must be a non-empty string");
			}
			const url = entry.trim();
			assertHttpUrl(url, entryPath, true);
			probeUrls.push(url);
		});
	}

	const allowed: string[] = [];
	const allowedRaw = record.allowed;
	if (allowedRaw !== undefined) {
		if (!Array.isArray(allowedRaw)) fail(`${egressPath}.allowed`, "must be an array");
		allowedRaw.forEach((entry, index) => {
			const entryPath = `${egressPath}.allowed[${index}]`;
			if (typeof entry !== "string" || !isValidEgressEntry(entry)) {
				fail(entryPath, "must be an IP, CIDR, or ASN");
			}
			allowed.push(entry.trim());
		});
	}

	return {
		policy: policyText,
		failClosed,
		probeUrls,
		allowed,
		intervalMs: intOr(record, "intervalMs", egressPath, 100, 86_400_000, DEFAULT_EGRESS_INTERVAL_MS),
		freshnessMs: intOr(record, "freshnessMs", egressPath, 100, 86_400_000, DEFAULT_EGRESS_FRESHNESS_MS),
	};
}

const LIFECYCLE_TYPES: readonly UpstreamLifecycleType[] = ["none", "ssh", "volc"];

function parseLifecycle(raw: unknown, path: string): LifecycleConfig {
	const lifecyclePath = `${path}.lifecycle`;
	if (raw === undefined) return { type: "none" };
	const record = asRecord(raw, lifecyclePath);
	const type = optionalString(record, "type", lifecyclePath) ?? "none";
	if (!(LIFECYCLE_TYPES as readonly string[]).includes(type)) {
		fail(`${lifecyclePath}.type`, 'must be "none", "ssh", or "volc"');
	}
	if (type !== "none") fail(`${lifecyclePath}.type`, RESERVED_V1_MESSAGE);
	assertKnownKeys(record, ["type"], lifecyclePath);
	return { type: "none" };
}

function parseIngress(raw: unknown, path: string): IngressConfig {
	const ingressPath = `${path}.ingress`;
	if (raw === undefined) return { anthropicMessages: false };
	const record = asRecord(raw, ingressPath);
	assertKnownKeys(record, ["anthropicMessages"], ingressPath);
	const anthropicMessages = optionalBool(record, "anthropicMessages", ingressPath, false);
	if (anthropicMessages) fail(`${ingressPath}.anthropicMessages`, RESERVED_V1_MESSAGE);
	return { anthropicMessages: false };
}

const UPSTREAM_TYPES: readonly UpstreamType[] = ["serve", "forward"];

function parseUpstream(raw: unknown, index: number): UpstreamConfig {
	const path = `upstreams[${index}]`;
	const record = asRecord(raw, path);
	assertKnownKeys(
		record,
		["id", "type", "wire", "baseUrl", "auth", "models", "health", "egress", "lifecycle", "ingress"],
		path,
	);

	const id = requireString(record, "id", path);
	if (!UPSTREAM_ID_RE.test(id)) fail(`${path}.id`, "may only contain letters, digits, '.', '_', '-'");
	const type = requireString(record, "type", path);
	if (!(UPSTREAM_TYPES as readonly string[]).includes(type)) {
		fail(`${path}.type`, 'must be "serve" or "forward"');
	}
	const wire = optionalString(record, "wire", path) ?? "openai";
	if (wire !== "openai" && wire !== "gemini" && wire !== "pi-native") {
		fail(`${path}.wire`, 'must be "openai", "gemini", or "pi-native"');
	}
	if ((wire === "gemini" || wire === "pi-native") && type !== "forward") {
		fail(`${path}.wire`, 'gemini and pi-native are only allowed when type is "forward"');
	}
	const baseUrl = requireString(record, "baseUrl", path);
	assertHttpUrl(baseUrl, `${path}.baseUrl`, false);

	const auth = parseUpstreamAuth(record.auth, `${path}.auth`);
	// A bearer/inject credential must never cross a cleartext non-loopback
	// hop. Loopback http stays valid for tunnels and local engines; the same
	// rule applies to the `wire: gemini` passthrough (any wire, any type).
	const parsedBaseUrl = new URL(baseUrl);
	if (
		(auth.type === "bearer" || auth.type === "inject") &&
		parsedBaseUrl.protocol !== "https:" &&
		!isLoopbackHostname(parsedBaseUrl.hostname)
	) {
		fail(`${path}.baseUrl`, "must use https when auth.type is bearer or inject and the host is not loopback");
	}

	const upstream: UpstreamConfig = {
		id,
		type: type as UpstreamType,
		wire,
		baseUrl,
		auth,
		models: parseModels(
			record.models,
			path,
			wire === "gemini" ? "/v1beta/models" : wire === "pi-native" ? "/v1/pi/models" : DEFAULT_DISCOVERY_PATH,
		),
		egress: parseEgress(record.egress, path, type as UpstreamType),
		lifecycle: parseLifecycle(record.lifecycle, path),
		ingress: parseIngress(record.ingress, path),
	};
	if (record.health !== undefined) upstream.health = parseHealth(record.health, path);
	return upstream;
}

function parseUpstreams(raw: unknown): UpstreamConfig[] {
	if (!Array.isArray(raw) || raw.length === 0) fail("upstreams", "must be a non-empty array");
	const upstreams = raw.map((entry, index) => parseUpstream(entry, index));
	const seen = new Set<string>();
	for (const upstream of upstreams) {
		if (seen.has(upstream.id)) fail("upstreams", `duplicate upstream id "${upstream.id}"`);
		seen.add(upstream.id);
	}
	if (upstreams.filter(upstream => upstream.wire === "gemini").length > 1) {
		fail("upstreams", 'at most one upstream may use wire "gemini"');
	}
	if (upstreams.filter(upstream => upstream.wire === "pi-native").length > 1) {
		fail("upstreams", 'at most one upstream may use wire "pi-native"');
	}
	return upstreams;
}

function assertExposedIdsUnique(upstreams: readonly UpstreamConfig[]): void {
	const seen = new Map<string, string>();
	upstreams.forEach((upstream, index) => {
		if (upstream.models.source !== "static") return;
		for (const entry of upstream.models.entries) {
			const exposed = exposedModelId(upstream.models.prefix, entry.id);
			const owner = seen.get(exposed);
			if (owner !== undefined) {
				fail(
					`upstreams[${index}].models.entries`,
					`exposed model id "${exposed}" is already provided by upstream "${owner}"`,
				);
			}
			seen.set(exposed, upstream.id);
		}
	});
}

function parseToolsClient(raw: unknown, path: string): ToolsClientConfig {
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["id", "tokenEnv"], path);
	const id = requireString(record, "id", path);
	if (!CLIENT_ID_RE.test(id)) fail(`${path}.id`, "may only contain letters, digits, '.', '_', '-'");
	const tokenEnv = requireString(record, "tokenEnv", path);
	if (!ENV_NAME_RE.test(tokenEnv)) fail(`${path}.tokenEnv`, "must be an environment variable name");
	return { id, tokenEnv };
}

/**
 * Parse the optional `tools` section.
 *
 * The section is disabled by default and every other field is optional in
 * that state. Enabling it requires an exact route, a loopback broker URL, at
 * least one edge tools client, and the env name of the broker bridge token.
 * Tokens themselves are resolved from the environment at startup.
 */
function parseTools(raw: unknown): ToolsConfig {
	if (raw === undefined) return { enabled: false };
	const path = "tools";
	const record = asRecord(raw, path);
	assertKnownKeys(record, ["enabled", "path", "upstreamUrl", "clients", "upstreamTokenEnv"], path);

	const enabled = optionalBool(record, "enabled", path, false);
	const tools: ToolsConfig = { enabled };

	const requestPath = optionalString(record, "path", path);
	if (requestPath !== undefined) {
		if (!requestPath.startsWith("/")) fail(`${path}.path`, 'must start with "/"');
		if (requestPath === "/") fail(`${path}.path`, "must name a dedicated route, not the root path");
		if (requestPath.endsWith("/")) {
			fail(`${path}.path`, "must not end with a trailing slash");
		}
		if (/[?#\s\\]/.test(requestPath)) {
			fail(`${path}.path`, "must not contain whitespace, a backslash, a query, or a fragment");
		}
		if (RESERVED_TOOLS_PATHS.includes(requestPath) || requestPath.startsWith("/v1beta/")) {
			fail(`${path}.path`, "must not shadow a model API route");
		}
		tools.path = requestPath;
	}

	const upstreamUrl = optionalString(record, "upstreamUrl", path);
	if (upstreamUrl !== undefined) {
		let url: URL;
		try {
			url = new URL(upstreamUrl);
		} catch {
			fail(`${path}.upstreamUrl`, "must be an absolute ws(s) URL");
		}
		if (url.protocol !== "ws:" && url.protocol !== "wss:") {
			fail(`${path}.upstreamUrl`, "protocol must be ws or wss");
		}
		if (url.username.length > 0 || url.password.length > 0) {
			fail(`${path}.upstreamUrl`, "must not embed credentials");
		}
		if (url.hash.length > 0) fail(`${path}.upstreamUrl`, "must not contain a fragment");
		if (url.search.length > 0) fail(`${path}.upstreamUrl`, "must not contain a query string");
		if (url.hostname.length === 0) fail(`${path}.upstreamUrl`, "must contain a host");
		if (!isLoopbackHostname(url.hostname)) {
			fail(`${path}.upstreamUrl`, "host must be a loopback address (the broker binds loopback only)");
		}
		tools.upstreamUrl = upstreamUrl;
	}

	const clientsRaw = record.clients;
	if (clientsRaw !== undefined) {
		if (!Array.isArray(clientsRaw)) fail(`${path}.clients`, "must be an array");
		const clients = clientsRaw.map((entry, index) => parseToolsClient(entry, `${path}.clients[${index}]`));
		const seenIds = new Set<string>();
		const seenEnv = new Set<string>();
		for (const client of clients) {
			if (seenIds.has(client.id)) fail(`${path}.clients`, `duplicate client id "${client.id}"`);
			if (seenEnv.has(client.tokenEnv)) {
				fail(`${path}.clients`, `duplicate tokenEnv "${client.tokenEnv}"`);
			}
			seenIds.add(client.id);
			seenEnv.add(client.tokenEnv);
		}
		tools.clients = clients;
	}

	const upstreamTokenEnv = optionalString(record, "upstreamTokenEnv", path);
	if (upstreamTokenEnv !== undefined) {
		if (!ENV_NAME_RE.test(upstreamTokenEnv)) {
			fail(`${path}.upstreamTokenEnv`, "must be an environment variable name");
		}
		tools.upstreamTokenEnv = upstreamTokenEnv;
	}

	if (enabled) {
		if (tools.path === undefined) fail(`${path}.path`, "is required when tools.enabled is true");
		if (tools.upstreamUrl === undefined) {
			fail(`${path}.upstreamUrl`, "is required when tools.enabled is true");
		}
		if (tools.clients === undefined || tools.clients.length === 0) {
			fail(`${path}.clients`, "must list at least one client when tools.enabled is true");
		}
		if (tools.upstreamTokenEnv === undefined) {
			fail(`${path}.upstreamTokenEnv`, "is required when tools.enabled is true");
		}
	}
	return tools;
}

/**
 * Tools and model credentials live in separate namespaces. The same env name
 * must never back both surfaces, or one token would authenticate both.
 */
function assertTokenNamespaces(auth: ServerAuthConfig, tools: ToolsConfig): void {
	if (!tools.enabled) return;
	const modelEnv = new Set(auth.clients.map(client => client.tokenEnv));
	for (const [index, client] of (tools.clients ?? []).entries()) {
		if (modelEnv.has(client.tokenEnv)) {
			fail(
				`tools.clients[${index}].tokenEnv`,
				`must not reuse the model auth tokenEnv "${client.tokenEnv}"`,
			);
		}
	}
	const toolsEnv = new Set((tools.clients ?? []).map(client => client.tokenEnv));
	if (tools.upstreamTokenEnv !== undefined) {
		if (modelEnv.has(tools.upstreamTokenEnv) || toolsEnv.has(tools.upstreamTokenEnv)) {
			fail("tools.upstreamTokenEnv", "must be independent of every edge token");
		}
	}
}

/* ------------------------------------------------------------------------- */
/* Entry points                                                               */
/* ------------------------------------------------------------------------- */

/** Parse and strictly validate YAML config text. */
export function parseConfig(text: string): ServerConfig {
	let raw: unknown;
	try {
		raw = parseYaml(text);
	} catch (error) {
		throw new ConfigError("config", `invalid YAML: ${errorMessage(error)}`);
	}
	const record = asRecord(raw, "config");
	assertKnownKeys(record, ["version", "server", "upstreams", "tools"], "config");
	if (record.version !== CONFIG_VERSION) fail("config.version", `must be ${CONFIG_VERSION}`);

	const server = parseServer(record.server);
	const upstreams = parseUpstreams(record.upstreams);
	const tools = parseTools(record.tools);
	assertTokenNamespaces(server.auth, tools);
	assertExposedIdsUnique(upstreams);
	return { version: CONFIG_VERSION, server, upstreams, tools };
}

/** Read a YAML config file and validate it. */
export async function loadConfig(path: string): Promise<ServerConfig> {
	let text: string;
	try {
		text = await readFile(path, "utf8");
	} catch (error) {
		throw new ConfigError("config", `cannot read ${path}: ${errorMessage(error)}`);
	}
	try {
		return parseConfig(text);
	} catch (error) {
		if (error instanceof ConfigError) throw new ConfigError(path, error.message);
		throw error;
	}
}
