/**
 * External JSON configuration for the remote-models client extension.
 *
 * The config file lives outside the repository and its path comes from the
 * OMP_REMOTE_CONFIG environment variable. No host, token, CA or absolute
 * client path is compiled into this extension; only environment-variable
 * names and placeholders appear in source and docs.
 *
 * Shape (baseUrl and tokenEnv are required; everything else is optional):
 * {
 *   "provider": "remote-models",
 *   "baseUrl": "<gateway-base-url>[/v1]",
 *   "tokenEnv": "OMP_REMOTE_TOKEN",
 *   "api": "openai-completions",
 *   "discovery": true,
 *   "tls": {
 *     "caFile": "<absolute-path-to-ca.pem>",
 *     "certFile": "<absolute-path-to-client-cert.pem>",
 *     "keyFile": "<absolute-path-to-client-key.pem>"
 *   },
 *   "models": [ { "id": "<model-id>" } ],
 *   "gemini": {
 *     "enabled": true,
 *     "provider": "remote-gemini",
 *     "baseUrl": "<https-origin>/v1beta",
 *     "tokenEnv": "OMP_REMOTE_GEMINI_TOKEN",
 *     "models": [ { "id": "<gemini-model-id>" } ]
 *   },
 *   "bridge": { "enabled": false, ... see src/bridge/config.ts ... }
 * }
 *
 * `baseUrl` is the OpenAI-compatible base the provider appends
 * `/chat/completions` to, so a gateway rooted at `/v1` must include it.
 * Discovery tolerates a missing `/v1` suffix by appending it once.
 *
 * TLS: `caFile` verifies the gateway certificate; `certFile` + `keyFile` are
 * the client certificate pair presented for mTLS. All three are optional, but
 * certFile and keyFile must be provided together. When any of them is set the
 * provider is pointed at a loopback TLS proxy that carries them; a gateway
 * that demands mTLS rejects a connection without the client pair, and status
 * reports that failure instead of silently connecting without it.
 */
import * as path from "node:path";
import type { ProviderModelConfig } from "@oh-my-pi/pi-coding-agent";
import { parseBridgeSection, type ParsedBridgeSection } from "./bridge/config";
import { normalizeModelEntry } from "./discovery";

export const DEFAULT_PROVIDER_NAME = "remote-models";
export const DEFAULT_GEMINI_PROVIDER_NAME = "remote-gemini";
export const SUPPORTED_API = "openai-completions";
export const GEMINI_API = "google-generative-ai";

export interface RemoteTlsConfig {
	/** PEM bundle used to verify the gateway certificate. */
	caFile?: string;
	/** PEM client certificate presented for mTLS (requires keyFile). */
	certFile?: string;
	/** PEM private key for `certFile` (requires certFile). */
	keyFile?: string;
}

/** Optional native Gemini provider served by the same gateway. */
export interface GeminiConfig {
	provider: string;
	/** `<origin>/v1beta`, normalized to carry the Gemini API version segment. */
	baseUrl: string;
	tokenEnv: string;
	/** Optional static models; live `/v1beta/models` discovery falls back to these. */
	models: ProviderModelConfig[];
}

export interface ParsedGeminiSection {
	present: boolean;
	enabled: boolean;
	config?: GeminiConfig;
	error?: string;
}

export interface RemoteConfig {
	provider: string;
	baseUrl: string;
	tokenEnv: string;
	api: typeof SUPPORTED_API;
	discovery: boolean;
	tls?: RemoteTlsConfig;
	/** Optional static models; they stay available as fallbacks next to live discovery. */
	models: ProviderModelConfig[];
	gemini: ParsedGeminiSection;
	bridge: ParsedBridgeSection;
}

export class RemoteConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "RemoteConfigError";
	}
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PROVIDER_NAME = /^[A-Za-z0-9._-]+$/;

/** Normalize an http(s) base URL: no credentials, query, fragment or trailing slash. */
export function normalizeBaseUrl(raw: string): string {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new RemoteConfigError("baseUrl is not an absolute URL");
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") {
		throw new RemoteConfigError(`baseUrl must use http or https, not ${url.protocol}`);
	}
	if (url.username || url.password) throw new RemoteConfigError("baseUrl must not embed credentials");
	if (url.search || url.hash) throw new RemoteConfigError("baseUrl must not carry a query or fragment");
	return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

/**
 * Normalize a Gemini base URL the same way and make sure it ends with the
 * `/v1beta` version segment OMP appends `/models/<id>:streamGenerateContent` to.
 */
export function normalizeGeminiBaseUrl(raw: string): string {
	const base = normalizeBaseUrl(raw);
	const url = new URL(base);
	const pathname = url.pathname.replace(/\/+$/, "");
	if (pathname.endsWith("/v1beta")) return base;
	url.pathname = `${pathname}/v1beta`;
	return `${url.origin}${url.pathname}`;
}

/** True when any TLS file is configured and the loopback proxy is needed. */
export function tlsFilesConfigured(tls: RemoteTlsConfig | undefined): boolean {
	return tls !== undefined && (tls.caFile !== undefined || tls.certFile !== undefined || tls.keyFile !== undefined);
}

/** Hostnames that may use plain http when no TLS files are configured. */
export function isLoopbackHostname(hostname: string): boolean {
	const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
	return host === "localhost" || host === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Enforce the client transport floor: any TLS file forces https on every
 * host; plain http is only accepted for a loopback host with no TLS files
 * (SSH tunnel / local development). Credentials are never sent over a
 * cleartext non-loopback hop, and a configured CA/client certificate is never
 * silently bypassed.
 */
export function assertBaseUrlTransport(baseUrl: string, tls: RemoteTlsConfig | undefined, label = "baseUrl"): void {
	const url = new URL(baseUrl);
	if (url.protocol === "https:") return;
	if (tlsFilesConfigured(tls)) {
		throw new RemoteConfigError(`${label} must use https when tls.caFile/tls.certFile/tls.keyFile is configured`);
	}
	if (!isLoopbackHostname(url.hostname)) {
		throw new RemoteConfigError(`${label} must use https for a non-loopback host`);
	}
}

/** Parse and validate one raw config object. Throws RemoteConfigError on invalid input. */
export function parseRemoteConfig(raw: unknown): RemoteConfig {
	if (!isRecord(raw)) throw new RemoteConfigError("config must be a JSON object");

	const baseUrl = normalizeBaseUrl(requireString(raw, "baseUrl"));
	const tokenEnv = requireString(raw, "tokenEnv");
	if (!ENV_NAME.test(tokenEnv)) throw new RemoteConfigError("tokenEnv must be an environment variable name");

	let provider = DEFAULT_PROVIDER_NAME;
	if (raw.provider !== undefined) {
		provider = requireString(raw, "provider");
		if (!PROVIDER_NAME.test(provider)) throw new RemoteConfigError("provider must match [A-Za-z0-9._-]+");
	}

	const api = raw.api === undefined ? SUPPORTED_API : requireString(raw, "api");
	if (api !== SUPPORTED_API) throw new RemoteConfigError(`api must be "${SUPPORTED_API}"`);

	const discovery = optionalBool(raw, "discovery", false);

	const tls = parseTlsSection(raw.tls);
	assertBaseUrlTransport(baseUrl, tls);

	const models = parseStaticModels(raw.models);

	const gemini = parseGeminiSection(raw.gemini, tls);

	const bridge = parseBridgeSection(raw.bridge, tls);

	return { provider, baseUrl, tokenEnv, api, discovery, tls, models, gemini, bridge };
}

/** Parse the optional top-level `tls` object. */
export function parseTlsSection(raw: unknown): RemoteTlsConfig | undefined {
	if (raw === undefined) return undefined;
	if (!isRecord(raw)) throw new RemoteConfigError("tls must be a JSON object");
	const tls: RemoteTlsConfig = {};
	const caFile = optionalString(raw, "caFile");
	if (caFile !== undefined) {
		if (!path.isAbsolute(caFile)) throw new RemoteConfigError("tls.caFile must be an absolute path");
		tls.caFile = caFile;
	}
	const certFile = optionalString(raw, "certFile");
	if (certFile !== undefined) {
		if (!path.isAbsolute(certFile)) throw new RemoteConfigError("tls.certFile must be an absolute path");
		tls.certFile = certFile;
	}
	const keyFile = optionalString(raw, "keyFile");
	if (keyFile !== undefined) {
		if (!path.isAbsolute(keyFile)) throw new RemoteConfigError("tls.keyFile must be an absolute path");
		tls.keyFile = keyFile;
	}
	if ((tls.certFile === undefined) !== (tls.keyFile === undefined)) {
		throw new RemoteConfigError("tls.certFile and tls.keyFile must be provided together");
	}
	return tls;
}

/**
 * Parse the optional `gemini` section. A missing section or a bare
 * `{ "enabled": false }` marker is a clean "disabled" state; malformed
 * sections report an error without failing the OpenAI provider config.
 */
export function parseGeminiSection(section: unknown, tls?: RemoteTlsConfig): ParsedGeminiSection {
	if (section === undefined) return { present: false, enabled: false };
	if (!isRecord(section)) return { present: true, enabled: false, error: "gemini must be a JSON object" };

	let enabled = false;
	if (section.enabled !== undefined) {
		if (typeof section.enabled !== "boolean") {
			return { present: true, enabled: false, error: "gemini.enabled must be a boolean" };
		}
		enabled = section.enabled;
	}

	const hasSettings =
		section.baseUrl !== undefined ||
		section.tokenEnv !== undefined ||
		section.provider !== undefined ||
		section.models !== undefined;
	if (!hasSettings) {
		if (enabled) {
			return { present: true, enabled, error: "gemini.enabled is true but baseUrl/tokenEnv are missing" };
		}
		return { present: true, enabled, config: undefined };
	}

	try {
		return { present: true, enabled, config: parseGeminiConfig(section, tls) };
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { present: true, enabled, error: `gemini: ${message}` };
	}
}

export function parseGeminiConfig(section: Record<string, unknown>, tls?: RemoteTlsConfig): GeminiConfig {
	const baseUrl = normalizeGeminiBaseUrl(requireString(section, "baseUrl"));
	assertBaseUrlTransport(baseUrl, tls);
	const tokenEnv = requireString(section, "tokenEnv");
	if (!ENV_NAME.test(tokenEnv)) throw new RemoteConfigError("tokenEnv must be an environment variable name");

	let provider = DEFAULT_GEMINI_PROVIDER_NAME;
	if (section.provider !== undefined) {
		provider = requireString(section, "provider");
		if (!PROVIDER_NAME.test(provider)) throw new RemoteConfigError("provider must match [A-Za-z0-9._-]+");
	}

	const models = parseStaticModels(section.models);
	return { provider, baseUrl, tokenEnv, models };
}

/** Read and parse the external config file. Throws RemoteConfigError on invalid input. */
export async function loadRemoteConfig(configPath: string): Promise<RemoteConfig> {
	const file = Bun.file(configPath);
	if (!(await file.exists())) throw new RemoteConfigError("config file does not exist");
	let raw: unknown;
	try {
		raw = await file.json();
	} catch {
		throw new RemoteConfigError("config file is not valid JSON");
	}
	return parseRemoteConfig(raw);
}

export interface LoadedRemoteConfig {
	config?: RemoteConfig;
	configPath?: string;
	error?: string;
}

/**
 * Resolve the config path from OMP_REMOTE_CONFIG and load it. Never throws:
 * the extension stays loaded so `/remote-models status` can explain a broken
 * config instead of disappearing.
 */
export async function loadRemoteConfigFromEnv(
	env: Record<string, string | undefined> = process.env,
): Promise<LoadedRemoteConfig> {
	const configPath = env.OMP_REMOTE_CONFIG?.trim();
	if (!configPath) return { error: "OMP_REMOTE_CONFIG is not set" };
	try {
		return { config: await loadRemoteConfig(configPath), configPath };
	} catch (error) {
		return { configPath, error: error instanceof Error ? error.message : String(error) };
	}
}

function parseStaticModels(raw: unknown): ProviderModelConfig[] {
	if (raw === undefined) return [];
	if (!Array.isArray(raw)) throw new RemoteConfigError("models must be an array");
	const models: ProviderModelConfig[] = [];
	for (let index = 0; index < raw.length; index++) {
		const model = normalizeModelEntry(raw[index]);
		if (!model) throw new RemoteConfigError(`models[${index}] must be an object with a non-empty string id`);
		models.push(model);
	}
	return models;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	if (typeof value !== "string" || value.trim().length === 0) {
		throw new RemoteConfigError(`${key} must be a non-empty string`);
	}
	return value.trim();
}

function optionalString(record: Record<string, unknown>, key: string): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.trim().length === 0) {
		throw new RemoteConfigError(`${key} must be a non-empty string`);
	}
	return value.trim();
}

function optionalBool(record: Record<string, unknown>, key: string, fallback: boolean): boolean {
	const value = record[key];
	if (value === undefined) return fallback;
	if (typeof value !== "boolean") throw new RemoteConfigError(`${key} must be a boolean`);
	return value;
}
