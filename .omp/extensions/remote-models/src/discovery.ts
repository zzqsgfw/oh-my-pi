/**
 * Model discovery for the remote-models gateway.
 *
 * The client is pi-native only: `GET <baseUrl>/v1/pi/models` returns the
 * gateway's `{ models: [...] }` roster. Entries carry provider and id
 * separately; the exposed/local id is provider-qualified. Optional omp
 * metadata — `contextWindow`, `maxTokens`, `reasoning`, `input`, `cost`,
 * either on the entry or nested under `entry.omp` — fills capabilities;
 * missing metadata falls back to conservative defaults. Failures return the
 * last successful cache (or an empty list) and never throw, so OMP discovery
 * cannot crash a session when the gateway is down.
 */
import type { ProviderModelConfig } from "@oh-my-pi/pi-coding-agent";

/** Conservative defaults for an entry that advertises no limits. */
export const DEFAULT_CONTEXT_WINDOW = 128_000;
export const DEFAULT_MAX_TOKENS = 32_768;
export const DEFAULT_MODEL_INPUT: ("text" | "image")[] = ["text"];

export interface ZeroCost {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
}

export function zeroCost(): ZeroCost {
	return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
}

/** pi-native `GET /v1/pi/models` URL, adding `/v1` once after the base path. */
export function piNativeModelsUrlFor(baseUrl: string): string {
	let url: URL;
	try {
		url = new URL(baseUrl);
	} catch {
		throw new Error("baseUrl is not an absolute URL");
	}
	const pathname = url.pathname.replace(/\/+$/, "");
	url.pathname = `${pathname}/v1/pi/models`;
	url.search = "";
	url.hash = "";
	return url.toString();
}

/**
 * Parse a pi-native `{ models: [...] }` body. Gateway specs carry provider and
 * id separately; the exposed/local id is provider-qualified. Raw thinking,
 * api, kind and service-tier metadata are preserved for the local provider.
 */
export function parsePiNativeModelList(payload: unknown): ProviderModelConfig[] | undefined {
	if (!isRecord(payload)) return undefined;
	const data = payload.models;
	if (!Array.isArray(data)) return undefined;
	const models: ProviderModelConfig[] = [];
	const seen = new Set<string>();
	for (const entry of data) {
		if (!isRecord(entry)) continue;
		const nativeId = firstString(entry.id);
		if (!nativeId) continue;
		const provider = firstString(entry.provider);
		const id = provider && !nativeId.startsWith(`${provider}/`) ? `${provider}/${nativeId}` : nativeId;
		if (seen.has(id)) continue;
		seen.add(id);
		const omp = isRecord(entry.omp) ? entry.omp : undefined;
		const name = firstString(omp?.name) ?? firstString(entry.name) ?? id;
		const contextWindow =
			firstPositiveInt([
				omp?.contextWindow,
				omp?.context_window,
				entry.contextWindow,
				entry.context_window,
				entry.context_length,
			]) ?? DEFAULT_CONTEXT_WINDOW;
		const maxTokens =
			firstPositiveInt([
				omp?.maxTokens,
				omp?.max_tokens,
				omp?.max_output_tokens,
				entry.maxTokens,
				entry.max_tokens,
				entry.max_output_tokens,
			]) ?? Math.min(contextWindow, DEFAULT_MAX_TOKENS);
		const reasoning = firstBool([omp?.reasoning, entry.reasoning]);
		const input = normalizeInput(omp?.input ?? entry.input ?? entry.input_modalities);
		const cost = normalizeCost(isRecord(omp?.cost) ? omp.cost : isRecord(entry.cost) ? entry.cost : undefined);
		const model: ProviderModelConfig = { id, name, input, cost, contextWindow, maxTokens };
		if (reasoning !== undefined) model.reasoning = reasoning;
		if (isRecord(entry.thinking)) model.thinking = entry.thinking as unknown as ProviderModelConfig["thinking"];
		if (typeof entry.kind === "string") model.kind = entry.kind as ProviderModelConfig["kind"];
		models.push(model);
	}
	return models;
}

/**
 * Resolve the discovery token. OMP can pass an unset `tokenEnv` name through
 * as the resolved API key; treat that sentinel as missing rather than sending
 * the variable name to the gateway.
 */
export function resolveDiscoveryKey(
	apiKey: string | undefined,
	tokenEnv: string,
	env: Record<string, string | undefined> = process.env,
): string | undefined {
	const resolved = apiKey?.trim();
	if (resolved && resolved !== tokenEnv) return resolved;
	return env[tokenEnv]?.trim() || undefined;
}

export interface DiscoveryOptions {
	fetchImpl?: typeof fetch;
	timeoutMs?: number;
	cacheTtlMs?: number;
	now?: () => number;
}

export interface DiscoveryRequest {
	baseUrl: string;
	apiKey?: string | undefined;
	/** Cache namespace; defaults to baseUrl. Include tokenEnv so configs don't mix. */
	cacheKey?: string;
	force?: boolean;
}

export interface DiscoveryResult {
	models: ProviderModelConfig[];
	fromCache: boolean;
	fetchedAt?: number;
	error?: string;
}

interface CacheEntry {
	models: ProviderModelConfig[];
	fetchedAt: number;
}

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_CACHE_TTL_MS = 5 * 60_000;

/**
 * Process-wide pi-native discovery cache with in-flight de-duplication. One
 * instance is shared by the provider factory and the status command.
 */
export class ModelDiscovery {
	readonly #fetch: typeof fetch;
	readonly #timeoutMs: number;
	readonly #cacheTtlMs: number;
	readonly #now: () => number;
	readonly #cache = new Map<string, CacheEntry>();
	readonly #inflight = new Map<string, Promise<DiscoveryResult>>();

	constructor(options: DiscoveryOptions = {}) {
		// Resolve the global fetch lazily so a host (or test) that swaps it later
		// still reaches the provider factory.
		this.#fetch =
			options.fetchImpl ??
			(((input: string | URL | Request, init?: BunFetchRequestInit) => fetch(input, init)) as typeof fetch);
		this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
		this.#cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
		this.#now = options.now ?? (() => Date.now());
	}

	/** Last successful roster for a cache key, without a network check. */
	cached(cacheKey: string): ProviderModelConfig[] {
		return this.#cache.get(cacheKey)?.models ?? [];
	}

	/** Fetch (or reuse) the roster. Never rejects: errors surface in `result.error`. */
	async fetch(request: DiscoveryRequest): Promise<DiscoveryResult> {
		const cacheKey = request.cacheKey ?? request.baseUrl;
		if (!request.force) {
			const hit = this.#cache.get(cacheKey);
			if (hit && this.#now() - hit.fetchedAt <= this.#cacheTtlMs) {
				return { models: hit.models, fromCache: true, fetchedAt: hit.fetchedAt };
			}
		}

		const flightKey = `${cacheKey}\n${request.baseUrl}`;
		const inflight = this.#inflight.get(flightKey);
		if (inflight) return inflight;

		const promise = this.#load(request, cacheKey).finally(() => {
			if (this.#inflight.get(flightKey) === promise) this.#inflight.delete(flightKey);
		});
		this.#inflight.set(flightKey, promise);
		return promise;
	}

	clear(): void {
		this.#cache.clear();
	}

	async #load(request: DiscoveryRequest, cacheKey: string): Promise<DiscoveryResult> {
		const cached = this.#cache.get(cacheKey);
		const fallback = (error: string): DiscoveryResult => ({
			models: cached?.models ?? [],
			fromCache: cached !== undefined,
			fetchedAt: cached?.fetchedAt,
			error,
		});

		try {
			const token = request.apiKey?.trim();
			const url = piNativeModelsUrlFor(request.baseUrl);
			const response = await this.#fetch(url, {
				method: "GET",
				headers: requestHeaders(token),
				redirect: "manual",
				signal: AbortSignal.timeout(this.#timeoutMs),
			});
			if (response.status < 200 || response.status >= 300) {
				try {
					await response.body?.cancel();
				} catch {
					// The body is only drained to release the connection.
				}
				return fallback(`HTTP ${response.status}`);
			}
			let payload: unknown;
			try {
				payload = await response.json();
			} catch {
				return fallback("response is not JSON");
			}
			const models = parsePiNativeModelList(payload);
			if (!models) return fallback("response has no model list");
			const fetchedAt = this.#now();
			this.#cache.set(cacheKey, { models, fetchedAt });
			return { models, fromCache: false, fetchedAt };
		} catch (error) {
			return fallback(failureReason(error));
		}
	}
}

function requestHeaders(token: string | undefined): Record<string, string> {
	const headers: Record<string, string> = { accept: "application/json" };
	if (token) headers.authorization = `Bearer ${token}`;
	return headers;
}

/** Fetch failure reduced to a coarse reason; fetch messages can echo URLs. */
function failureReason(error: unknown): string {
	const candidate = error as { name?: string; cause?: { code?: string } } | undefined;
	if (candidate?.name === "TimeoutError" || candidate?.name === "AbortError") return "timeout";
	const code = candidate?.cause?.code;
	return code ? `unreachable (${code})` : "request failed";
}

function normalizeInput(value: unknown): ("text" | "image")[] {
	if (!Array.isArray(value)) return [...DEFAULT_MODEL_INPUT];
	const input: ("text" | "image")[] = [];
	for (const item of value) {
		if (typeof item !== "string") continue;
		const kind = item.trim().toLowerCase();
		if ((kind === "text" || kind === "image") && !input.includes(kind)) input.push(kind);
	}
	return input.length > 0 ? input : [...DEFAULT_MODEL_INPUT];
}

function normalizeCost(record: Record<string, unknown> | undefined): ZeroCost {
	if (!record) return zeroCost();
	const read = (key: string, snake: string): number => {
		const value = record[key] ?? record[snake];
		return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
	};
	return {
		input: read("input", "input"),
		output: read("output", "output"),
		cacheRead: read("cacheRead", "cache_read"),
		cacheWrite: read("cacheWrite", "cache_write"),
	};
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function firstString(value: unknown): string | undefined {
	if (typeof value !== "string") return undefined;
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : undefined;
}

function firstPositiveInt(values: unknown[]): number | undefined {
	for (const value of values) {
		if (typeof value === "number" && Number.isFinite(value) && value > 0) return Math.floor(value);
	}
	return undefined;
}

function firstBool(values: unknown[]): boolean | undefined {
	for (const value of values) {
		if (typeof value === "boolean") return value;
	}
	return undefined;
}
