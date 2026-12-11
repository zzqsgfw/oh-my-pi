/**
 * OpenAI-compatible ingress routes.
 *
 *   GET  /healthz                 public, minimal liveness/readiness metadata
 *   GET  /v1/models               bearer; aggregated catalog of ready upstreams
 *   POST /v1/chat/completions     bearer; exact-model routing + streaming proxy
 *   GET  /v1/pi/models            bearer; pi-native catalog
 *   POST /v1/pi/stream            bearer; pi-native streaming proxy
 *   GET  /v1beta/models           edge token; Gemini model-list passthrough
 *   GET  /v1beta/models/{model}   edge token; Gemini model metadata passthrough
 *   POST /v1beta/models/{model}:generateContent        native Gemini passthrough
 *   POST /v1beta/models/{model}:streamGenerateContent  native Gemini SSE passthrough
 *
 * `/v1beta/*` is a native passthrough to one `wire: gemini` upstream: bodies
 * are forwarded byte-for-byte (never parsed or translated), the edge token may
 * arrive as `Authorization: Bearer` or `x-goog-api-key`, and clients never see
 * upstream credentials or query parameters (only `alt=sse` is allowed).
 *
 * Everything else under `/v1/` requires a bearer token and then answers 404.
 * `/v1/messages` is intentionally not implemented: Anthropic passthrough is a
 * reserved design-space extension (config field `ingress.anthropicMessages`,
 * currently rejected by the config layer), and this server stays an
 * OpenAI-compatible ingress only — no protocol translation happens here.
 */

import type { ExposedModel, RequestContext, ServerConfig, UpstreamAdapter, UpstreamStatus } from "../shared/types";
import {
	PI_NATIVE_MODELS_PATH,
	PI_NATIVE_STREAM_PATH,
	matchGeminiRoute,
	resolveModelRoute,
	validateGeminiQuery,
} from "../shared/models";
import { type AuthClient, createAuthRegistry, isModelAllowed } from "./auth";
import { ConcurrencyLimiter, TokenBucketLimiter, readBodyLimited } from "./limits";
import { createLogger, type LogFn, type LogSink } from "./log";

export const SERVER_ROLE = "remote-models";

/**
 * Ready-catalog cache TTL. Discover adapters may hit the network from
 * `refreshModels()`, so chat routing and `/v1/models` reuse a recent snapshot
 * instead of paying discovery latency per request. Readiness shown by
 * `/healthz` is always live; adapters re-check their own state in `handle()`.
 */
const CATALOG_TTL_MS = 5_000;

/** RFC 7230 hop-by-hop headers; never forwarded in either direction. */
const HOP_BY_HOP_HEADERS = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

/**
 * Inbound headers never forwarded upstream: hop-by-hop plus client
 * credentials (the adapter applies the upstream's own auth), and framing
 * headers the runtime must own.
 */
const REQUEST_HEADERS_NEVER_FORWARDED = new Set([
	...HOP_BY_HOP_HEADERS,
	"authorization",
	"proxy-authorization",
	"cookie",
	// Client credential carriers: only server-configured upstream auth may
	// reach an upstream, never a client-supplied key in any common spelling.
	"x-goog-api-key",
	"x-api-key",
	"api-key",
	"anthropic-api-key",
	"host",
	"content-length",
	"expect",
]);

export interface RequestHandlerOptions {
	config: ServerConfig;
	adapters: readonly UpstreamAdapter[];
	/** Package version reported by /healthz. */
	version: string;
	log?: LogFn;
	logSink?: LogSink;
	/** Environment used to resolve client tokens (tests inject a fake map). */
	env?: Record<string, string | undefined>;
	/** Clock in epoch milliseconds (tests inject a fake clock). */
	now?: () => number;
}

interface ModelEntry {
	model: ExposedModel;
	adapter: UpstreamAdapter;
}

/** JSON response helper with no-store caching on sensitive endpoints. */
function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
	});
}

function errorResponse(status: number, message: string, headers: Record<string, string> = {}): Response {
	const type = status >= 500 ? "server_error" : "invalid_request_error";
	return jsonResponse(status, { error: { message, type } }, headers);
}

function methodNotAllowed(allow: string): Response {
	return errorResponse(405, "method not allowed", { Allow: allow });
}

/** Copy headers minus hop-by-hop and anything named by `Connection`. */
function sanitizeResponseHeaders(headers: Headers): Headers {
	const connectionTokens = new Set(
		(headers.get("connection") ?? "")
			.split(",")
			.map(token => token.trim().toLowerCase())
			.filter(token => token.length > 0),
	);
	const out = new Headers();
	headers.forEach((value, name) => {
		const lower = name.toLowerCase();
		if (HOP_BY_HOP_HEADERS.has(lower) || connectionTokens.has(lower)) return;
		out.append(name, value);
	});
	return out;
}

/** Rebuild the inbound request for an adapter: metadata headers only. */
function buildUpstreamRequest(req: Request, body: Uint8Array, signal: AbortSignal): Request {
	const connectionTokens = new Set(
		(req.headers.get("connection") ?? "")
			.split(",")
			.map(token => token.trim().toLowerCase())
			.filter(token => token.length > 0),
	);
	const headers = new Headers();
	req.headers.forEach((value, name) => {
		const lower = name.toLowerCase();
		if (REQUEST_HEADERS_NEVER_FORWARDED.has(lower) || connectionTokens.has(lower)) return;
		headers.append(name, value);
	});
	return new Request(req.url, { method: req.method, headers, body, signal });
}

function safeStatus(adapter: UpstreamAdapter): UpstreamStatus {
	try {
		return adapter.status();
	} catch {
		return { id: adapter.id, type: adapter.type, state: "error", healthy: false, modelCount: 0, checkedAt: null };
	}
}

export function createRequestHandler(
	options: RequestHandlerOptions,
): (req: Request, remote?: string) => Promise<Response> {
	const { config, adapters, version } = options;
	const now = options.now ?? Date.now;
	const log = options.log ?? createLogger(options.logSink);
	const auth = createAuthRegistry(config.server.auth, options.env);
	const rateLimiter = new TokenBucketLimiter(config.server.limits.requestsPerMinute, now);
	const concurrencyLimiter = new ConcurrencyLimiter(config.server.limits.maxConcurrentStreams);
	const adapterById = new Map(adapters.map(adapter => [adapter.id, adapter]));

	// Gemini-wire upstreams are a native `/v1beta` passthrough only: they never
	// contribute to the OpenAI `/v1/models` catalog or `/v1/chat/completions`.
	const geminiUpstreams = config.upstreams.filter(upstream => upstream.wire === "gemini");
	const piNativeUpstreams = config.upstreams.filter(upstream => upstream.wire === "pi-native");
	const openAIUpstreams = config.upstreams.filter(upstream => upstream.wire === "openai");
	const geminiAdapterIds = new Set(geminiUpstreams.map(upstream => upstream.id));
	const piNativeAdapterIds = new Set(piNativeUpstreams.map(upstream => upstream.id));

	let catalogCache: { at: number; entries: ModelEntry[] } | null = null;

	/** Ready adapters' catalogs, first id wins, cached for `CATALOG_TTL_MS`. */
	async function readyCatalog(): Promise<ModelEntry[]> {
		if (catalogCache !== null && now() - catalogCache.at < CATALOG_TTL_MS) return catalogCache.entries;
		const entries: ModelEntry[] = [];
		const seen = new Set<string>();
		for (const adapter of adapters) {
			if (geminiAdapterIds.has(adapter.id)) continue;
			if (safeStatus(adapter).state !== "ready") continue;
			let models: ExposedModel[];
			try {
				models = await adapter.refreshModels();
			} catch {
				log({ event: "upstream.refresh_error", upstream: adapter.id, reason: "refresh_failed" });
				continue;
			}
			for (const model of models) {
				if (seen.has(model.id)) continue;
				seen.add(model.id);
				entries.push({ model, adapter });
			}
		}
		catalogCache = { at: now(), entries };
		return entries;
	}

	function modelJson(model: ExposedModel): Record<string, unknown> {
		const omp: Record<string, unknown> = {
			name: model.name,
			upstream: model.upstream,
			upstreamType: model.upstreamType,
			input: model.input,
		};
		if (model.contextWindow !== undefined) omp.contextWindow = model.contextWindow;
		if (model.maxTokens !== undefined) omp.maxTokens = model.maxTokens;
		if (model.cost !== undefined) omp.cost = model.cost;
		return { id: model.id, object: "model", created: model.created, owned_by: model.ownedBy, omp };
	}

	/**
	 * `ok` reflects that the process answered; `ready` requires every upstream
	 * to be ready. State names are reported instead of adapter error strings,
	 * which may contain upstream URLs.
	 */
	function healthz(): Response {
		const upstreams = adapters.map(adapter => {
			const status = safeStatus(adapter);
			const ready = status.state === "ready";
			const entry: { id: string; type: string; ready: boolean; reason?: string; models: number } = {
				id: status.id,
				type: status.type,
				ready,
				models: status.modelCount,
			};
			// State names only: adapter error strings may embed upstream URLs.
			if (!ready) entry.reason = status.state;
			return entry;
		});
		const ready = upstreams.length > 0 && upstreams.every(upstream => upstream.ready);
		return jsonResponse(200, { ok: true, role: SERVER_ROLE, version, ready, upstreams });
	}

	async function listModels(client: AuthClient, startedAt: number): Promise<Response> {
		const entries = await readyCatalog();
		const data = entries
			.filter(entry => !piNativeAdapterIds.has(entry.adapter.id))
			.filter(entry => isModelAllowed(client, entry.model.id))
			.map(entry => modelJson(entry.model));
		log({
			event: "models.list",
			client: client.id,
			status: 200,
			durationMs: Math.max(0, now() - startedAt),
		});
		return jsonResponse(200, { object: "list", data });
	}

	async function listPiNativeModels(client: AuthClient, startedAt: number): Promise<Response> {
		const entries = await readyCatalog();
		const models = entries
			.filter(entry => piNativeAdapterIds.has(entry.adapter.id))
			.filter(entry => isModelAllowed(client, entry.model.id))
			.map(entry => {
				const raw = entry.model.piNative;
				if (raw !== undefined) return { ...raw, id: entry.model.id };
				const fallback: Record<string, unknown> = {
					id: entry.model.id,
					name: entry.model.name,
					provider: entry.model.ownedBy,
					input: entry.model.input,
				};
				if (entry.model.contextWindow !== undefined) fallback.contextWindow = entry.model.contextWindow;
				if (entry.model.maxTokens !== undefined) fallback.maxTokens = entry.model.maxTokens;
				return fallback;
			});
		log({
			event: "pi.models",
			client: client.id,
			status: 200,
			durationMs: Math.max(0, now() - startedAt),
		});
		return jsonResponse(200, { models });
	}

	async function piNativeStream(req: Request, client: AuthClient, startedAt: number): Promise<Response> {
		const duration = () => Math.max(0, now() - startedAt);
		const reject = (status: number, reason: string, message: string, model?: string): Response => {
			log({ event: "pi.stream", client: client.id, model, status, durationMs: duration(), reason });
			return errorResponse(status, message);
		};

		const bodyRead = await readBodyLimited(req, config.server.limits.maxBodyBytes);
		if (!bodyRead.ok) {
			return bodyRead.reason === "too_large"
				? reject(413, "body_too_large", "request body too large")
				: reject(499, "client_aborted", "client closed request");
		}
		let parsed: unknown;
		try {
			parsed = JSON.parse(new TextDecoder().decode(bodyRead.bytes));
		} catch {
			return reject(400, "invalid_json", "request body must be valid JSON");
		}
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
			return reject(400, "invalid_json", "request body must be a JSON object");
		}
		const modelId = (parsed as { modelId?: unknown }).modelId;
		if (typeof modelId !== "string" || modelId.length === 0) {
			return reject(400, "missing_model", "request body must contain a string modelId");
		}

		const entries = await readyCatalog();
		const entry = entries.find(candidate => candidate.model.id === modelId);
		if (entry === undefined || !piNativeAdapterIds.has(entry.adapter.id)) {
			return reject(404, "unknown_model", `model "${modelId}" is not available`, modelId);
		}
		if (!isModelAllowed(client, entry.model.id)) {
			return reject(403, "model_not_allowed", `client may not use model "${modelId}"`, modelId);
		}

		const lease = concurrencyLimiter.tryAcquire(client.id);
		if (lease === null) return reject(429, "concurrency_limit", "too many concurrent streams");

		const controller = new AbortController();
		const onClientAbort = () => controller.abort(req.signal.reason);
		if (req.signal.aborted) controller.abort(req.signal.reason);
		else req.signal.addEventListener("abort", onClientAbort, { once: true });
		const release = () => {
			req.signal.removeEventListener("abort", onClientAbort);
			lease();
		};

		const upstreamRequest = buildUpstreamRequest(req, bodyRead.bytes, controller.signal);
		const ctx: RequestContext = {
			clientId: client.id,
			route: PI_NATIVE_STREAM_PATH,
			model: entry.model,
			signal: controller.signal,
			startedAt,
			maxBodyBytes: config.server.limits.maxBodyBytes,
		};

		let upstreamResponse: Response;
		try {
			upstreamResponse = await entry.adapter.handle(upstreamRequest, ctx);
		} catch {
			release();
			log({
				event: "pi.stream",
				client: client.id,
				upstream: entry.adapter.id,
				model: entry.model.id,
				status: 502,
				durationMs: duration(),
				reason: "upstream_error",
			});
			return errorResponse(502, "upstream request failed");
		}

		return proxyResponse(upstreamResponse, {
			event: "pi.stream",
			clientId: client.id,
			upstreamId: entry.adapter.id,
			modelId: entry.model.id,
			startedAt,
			now,
			log,
			release,
			signal: controller.signal,
		});
	}

	async function chatCompletions(req: Request, client: AuthClient, startedAt: number): Promise<Response> {
		const duration = () => Math.max(0, now() - startedAt);
		const reject = (status: number, reason: string, message: string, model?: string): Response => {
			log({ event: "chat.completions", client: client.id, model, status, durationMs: duration(), reason });
			return errorResponse(status, message);
		};

		const bodyRead = await readBodyLimited(req, config.server.limits.maxBodyBytes);
		if (!bodyRead.ok) {
			return bodyRead.reason === "too_large"
				? reject(413, "body_too_large", "request body too large")
				: reject(499, "client_aborted", "client closed request");
		}

		let parsed: unknown;
		try {
			parsed = JSON.parse(new TextDecoder().decode(bodyRead.bytes));
		} catch {
			return reject(400, "invalid_json", "request body must be valid JSON");
		}
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
			return reject(400, "invalid_json", "request body must be a JSON object");
		}
		const modelId = (parsed as { model?: unknown }).model;
		if (typeof modelId !== "string" || modelId.length === 0) {
			return reject(400, "missing_model", "request body must contain a string model");
		}

		// Exact-match the exposed model id. Only ready upstreams contribute models.
		const entries = await readyCatalog();
		const entry = entries.find(candidate => candidate.model.id === modelId);
		if (entry !== undefined && piNativeAdapterIds.has(entry.adapter.id)) {
			return reject(400, "wrong_route", `model "${modelId}" is served on ${PI_NATIVE_STREAM_PATH}`, modelId);
		}
		if (entry === undefined) {
			// Surface "known but unavailable" as 503 rather than 404.
			const route = resolveModelRoute(modelId, openAIUpstreams);
			if (route !== null) {
				const owner = adapterById.get(route.upstreamId);
				if (owner === undefined || safeStatus(owner).state !== "ready") {
					return reject(503, "upstream_unready", "model upstream is not ready", modelId);
				}
			}
			return reject(404, "unknown_model", `model "${modelId}" is not available`, modelId);
		}
		if (!isModelAllowed(client, entry.model.id)) {
			return reject(403, "model_not_allowed", `client may not use model "${modelId}"`, modelId);
		}

		const lease = concurrencyLimiter.tryAcquire(client.id);
		if (lease === null) {
			return reject(429, "concurrency_limit", "too many concurrent streams");
		}

		const controller = new AbortController();
		const onClientAbort = () => controller.abort(req.signal.reason);
		if (req.signal.aborted) controller.abort(req.signal.reason);
		else req.signal.addEventListener("abort", onClientAbort, { once: true });

		const release = () => {
			req.signal.removeEventListener("abort", onClientAbort);
			lease();
		};

		const upstreamRequest = buildUpstreamRequest(req, bodyRead.bytes, controller.signal);
		const ctx: RequestContext = {
			clientId: client.id,
			route: "/v1/chat/completions",
			model: entry.model,
			signal: controller.signal,
			startedAt,
		};

		let upstreamResponse: Response;
		try {
			upstreamResponse = await entry.adapter.handle(upstreamRequest, ctx);
		} catch {
			release();
			log({
				event: "chat.completions",
				client: client.id,
				upstream: entry.adapter.id,
				model: entry.model.id,
				status: 502,
				durationMs: duration(),
				reason: "upstream_error",
			});
			return errorResponse(502, "upstream request failed");
		}

		return proxyResponse(upstreamResponse, {
			event: "chat.completions",
			clientId: client.id,
			upstreamId: entry.adapter.id,
			modelId: entry.model.id,
			startedAt,
			now,
			log,
			release,
			signal: controller.signal,
		});
	}

	/**
	 * Shared edge auth for /v1 and /v1beta. Rejections are logged with metadata
	 * only (reason, peer address); tokens never enter the log.
	 */
	function authenticateRequest(
		req: Request,
		remote: string | undefined,
		startedAt: number,
		options?: { allowGoogApiKeyHeader?: boolean },
	): { ok: true; client: AuthClient } | { ok: false; response: Response } {
		const authResult = auth.authenticate(req, options);
		if (!authResult.ok) {
			log({
				event: "auth.rejected",
				status: 401,
				durationMs: Math.max(0, now() - startedAt),
				reason: authResult.reason,
				remote,
			});
			return {
				ok: false,
				response: errorResponse(
					401,
					authResult.reason === "missing_token" ? "missing bearer token" : "invalid bearer token",
					{ "WWW-Authenticate": "Bearer" },
				),
			};
		}
		const client = authResult.client;
		if (!rateLimiter.allow(client.id)) {
			log({
				event: "request.rejected",
				client: client.id,
				status: 429,
				durationMs: Math.max(0, now() - startedAt),
				reason: "rate_limited",
				remote,
			});
			return {
				ok: false,
				response: errorResponse(429, "requests per minute exceeded", { "Retry-After": "1" }),
			};
		}
		return { ok: true, client };
	}

	/**
	 * Native Gemini passthrough. Routing is limited to the four `/v1beta`
	 * routes; query parameters to `alt=sse`; the request body is handed to the
	 * adapter untouched (no JSON parse, no translation, no persistence).
	 */
	async function geminiProxy(
		req: Request,
		url: URL,
		client: AuthClient,
		startedAt: number,
	): Promise<Response> {
		const duration = () => Math.max(0, now() - startedAt);
		const reject = (status: number, reason: string, message: string, model?: string): Response => {
			log({ event: "gemini.proxy", client: client.id, model, status, durationMs: duration(), reason });
			return errorResponse(status, message);
		};

		const route = matchGeminiRoute(url.pathname);
		if (route === null) return reject(404, "unknown_route", "not found");
		const isRead = route.kind === "listModels" || route.kind === "getModel";
		if (isRead) {
			if (req.method !== "GET") return methodNotAllowed("GET");
		} else if (req.method !== "POST") {
			return methodNotAllowed("POST");
		}

		const query = validateGeminiQuery(url.search);
		if (!query.ok) {
			return reject(400, query.reason, "only the alt=sse query parameter is allowed");
		}

		const upstream = geminiUpstreams[0];
		if (upstream === undefined) return reject(404, "unknown_route", "not found");
		const adapter = adapterById.get(upstream.id);
		if (adapter === undefined) {
			return reject(503, "gemini_unavailable", "gemini upstream is not available");
		}

		const modelId = route.kind === "listModels" ? undefined : route.model;
		if (modelId !== undefined && !isModelAllowed(client, modelId)) {
			return reject(403, "model_not_allowed", `client may not use model "${modelId}"`, modelId);
		}

		const lease = concurrencyLimiter.tryAcquire(client.id);
		if (lease === null) {
			return reject(429, "concurrency_limit", "too many concurrent streams");
		}

		const controller = new AbortController();
		const onClientAbort = () => controller.abort(req.signal.reason);
		if (req.signal.aborted) controller.abort(req.signal.reason);
		else req.signal.addEventListener("abort", onClientAbort, { once: true });

		const release = () => {
			req.signal.removeEventListener("abort", onClientAbort);
			lease();
		};

		// The adapter addresses upstream models through the URL; this descriptor
		// only carries metadata (no catalog entry exists for native Gemini ids).
		const model: ExposedModel = {
			id: modelId ?? "models",
			upstreamId: modelId ?? "models",
			upstream: upstream.id,
			upstreamType: upstream.type,
			name: modelId ?? "models",
			input: ["text"],
			ownedBy: upstream.id,
			created: 0,
		};
		const ctx: RequestContext = {
			clientId: client.id,
			route: url.pathname,
			model,
			signal: controller.signal,
			startedAt,
			maxBodyBytes: config.server.limits.maxBodyBytes,
		};

		let upstreamResponse: Response;
		try {
			upstreamResponse = await adapter.handle(req, ctx);
		} catch {
			release();
			log({
				event: "gemini.proxy",
				client: client.id,
				upstream: adapter.id,
				model: modelId,
				status: 502,
				durationMs: duration(),
				reason: "upstream_error",
			});
			return errorResponse(502, "upstream request failed");
		}

		return proxyResponse(upstreamResponse, {
			event: "gemini.proxy",
			clientId: client.id,
			upstreamId: adapter.id,
			modelId,
			startedAt,
			now,
			log,
			release,
			signal: controller.signal,
		});
	}

	return async function handle(req: Request, remote?: string): Promise<Response> {
		const startedAt = now();
		const url = new URL(req.url);
		const pathname = url.pathname;

		if (pathname === "/healthz") {
			if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed("GET, HEAD");
			return healthz();
		}

		// Gemini passthrough: the edge token may be a bearer token or
		// `x-goog-api-key`; both are consumed here and never forwarded upstream.
		if (pathname.startsWith("/v1beta/")) {
			const gate = authenticateRequest(req, remote, startedAt, { allowGoogApiKeyHeader: true });
			if (!gate.ok) return gate.response;
			return geminiProxy(req, url, gate.client, startedAt);
		}

		// Everything under /v1/ requires a bearer token; unknown /v1 paths 404
		// only after auth so the surface does not vary for unauthenticated callers.
		if (!pathname.startsWith("/v1/")) return errorResponse(404, "not found");
		const gate = authenticateRequest(req, remote, startedAt);
		if (!gate.ok) return gate.response;
		const client = gate.client;

		if (pathname === "/v1/models") {
			if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed("GET, HEAD");
			return listModels(client, startedAt);
		}
		if (pathname === PI_NATIVE_MODELS_PATH) {
			if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed("GET, HEAD");
			return listPiNativeModels(client, startedAt);
		}
		if (pathname === PI_NATIVE_STREAM_PATH) {
			if (req.method !== "POST") return methodNotAllowed("POST");
			return piNativeStream(req, client, startedAt);
		}
		if (pathname === "/v1/chat/completions") {
			if (req.method !== "POST") return methodNotAllowed("POST");
			return chatCompletions(req, client, startedAt);
		}

		// Includes /v1/messages: reserved for a future Anthropic passthrough.
		return errorResponse(404, "not found");
	};
}

interface ProxyOptions {
	/** Log event name, e.g. "chat.completions" or "gemini.proxy". */
	event: string;
	clientId: string;
	upstreamId: string;
	modelId?: string;
	startedAt: number;
	now: () => number;
	log: LogFn;
	release: () => void;
	signal: AbortSignal;
}

/**
 * Stream an upstream response through unchanged.
 *
 * Hop-by-hop headers are stripped, client aborts cancel the upstream body,
 * and exactly one metadata log line is written when the body ends, fails, or
 * is cancelled. The concurrency lease is released at the same point.
 */
function proxyResponse(upstreamResponse: Response, options: ProxyOptions): Response {
	const { event, clientId, upstreamId, modelId, startedAt, now, log, release, signal } = options;
	const headers = sanitizeResponseHeaders(upstreamResponse.headers);
	let finished = false;
	const finish = (status: number, reason?: string): void => {
		if (finished) return;
		finished = true;
		release();
		log({
			event,
			client: clientId,
			upstream: upstreamId,
			model: modelId,
			status,
			durationMs: Math.max(0, now() - startedAt),
			reason,
		});
	};

	const body = upstreamResponse.body;
	if (body === null) {
		finish(upstreamResponse.status);
		return new Response(null, { status: upstreamResponse.status, headers });
	}

	const reader = body.getReader();
	const onAbort = () => {
		void reader.cancel().catch(() => undefined);
	};
	if (signal.aborted) onAbort();
	else signal.addEventListener("abort", onAbort, { once: true });
	const detach = () => signal.removeEventListener("abort", onAbort);

	const stream = new ReadableStream<Uint8Array>({
		async start(controller) {
			try {
				for (;;) {
					const { done, value } = await reader.read();
					if (done) break;
					controller.enqueue(value);
				}
				controller.close();
				finish(upstreamResponse.status);
			} catch (error) {
				try {
					controller.error(error);
				} catch {
					// Downstream already closed.
				}
				if (signal.aborted) finish(499, "client_aborted");
				else finish(upstreamResponse.status, "stream_error");
			} finally {
				detach();
			}
		},
		cancel() {
			detach();
			void reader.cancel().catch(() => undefined);
			finish(signal.aborted ? 499 : upstreamResponse.status, "client_aborted");
		},
	});

	return new Response(stream, { status: upstreamResponse.status, headers });
}
