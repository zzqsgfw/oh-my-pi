/**
 * pi-native ingress routes.
 *
 *   GET  /healthz              public, minimal liveness/readiness metadata
 *   GET  /v1/pi/models         bearer; pi-native catalog
 *   POST /v1/pi/stream         bearer; pi-native streaming proxy
 *   GET  /v1/provider-events   bearer; metadata-only SSE stream
 *
 * The optional tool bridge (`/v1/tools/bridge`) is matched by the server
 * entry point before this handler and authenticates with its own token
 * namespace.
 *
 * Everything else under `/v1/` requires a bearer token and then answers 404.
 * `/v1/messages` is intentionally not implemented: Anthropic passthrough is a
 * reserved design-space extension (config field `ingress.anthropicMessages`,
 * currently rejected by the config layer), and this server only speaks the
 * pi-native wire northbound — no protocol translation happens here.
 */

import type { ExposedModel, RequestContext, ServerConfig, UpstreamAdapter, UpstreamStatus } from "../shared/types";
import { PI_NATIVE_MODELS_PATH, PI_NATIVE_STREAM_PATH } from "../shared/models";
import { type AuthClient, createAuthRegistry, isModelAllowed } from "./auth";
import { ConcurrencyLimiter, TokenBucketLimiter, readBodyLimited } from "./limits";
import { createLogger, type LogFn, type LogSink } from "./log";
import { PROVIDER_EVENTS_PATH, ProviderEventHub, createProviderEventStream } from "./provider-events";

export const SERVER_ROLE = "remote-models";

/**
 * Ready-catalog cache TTL. Discover adapters may hit the network from
 * `refreshModels()`, so `/v1/pi/models` and `/v1/pi/stream` reuse a recent
 * snapshot instead of paying discovery latency per request. Readiness shown
 * by `/healthz` is always live; adapters re-check their own state in
 * `handle()`.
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
	/** In-memory metadata hub shared with the loopback ingest listener. */
	providerEvents?: ProviderEventHub;
	/** SSE keepalive interval override (tests use a short value). */
	providerEventKeepaliveMs?: number;
	/**
	 * Aborted by the server on shutdown so long-lived metadata SSE responses
	 * close instead of keeping `server.stop()` waiting on open connections.
	 */
	providerEventShutdown?: AbortSignal;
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
	const providerEvents = options.providerEvents ?? new ProviderEventHub();
	const auth = createAuthRegistry(config.server.auth, options.env);
	const rateLimiter = new TokenBucketLimiter(config.server.limits.requestsPerMinute, now);
	const concurrencyLimiter = new ConcurrencyLimiter(config.server.limits.maxConcurrentStreams);
	// Only pi-native upstreams feed the northbound catalog; serve upstreams are
	// kept as design space and never appear here.
	const piNativeAdapterIds = new Set(
		config.upstreams.filter(upstream => upstream.wire === "pi-native").map(upstream => upstream.id),
	);

	let catalogCache: { at: number; entries: ModelEntry[] } | null = null;

	/** Ready adapters' catalogs, first id wins, cached for `CATALOG_TTL_MS`. */
	async function readyCatalog(): Promise<ModelEntry[]> {
		if (catalogCache !== null && now() - catalogCache.at < CATALOG_TTL_MS) return catalogCache.entries;
		const entries: ModelEntry[] = [];
		const seen = new Set<string>();
		for (const adapter of adapters) {
			if (!piNativeAdapterIds.has(adapter.id)) continue;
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

	async function listPiNativeModels(client: AuthClient, startedAt: number): Promise<Response> {
		const entries = await readyCatalog();
		const models = entries
			.filter(entry => piNativeAdapterIds.has(entry.adapter.id))
			.filter(entry => isModelAllowed(client, entry.model.id))
			.map(entry => {
				const raw = entry.model.piNative;
				if (raw !== undefined) return { ...raw, id: entry.model.id };
				// No separate provider field here: pi-native clients prepend
				// provider/ to ids that do not already carry it, which would make
				// the returned id differ from the id this edge routes. Keep the
				// fallback id raw and provider-less.
				const fallback: Record<string, unknown> = {
					id: entry.model.id,
					name: entry.model.name,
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

	/**
	 * Shared edge auth for /v1. Rejections are logged with metadata only
	 * (reason, peer address); tokens never enter the log.
	 */
	function authenticateRequest(
		req: Request,
		remote: string | undefined,
		startedAt: number,
	): { ok: true; client: AuthClient } | { ok: false; response: Response } {
		const authResult = auth.authenticate(req);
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

	return async function handle(req: Request, remote?: string): Promise<Response> {
		const startedAt = now();
		const pathname = new URL(req.url).pathname;

		if (pathname === "/healthz") {
			if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed("GET, HEAD");
			return healthz();
		}

		// Everything under /v1/ requires a bearer token; unknown /v1 paths 404
		// only after auth so the surface does not vary for unauthenticated callers.
		if (!pathname.startsWith("/v1/")) return errorResponse(404, "not found");
		const gate = authenticateRequest(req, remote, startedAt);
		if (!gate.ok) return gate.response;
		const client = gate.client;

		if (pathname === PI_NATIVE_MODELS_PATH) {
			if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed("GET, HEAD");
			return listPiNativeModels(client, startedAt);
		}
		if (pathname === PI_NATIVE_STREAM_PATH) {
			if (req.method !== "POST") return methodNotAllowed("POST");
			return piNativeStream(req, client, startedAt);
		}
		if (pathname === PROVIDER_EVENTS_PATH) {
			if (req.method !== "GET") return methodNotAllowed("GET");
			// Long-lived metadata SSE: no request body is read, and the
			// authenticated client id is the only filter. Shutdown must abort
			// the stream explicitly; otherwise Bun waits on the open response.
			const signal =
				options.providerEventShutdown === undefined
					? req.signal
					: AbortSignal.any([req.signal, options.providerEventShutdown]);
			return createProviderEventStream({
				hub: providerEvents,
				clientId: client.id,
				signal,
				keepaliveMs: options.providerEventKeepaliveMs,
			});
		}

		// Includes /v1/messages: reserved for a future Anthropic passthrough.
		return errorResponse(404, "not found");
	};
}

interface ProxyOptions {
	/** Log event name, e.g. "pi.stream". */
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
