/**
 * Credential-forwarding upstream adapter.
 *
 * Proxies either OpenAI-compatible `/v1/chat/completions` traffic or the OMP
 * pi-native `/v1/pi/stream` wire to a remote gateway (auth-gateway / LiteLLM /
 * ...), injecting the upstream credential from the server environment. The
 * pi-native catalog is discovered from `/v1/pi/models`; OpenAI catalogs come
 * from `/v1/models`. Requests are gated by an egress IP watcher so traffic
 * only leaves through an allowed exit; a drift aborts live streams and refuses
 * new requests with 503.
 *
 * Privacy: request/response bodies and tokens are never logged; log fields are
 * metadata only. Status snapshots never carry URLs or credentials.
 */

import type { FetchLike } from "@oh-my-pi/omp-gate/shared/interfaces";
import type { Clock, EgressProbe } from "@oh-my-pi/omp-gate/shared/types";
import { createEgressGate, type EgressGateStatus, type UpstreamEgressGate } from "../egress";
import {
	DEFAULT_DISCOVERY_PATH,
	PI_NATIVE_MODELS_PATH,
	PI_NATIVE_STREAM_PATH,
	joinUpstreamUrl,
	staticExposedModels,
	toExposedModel,
} from "../shared/models";
import type {
	ExposedModel,
	RemoteModelInput,
	RemoteModelSpec,
	RequestContext,
	UpstreamAdapter,
	UpstreamConfig,
	UpstreamState,
	UpstreamStatus,
} from "../shared/types";

export const CHAT_COMPLETIONS_PATH = "/v1/chat/completions";
export const DEFAULT_MODEL_REFRESH_MS = 300_000;
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 15_000;
const DEFAULT_MODEL_INPUT: readonly RemoteModelInput[] = ["text"];

const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
	"host",
	"content-length",
]);

/**
 * Client credential carriers are always dropped before the server injects
 * its own upstream auth; a client key must never be forwarded or override the
 * configured credential.
 */
const CLIENT_CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
	"authorization",
	"proxy-authorization",
	"x-goog-api-key",
	"x-api-key",
	"api-key",
	"anthropic-api-key",
]);

/** Metadata-only logger hook; no bodies, tokens, or URLs are passed. */
export interface ForwardLogger {
	debug?(message: string, fields?: Record<string, unknown>): void;
	info?(message: string, fields?: Record<string, unknown>): void;
	warn?(message: string, fields?: Record<string, unknown>): void;
	error?(message: string, fields?: Record<string, unknown>): void;
}

export interface ForwardAdapterOptions {
	fetch?: FetchLike;
	clock?: Clock;
	/** Egress probe injection; defaults to `HttpEgressProbe`. */
	egressProbe?: EgressProbe;
	/** Catalog refresh period; defaults to 5 minutes. */
	refreshIntervalMs?: number;
	/** Discovery request timeout; defaults to 15 seconds. */
	discoveryTimeoutMs?: number;
	logger?: ForwardLogger;
}

interface ActiveStream {
	controller: AbortController;
	/** Set when the abort came from egress drift rather than the client. */
	drift: boolean;
}

const SYSTEM_CLOCK: Clock = {
	now: () => Date.now(),
	isoNow: () => new Date().toISOString(),
	sleep: (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)),
};

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function anySignal(signals: readonly (AbortSignal | undefined)[]): AbortSignal {
	const list = signals.filter((signal): signal is AbortSignal => signal !== undefined);
	if (list.length === 0) return new AbortController().signal;
	if (typeof AbortSignal.any === "function") return AbortSignal.any(list);
	const controller = new AbortController();
	const abort = () => controller.abort();
	for (const signal of list) {
		if (signal.aborted) {
			abort();
			break;
		}
		signal.addEventListener("abort", abort, { once: true });
	}
	return controller.signal;
}

function jsonResponse(status: number, code: string, message: string, extraHeaders?: Record<string, string>): Response {
	const headers = new Headers({ "content-type": "application/json" });
	for (const [name, value] of Object.entries(extraHeaders ?? {})) headers.set(name, value);
	return new Response(JSON.stringify({ error: { message, type: "omp_remote_error", code } }), {
		status,
		headers,
	});
}

function parsePiNativeDiscoveredModels(payload: unknown, upstream: UpstreamConfig): ExposedModel[] {
	if (!isRecord(payload)) throw new Error("pi-native discovery payload is not an object");
	const data = payload.models;
	if (!Array.isArray(data)) throw new Error("pi-native discovery payload has no models array");
	const prefix = upstream.models.prefix;
	const models: ExposedModel[] = [];
	const seen = new Set<string>();
	for (const item of data) {
		if (!isRecord(item)) continue;
		const nativeId = typeof item.id === "string" ? item.id.trim() : "";
		if (nativeId.length === 0) continue;
		const provider = typeof item.provider === "string" ? item.provider.trim() : "";
		// Gateway pi-native specs carry provider and id separately. The edge
		// exposes (and routes) the provider-qualified id the gateway expects.
		const qualifiedId = provider.length > 0 && !nativeId.startsWith(`${provider}/`)
			? `${provider}/${nativeId}`
			: nativeId;
		if (seen.has(qualifiedId)) continue;
		seen.add(qualifiedId);
		const spec: RemoteModelSpec = { id: qualifiedId };
		const name = typeof item.name === "string" && item.name.trim().length > 0 ? item.name.trim() : undefined;
		if (name !== undefined) spec.name = name;
		const contextWindow = item.contextWindow;
		if (typeof contextWindow === "number" && Number.isInteger(contextWindow) && contextWindow > 0) {
			spec.contextWindow = contextWindow;
		}
		const maxTokens = item.maxTokens;
		if (typeof maxTokens === "number" && Number.isInteger(maxTokens) && maxTokens > 0) spec.maxTokens = maxTokens;
		const input = item.input;
		if (Array.isArray(input)) {
			const values = input.filter((value): value is RemoteModelInput => value === "text" || value === "image");
			if (values.length > 0) spec.input = [...new Set(values)];
		}
		const cost = item.cost;
		if (isRecord(cost)) {
			const parsed: NonNullable<RemoteModelSpec["cost"]> = {};
			for (const key of ["input", "output", "cacheRead", "cacheWrite"] as const) {
				const value = cost[key];
				if (typeof value === "number" && Number.isFinite(value) && value >= 0) parsed[key] = value;
			}
			if (Object.keys(parsed).length > 0) spec.cost = parsed;
		}
		const exposed = toExposedModel(upstream, spec, prefix);
		exposed.piNative = { ...item, id: exposed.id };
		models.push(exposed);
	}
	return models;
}

function parseDiscoveredModels(payload: unknown, upstream: UpstreamConfig): ExposedModel[] {
	if (!isRecord(payload)) throw new Error("discovery payload is not an object");
	const data = payload.data;
	if (!Array.isArray(data)) throw new Error("discovery payload has no data array");
	const prefix = upstream.models.prefix;
	const models: ExposedModel[] = [];
	const seen = new Set<string>();
	for (const item of data) {
		if (!isRecord(item)) continue;
		const id = typeof item.id === "string" ? item.id.trim() : "";
		if (id.length === 0 || seen.has(id)) continue;
		seen.add(id);
		const spec: RemoteModelSpec = { id };
		const created = item.created;
		if (typeof created === "number" && Number.isInteger(created) && created >= 0) spec.created = created;
		const ownedBy = item.owned_by ?? item.ownedBy;
		if (typeof ownedBy === "string" && ownedBy.length > 0) spec.ownedBy = ownedBy;
		const exposed = toExposedModel(upstream, spec, prefix);
		exposed.input = [...DEFAULT_MODEL_INPUT];
		models.push(exposed);
	}
	return models;
}

class ForwardAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type = "forward" as const;

	private readonly config: UpstreamConfig;
	private readonly fetchImpl: FetchLike;
	private readonly clock: Clock;
	private readonly logger: ForwardLogger;
	private readonly refreshIntervalMs: number;
	private readonly discoveryTimeoutMs: number;
	private readonly egress: UpstreamEgressGate;

	private models: ExposedModel[] = [];
	private state: UpstreamState = "stopped";
	private lastError: string | undefined;
	private checkedAt: string | null = null;
	private lastDiscoveryOkAt: number | null = null;
	private lastDiscoveryError: string | null = null;

	private running = false;
	private started = false;
	private refreshLoopPromise: Promise<void> | null = null;
	private stopPromise: Promise<void> = Promise.resolve();
	private resolveStop: (() => void) | null = null;
	private unsubscribeDrift: (() => void) | null = null;
	private readonly active = new Set<ActiveStream>();

	constructor(config: UpstreamConfig, options: ForwardAdapterOptions = {}) {
		this.config = config;
		this.id = config.id;
		this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.logger = options.logger ?? {};
		this.refreshIntervalMs = options.refreshIntervalMs ?? DEFAULT_MODEL_REFRESH_MS;
		this.discoveryTimeoutMs = options.discoveryTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
		this.egress = createEgressGate(config.egress, undefined, {
			probe: options.egressProbe,
			clock: options.clock,
		});
	}

	async start(): Promise<void> {
		if (this.started) return;
		this.state = "starting";
		this.running = true;
		this.stopPromise = new Promise<void>(resolve => {
			this.resolveStop = resolve;
		});
		this.unsubscribeDrift = this.egress.onDrift(verdict => this.handleDrift(verdict));
		try {
			await this.egress.start();
		} catch {
			// Watcher startup must never take the upstream down; status reports it.
		}
		await this.refreshModels();
		this.started = true;
		this.refreshLoopPromise = this.refreshLoop().finally(() => {
			this.refreshLoopPromise = null;
		});
		this.recomputeState();
	}

	async stop(): Promise<void> {
		this.running = false;
		this.resolveStop?.();
		this.resolveStop = null;
		this.unsubscribeDrift?.();
		this.unsubscribeDrift = null;
		this.abortActive(false);
		const loop = this.refreshLoopPromise;
		if (loop) await loop.catch(() => {});
		try {
			await this.egress.stop();
		} catch {
			// Shutdown is best-effort.
		}
		this.started = false;
		this.state = "stopped";
		this.checkedAt = this.clock.isoNow();
	}

	status(): UpstreamStatus {
		this.recomputeState();
		const status: UpstreamStatus = {
			id: this.id,
			type: this.type,
			state: this.state,
			healthy: this.state === "ready",
			modelCount: this.models.length,
			checkedAt: this.checkedAt,
			egress: this.egress.status(),
		};
		if (this.lastError !== undefined) status.lastError = this.lastError;
		return status;
	}

	/**
	 * Refresh the exposed catalog. Static configs never touch the network and
	 * are always available as a fallback; discover configs fetch the OpenAI
	 * list and keep the last good catalog when the refresh fails.
	 */
	async refreshModels(): Promise<ExposedModel[]> {
		this.checkedAt = this.clock.isoNow();
		if (this.config.models.source === "static") {
			this.models = staticExposedModels(this.config);
			this.recomputeState();
			return this.models;
		}
		try {
			const discovered = await this.discoverModels();
			if (discovered.length > 0 || this.config.wire === "pi-native") {
				this.models = discovered;
				this.lastDiscoveryOkAt = this.clock.now();
				this.lastDiscoveryError = null;
				this.log("info", "model discovery succeeded", { upstream: this.id, models: discovered.length });
			} else {
				this.lastDiscoveryError = "upstream_unreachable";
				this.log("warn", "model discovery returned no models", { upstream: this.id });
			}
		} catch (error) {
			this.lastDiscoveryError = "upstream_unreachable";
			this.log("warn", "model discovery failed; using fallback", {
				upstream: this.id,
				fallbackModels: this.models.length,
				error: error instanceof Error ? error.name : "unknown",
			});
		}
		this.recomputeState();
		return this.models;
	}

	async handle(req: Request, ctx: RequestContext): Promise<Response> {
		const url = new URL(req.url);
		const piNative = this.config.wire === "pi-native";
		const expectedPath = piNative ? PI_NATIVE_STREAM_PATH : CHAT_COMPLETIONS_PATH;
		if (url.pathname !== expectedPath) {
			return jsonResponse(404, "unsupported_route", `only ${expectedPath} is supported`);
		}
		if (req.method !== "POST") {
			return jsonResponse(405, "method_not_allowed", "method must be POST");
		}
		if (ctx.signal.aborted) return jsonResponse(499, "client_aborted", "client closed the request");

		const gateCheck = await this.egress.ensure();
		if (!gateCheck.ok) {
			const reason = gateCheck.reason ?? "egress_probe_failed";
			this.lastError = reason;
			this.checkedAt = this.clock.isoNow();
			this.recomputeState();
			return jsonResponse(503, reason, "request refused by the egress gate", {
				"x-omp-gate-reason": reason,
			});
		}

		let headers: Headers;
		try {
			headers = this.buildUpstreamHeaders(req.headers);
		} catch {
			return jsonResponse(502, "upstream_auth_missing", "upstream credential is not configured");
		}

		let payload: unknown;
		try {
			payload = JSON.parse(await req.text());
		} catch {
			return jsonResponse(400, "invalid_json", "request body must be valid JSON");
		}
		if (!isRecord(payload)) {
			return jsonResponse(400, "invalid_body", "request body must be a JSON object");
		}
		// Route by the server-resolved model: never trust the client's model id.
		if (piNative) {
			payload.modelId = ctx.model.upstreamId;
		} else {
			payload.model = ctx.model.upstreamId;
		}

		const target = joinUpstreamUrl(this.config.baseUrl, `${expectedPath}${url.search}`);
		const entry: ActiveStream = { controller: new AbortController(), drift: false };
		this.active.add(entry);
		const release = () => {
			this.active.delete(entry);
		};
		entry.controller.signal.addEventListener("abort", release, { once: true });

		const startedAt = this.clock.now();
		try {
			const upstream = await this.fetchImpl(target, {
				method: "POST",
				headers,
				body: JSON.stringify(payload),
				signal: anySignal([ctx.signal, entry.controller.signal]),
				// Never replay the injected credential to a redirect target; a
				// 3xx is returned to the client unchanged.
				redirect: "manual",
			});
			this.log("info", "forwarded request", {
				upstream: this.id,
				client: ctx.clientId,
				model: ctx.model.id,
				status: upstream.status,
				durationMs: this.clock.now() - startedAt,
			});
			return this.wrapResponse(upstream, release);
		} catch (error) {
			release();
			if (entry.drift) {
				return jsonResponse(503, "egress_ip_drift", "request aborted by the egress gate", {
					"x-omp-gate-reason": "egress_ip_drift",
				});
			}
			if (ctx.signal.aborted) return jsonResponse(499, "client_aborted", "client closed the request");
			this.lastError = "upstream_unreachable";
			this.checkedAt = this.clock.isoNow();
			this.log("warn", "upstream request failed", {
				upstream: this.id,
				model: ctx.model.id,
				error: error instanceof Error ? error.name : "unknown",
				durationMs: this.clock.now() - startedAt,
			});
			return jsonResponse(502, "upstream_unreachable", "upstream request failed");
		}
	}

	/* --------------------------------------------------------------------- */
	/* Internals                                                              */
	/* --------------------------------------------------------------------- */

	private async discoverModels(): Promise<ExposedModel[]> {
		if (this.config.models.source !== "discover") return staticExposedModels(this.config);
		const discoveryPath = this.config.models.discoveryPath ?? DEFAULT_DISCOVERY_PATH;
		const target = joinUpstreamUrl(this.config.baseUrl, discoveryPath);
		const headers = new Headers({ accept: "application/json" });
		this.applyAuth(headers);
		const timeout = AbortSignal.timeout(this.discoveryTimeoutMs);
		// Discovery carries the upstream credential too; never follow a redirect
		// to a different origin.
		const response = await this.fetchImpl(target, {
			method: "GET",
			headers,
			redirect: "manual",
			signal: timeout,
		});
		if (!response.ok) throw new Error(`discovery HTTP ${response.status}`);
		const payload: unknown = await response.json();
		return this.config.wire === "pi-native"
			? parsePiNativeDiscoveredModels(payload, this.config)
			: parseDiscoveredModels(payload, this.config);
	}

	private buildUpstreamHeaders(incoming: Headers): Headers {
		const headers = new Headers();
		for (const [name, value] of incoming) {
			const lower = name.toLowerCase();
			if (CLIENT_CREDENTIAL_HEADERS.has(lower) || HOP_BY_HOP_HEADERS.has(lower)) continue;
			headers.set(name, value);
		}
		this.applyAuth(headers);
		return headers;
	}

	/** Replace any client credential with the configured upstream one. */
	private applyAuth(headers: Headers): void {
		headers.delete("authorization");
		const auth = this.config.auth;
		if (auth.type === "none") return;
		const token = process.env[auth.tokenEnv];
		if (!token) throw new Error("upstream token env is empty");
		if (auth.type === "bearer") {
			headers.set("authorization", /^bearer\s/i.test(token) ? token : `Bearer ${token}`);
			return;
		}
		headers.delete(auth.header);
		headers.set(auth.header, token);
	}

	private wrapResponse(upstream: Response, release: () => void): Response {
		if (!upstream.body) {
			release();
			return upstream;
		}
		const reader = upstream.body.getReader();
		const stream = new ReadableStream<Uint8Array>({
			async pull(controller) {
				try {
					const { done, value } = await reader.read();
					if (done) {
						release();
						controller.close();
						return;
					}
					controller.enqueue(value);
				} catch (error) {
					release();
					controller.error(error);
				}
			},
			cancel(reason) {
				release();
				return reader.cancel(reason);
			},
		});
		const headers = new Headers(upstream.headers);
		// The body may already be decoded by fetch; stale framing headers would lie.
		headers.delete("content-encoding");
		headers.delete("content-length");
		return new Response(stream, {
			status: upstream.status,
			statusText: upstream.statusText,
			headers,
		});
	}

	private handleDrift(verdict: { ok: boolean; reason?: string }): void {
		this.checkedAt = this.clock.isoNow();
		if (verdict.ok) return;
		this.lastError = verdict.reason ?? "egress_probe_failed";
		// `monitor` only observes; `enforce` tears down live streams on drift.
		if (this.config.egress.policy === "enforce") {
			const aborted = this.active.size;
			this.abortActive(true);
			this.log("warn", "egress drift; aborted active streams", {
				upstream: this.id,
				reason: this.lastError,
				aborted,
			});
		}
		this.recomputeState();
	}

	private abortActive(drift: boolean): void {
		for (const entry of Array.from(this.active)) {
			entry.drift = drift;
			entry.controller.abort();
		}
		this.active.clear();
	}

	private modelsReady(now: number): boolean {
		if (this.config.models.source === "static") return this.models.length > 0;
		const fallbackEntries = this.staticFallbackEntries();
		if (fallbackEntries.length > 0) return true;
		if (this.lastDiscoveryOkAt === null) return false;
		const window = Math.max(this.refreshIntervalMs * 2, 60_000);
		return now - this.lastDiscoveryOkAt <= window;
	}

	/** Defensive: a discover config may still carry static entries at runtime. */
	private staticFallbackEntries(): RemoteModelSpec[] {
		const models = this.config.models as { entries?: RemoteModelSpec[] };
		return Array.isArray(models.entries) ? models.entries : [];
	}

	private refreshLoop(): Promise<void> {
		const interval = this.refreshIntervalMs;
		if (!(interval > 0)) return Promise.resolve();
		return (async () => {
			while (this.running) {
				const stop = this.stopPromise;
				const woke = await Promise.race([this.clock.sleep(interval).then(() => false), stop.then(() => true)]);
				if (woke || !this.running) return;
				try {
					await this.refreshModels();
				} catch {
					// refreshModels is already defensive; keep the loop alive.
				}
			}
		})();
	}

	private recomputeState(): void {
		if (this.state === "stopped") return;
		const now = this.clock.now();
		// A discover config's static fallback mirrors refreshModels' fallback path.
		if (this.models.length === 0 && this.staticFallbackEntries().length > 0) {
			this.models = this.staticFallbackEntries().map(entry =>
				toExposedModel(this.config, entry, this.config.models.prefix),
			);
		}
		const egress = this.egress.status() as EgressGateStatus;
		const enforce = this.config.egress.policy === "enforce";
		const egressOk =
			!enforce || egress.state === "ok" || (egress.state === "probe_failed" && !this.config.egress.failClosed);
		if (enforce && !egressOk) {
			this.state = "degraded";
			this.lastError = egress.state === "drift" ? "egress_ip_drift" : "egress_probe_failed";
			return;
		}
		if (!this.modelsReady(now)) {
			this.state = "degraded";
			this.lastError = this.lastDiscoveryError ?? "upstream_unreachable";
			return;
		}
		this.state = "ready";
		this.lastError = undefined;
	}

	private log(level: "debug" | "info" | "warn" | "error", message: string, fields?: Record<string, unknown>): void {
		this.logger[level]?.(message, fields);
	}
}

/** Build a forward adapter for one normalized upstream config. */
export function createForwardAdapter(config: UpstreamConfig, options: ForwardAdapterOptions = {}): UpstreamAdapter {
	return new ForwardAdapter(config, options);
}
