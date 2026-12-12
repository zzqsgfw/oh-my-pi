/**
 * `serve` upstream adapter — remote OpenAI-compatible inference endpoints
 * (vLLM / LiteLLM / llama.cpp / ...).
 *
 * Model catalog
 * - `static`: config entries, prefix applied, no network call.
 * - `discover`: GET `models.discoveryPath` (default `/v1/models`) and prefix
 *   the returned ids. Discovery failures (LiteLLM is known to answer
 *   `/v1/models` with HTTP 500) never crash the adapter; the previous catalog
 *   is kept.
 *
 * Health
 * - no `health` config: the adapter is ready once started.
 * - `health` config: GET `health.path` immediately and then every
 *   `health.intervalMs`, each attempt capped by `health.timeoutMs`. A failed
 *   check sets `status().healthy = false`, state `degraded`, and `lastError`;
 *   cached models stay listable (the server decides what to expose).
 *
 * Handling
 * - only POST `/v1/chat/completions`; the body `model` is rewritten to
 *   `ctx.model.upstreamId`; `baseUrl` may already end in `/v1` (joined via
 *   `joinUpstreamUrl`); bearer/inject credentials come from environment
 *   variables; `auth.type: "none"` strips the client Authorization header;
 *   the upstream response (including SSE) is passed through unbuffered and
 *   aborts propagate in both directions.
 *
 * Egress
 * - `off`: no gate.
 * - `monitor`: the `../egress` gate is consulted, but its verdict never
 *   blocks; denials are logged.
 * - `enforce`: the `../egress` gate is consulted, and a failing verdict
 *   refuses the request with 503.
 * - The gate is typed through the shared `EgressGate` contract
 *   (`ensure` / `status` / `stop`) plus the optional `start()` lifecycle hook
 *   the egress module exposes. If gate construction fails, a stand-in typed as
 *   the shared `EgressGate` reports the gate as unavailable and lets
 *   `failClosed` decide (refuse when true, allow when false).
 *
 * Logs carry metadata only: upstream/client ids, route, status codes, counts
 * and durations. Bodies, headers and credential values are never logged.
 */

import { createEgressGate } from "../../egress";
import { DEFAULT_DISCOVERY_PATH, joinUpstreamUrl, staticExposedModels, toExposedModel } from "../../shared/models";
import type {
	EgressCheck,
	EgressGate,
	ExposedModel,
	RemoteModelSpec,
	RequestContext,
	UpstreamAdapter,
	UpstreamAuth,
	UpstreamConfig,
	UpstreamEgressConfig,
	UpstreamState,
	UpstreamStatus,
} from "../../shared/types";

/** The single route this adapter proxies. */
export const SERVED_ROUTE = "/v1/chat/completions";

/** Discovery is a catalog probe, not a user request; cap it when health has no timeout. */
const DEFAULT_DISCOVERY_TIMEOUT_MS = 10_000;
const DEBUG_LOGS = process.env.OMP_REMOTE_DEBUG === "1";

/** Response headers that must not be copied from the upstream response. */
const DROPPED_RESPONSE_HEADERS: readonly string[] = [
	"content-encoding",
	"content-length",
	"transfer-encoding",
	"connection",
	"keep-alive",
];

/**
 * Client credential carriers are always dropped before the server injects its
 * own upstream auth, so a client key can never be forwarded or override the
 * configured credential.
 */
const CLIENT_CREDENTIAL_HEADERS: readonly string[] = [
	"authorization",
	"proxy-authorization",
	"x-goog-api-key",
	"x-api-key",
	"api-key",
	"anthropic-api-key",
];

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

type LogLevel = "debug" | "info" | "warn" | "error";

/** Metadata-only logger: fields are ids/routes/statuses/durations, never payloads. */
function logMeta(level: LogLevel, event: string, fields: Record<string, unknown>): void {
	if (level === "debug" && !DEBUG_LOGS) return;
	const line = `[remote-models:serve] ${event} ${JSON.stringify(fields)}`;
	switch (level) {
		case "debug":
			console.debug(line);
			break;
		case "info":
			console.info(line);
			break;
		case "warn":
			console.warn(line);
			break;
		case "error":
			console.error(line);
			break;
	}
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/** Error class/type only; fetch messages may embed URLs, so logs use this. */
function errorName(error: unknown): string {
	if (error instanceof Error) return error.name;
	return typeof error;
}

function isAbortError(error: unknown): boolean {
	return (
		typeof error === "object" &&
		error !== null &&
		"name" in error &&
		(error as { name?: unknown }).name === "AbortError"
	);
}

function anySignal(signals: readonly AbortSignal[]): AbortSignal {
	if (typeof AbortSignal.any === "function") return AbortSignal.any([...signals]);
	const controller = new AbortController();
	for (const signal of signals) {
		if (signal.aborted) {
			controller.abort(signal.reason);
			break;
		}
		signal.addEventListener("abort", () => controller.abort(signal.reason), { once: true });
	}
	return controller.signal;
}

async function cancelResponseBody(response: Response): Promise<void> {
	if (response.body === null) return;
	try {
		await response.body.cancel();
	} catch {
		/* body already consumed or closed */
	}
}

/**
 * Health endpoints belong to the upstream origin (or its proxy prefix), not
 * to the OpenAI API prefix: a `baseUrl` ending in `/v1` must not turn
 * `/health` into `/v1/health`. Non-`/v1` path prefixes are kept.
 */
function joinHealthUrl(baseUrl: string, healthPath: string): string {
	const base = new URL(baseUrl);
	const prefix = base.pathname.replace(/\/+$/, "").replace(/\/v1$/, "");
	const path = healthPath.startsWith("/") ? healthPath : `/${healthPath}`;
	return `${base.origin}${prefix}${path}`;
}

type ErrorType = "invalid_request_error" | "upstream_error" | "api_error" | "server_error";

function errorResponse(
	status: number,
	message: string,
	code: string,
	type: ErrorType,
	extraHeaders: Record<string, string> = {},
): Response {
	const headers = new Headers(extraHeaders);
	headers.set("content-type", "application/json; charset=utf-8");
	return new Response(JSON.stringify({ error: { message, type, code } }), { status, headers });
}

/**
 * Apply the upstream auth configuration to outgoing headers.
 * Returns the name of the missing environment variable, or null on success.
 */
function applyUpstreamAuth(headers: Headers, auth: UpstreamAuth): string | null {
	switch (auth.type) {
		case "none":
			headers.delete("authorization");
			return null;
		case "bearer": {
			const token = process.env[auth.tokenEnv];
			if (token === undefined || token.length === 0) return auth.tokenEnv;
			headers.set("authorization", `Bearer ${token}`);
			return null;
		}
		case "inject": {
			const token = process.env[auth.tokenEnv];
			if (token === undefined || token.length === 0) return auth.tokenEnv;
			headers.set(auth.header, token);
			return null;
		}
		default: {
			const unknownAuth: never = auth;
			return `unknown auth type: ${String(unknownAuth)}`;
		}
	}
}

/* ------------------------------------------------------------------------- */
/* Egress                                                                     */
/* ------------------------------------------------------------------------- */

/** Gate contract from `../egress`, narrowed to what this adapter uses. */
interface EgressGateWithStart extends EgressGate {
	start?(): Promise<void>;
}

function isEgressGate(value: unknown): value is EgressGateWithStart {
	if (typeof value !== "object" || value === null) return false;
	const record = value as Record<string, unknown>;
	return typeof record.ensure === "function" && typeof record.status === "function";
}

/**
 * Stand-in used when no real gate could be built. `ensure()` follows
 * `failClosed`: with no fresh verdict, fail closed refuses and fail open lets
 * traffic pass.
 */
class UnavailableEgressGate implements EgressGate {
	constructor(private readonly config: UpstreamEgressConfig) {}

	async ensure(): Promise<EgressCheck> {
		if (this.config.failClosed) return { ok: false, reason: "egress gate unavailable" };
		return { ok: true };
	}

	status(): unknown {
		return { available: false, policy: this.config.policy, failClosed: this.config.failClosed };
	}

	stop(): void {}
}

export interface ServeAdapterOptions {
	/**
	 * Egress gate injection. `undefined` (default) builds the gate from
	 * `../egress`; `null` disables construction and exercises the
	 * unavailable-gate fallback; an `EgressGate` is used as-is. Intended for
	 * the server and for tests.
	 */
	egressGate?: EgressGate | null;
}

async function resolveEgressGate(
	config: UpstreamConfig,
	options: ServeAdapterOptions,
): Promise<EgressGateWithStart | null> {
	const egress = config.egress;
	if (egress.policy === "off") return null;

	let gate: EgressGateWithStart | null = null;
	if (options.egressGate !== undefined) {
		gate = options.egressGate;
	} else {
		try {
			const candidate: unknown = createEgressGate(egress);
			if (isEgressGate(candidate)) gate = candidate;
			else logMeta("warn", "egress_gate_invalid", { upstream: config.id });
		} catch (error) {
			logMeta("warn", "egress_gate_create_failed", { upstream: config.id, error: errorName(error) });
			gate = null;
		}
	}

	if (gate === null) {
		logMeta(egress.policy === "enforce" ? "warn" : "debug", "egress_gate_unavailable", {
			upstream: config.id,
			policy: egress.policy,
			failClosed: egress.failClosed,
		});
		return new UnavailableEgressGate(egress);
	}
	return gate;
}

/* ------------------------------------------------------------------------- */
/* Discovery payload parsing                                                  */
/* ------------------------------------------------------------------------- */

function extractModelEntries(payload: unknown): unknown[] {
	if (Array.isArray(payload)) return payload;
	if (typeof payload === "object" && payload !== null) {
		const data = (payload as Record<string, unknown>).data;
		if (Array.isArray(data)) return data;
	}
	throw new Error("model discovery response has no data array");
}

const MAX_CREATED = 2_147_483_647;

function modelSpecFromDiscovery(entry: unknown): RemoteModelSpec | null {
	if (typeof entry !== "object" || entry === null) return null;
	const record = entry as Record<string, unknown>;
	const id = record.id;
	if (typeof id !== "string" || id.length === 0) return null;
	const spec: RemoteModelSpec = { id };
	const created = record.created;
	if (typeof created === "number" && Number.isInteger(created) && created >= 0 && created <= MAX_CREATED) {
		spec.created = created;
	}
	const ownedBy = record.owned_by ?? record.ownedBy;
	if (typeof ownedBy === "string" && ownedBy.length > 0) spec.ownedBy = ownedBy;
	return spec;
}

/* ------------------------------------------------------------------------- */
/* Adapter                                                                    */
/* ------------------------------------------------------------------------- */

class ServeUpstreamAdapter implements UpstreamAdapter {
	readonly id: string;
	readonly type = "serve" as const;

	private readonly config: UpstreamConfig;
	private readonly options: ServeAdapterOptions;
	private state: UpstreamState = "stopped";
	private healthy = false;
	private cachedModels: ExposedModel[];
	private lastCheckedAt: number | null = null;
	private healthError: string | undefined;
	private discoveryError: string | undefined;
	private healthTimer: ReturnType<typeof setInterval> | null = null;
	private healthInFlight = false;
	private refreshInFlight: Promise<ExposedModel[]> | null = null;
	private refreshGeneration = 0;
	private lifecycle: AbortController | null = null;
	private egressGate: EgressGateWithStart | null = null;

	constructor(config: UpstreamConfig, options: ServeAdapterOptions = {}) {
		if (config.type !== "serve") {
			throw new Error(`createServeAdapter: expected upstream type "serve", got "${config.type}"`);
		}
		this.config = config;
		this.options = options;
		this.id = config.id;
		this.cachedModels = staticExposedModels(config);
	}

	async start(): Promise<void> {
		if (this.state !== "stopped") return;
		this.state = "starting";
		this.lifecycle = new AbortController();
		this.healthy = this.config.health === undefined;
		this.healthError = undefined;
		this.discoveryError = undefined;
		try {
			this.egressGate = await resolveEgressGate(this.config, this.options);
			await this.startEgressGate();
			if (this.config.health !== undefined) await this.runHealthCheck();
			if (this.config.models.source === "static") {
				this.cachedModels = staticExposedModels(this.config);
				this.lastCheckedAt = Date.now();
			} else {
				await this.refreshDiscovered();
			}
			if (this.state === "starting") this.state = this.healthy ? "ready" : "degraded";
			this.startHealthTimer();
		} catch (error) {
			this.healthError = `start failed: ${errorMessage(error)}`;
			if (!this.isStopped()) this.state = "error";
			logMeta("error", "upstream_start_failed", { upstream: this.id, error: errorName(error) });
		}
	}

	async stop(): Promise<void> {
		if (this.healthTimer !== null) {
			clearInterval(this.healthTimer);
			this.healthTimer = null;
		}
		const lifecycle = this.lifecycle;
		this.lifecycle = null;
		lifecycle?.abort();
		const gate = this.egressGate;
		this.egressGate = null;
		if (gate !== null) {
			try {
				await gate.stop();
			} catch (error) {
				logMeta("warn", "egress_gate_stop_failed", { upstream: this.id, error: errorName(error) });
			}
		}
		this.refreshGeneration += 1;
		this.refreshInFlight = null;
		this.state = "stopped";
		this.healthy = false;
	}

	status(): UpstreamStatus {
		const status: UpstreamStatus = {
			id: this.id,
			type: this.type,
			state: this.state,
			healthy: this.healthy,
			modelCount: this.cachedModels.length,
			checkedAt: this.lastCheckedAt === null ? null : new Date(this.lastCheckedAt).toISOString(),
		};
		const lastError = this.healthError ?? this.discoveryError;
		if (lastError !== undefined) status.lastError = lastError;
		if (this.egressGate !== null) {
			try {
				status.egress = this.egressGate.status();
			} catch {
				status.egress = { available: false };
			}
		}
		return status;
	}

	async refreshModels(): Promise<ExposedModel[]> {
		if (this.config.models.source === "static") {
			this.cachedModels = staticExposedModels(this.config);
			this.lastCheckedAt = Date.now();
			return this.cachedModels.slice();
		}
		if (this.state === "stopped" || this.lifecycle === null) return this.cachedModels.slice();
		return this.refreshDiscovered();
	}

	async handle(req: Request, ctx: RequestContext): Promise<Response> {
		const route = ctx.route.split("?", 1)[0] ?? "";
		if (route !== SERVED_ROUTE) {
			return errorResponse(404, `unsupported route: ${route}`, "route_not_supported", "invalid_request_error");
		}
		if (req.method !== "POST") {
			return errorResponse(405, "method not allowed", "method_not_allowed", "invalid_request_error", {
				allow: "POST",
			});
		}
		if (this.state === "stopped") {
			return errorResponse(503, "upstream adapter is stopped", "upstream_stopped", "api_error");
		}

		const egress = await this.checkEgress();
		if (!egress.allowed) {
			return errorResponse(503, "egress policy refused this request", "egress_refused", "api_error");
		}

		let payload: Record<string, unknown>;
		try {
			const parsed: unknown = JSON.parse(await req.text());
			if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
				return errorResponse(400, "request body must be a JSON object", "invalid_json", "invalid_request_error");
			}
			payload = parsed as Record<string, unknown>;
		} catch (error) {
			if (ctx.signal.aborted || isAbortError(error)) {
				return errorResponse(499, "client closed request", "client_closed_request", "invalid_request_error");
			}
			return errorResponse(400, "request body is not valid JSON", "invalid_json", "invalid_request_error");
		}
		payload.model = ctx.model.upstreamId;

		const headers = new Headers(req.headers);
		for (const name of CLIENT_CREDENTIAL_HEADERS) headers.delete(name);
		const missingEnv = applyUpstreamAuth(headers, this.config.auth);
		if (missingEnv !== null) {
			// The env name stays in server-side logs only; the client sees a
			// generic error so deployment details do not leak through responses.
			logMeta("error", "upstream_auth_env_missing", {
				upstream: this.id,
				auth: this.config.auth.type,
				env: missingEnv,
			});
			return errorResponse(
				500,
				"upstream credential unavailable",
				"upstream_auth_missing",
				"server_error",
			);
		}
		headers.delete("host");
		headers.delete("content-length");
		headers.delete("content-encoding");
		headers.delete("transfer-encoding");
		headers.delete("connection");
		headers.set("content-type", "application/json");

		const incoming = new URL(req.url);
		const target = joinUpstreamUrl(this.config.baseUrl, `${SERVED_ROUTE}${incoming.search}`);
		const started = Date.now();
		let upstream: Response;
		try {
			upstream = await fetch(target, {
				method: "POST",
				headers,
				body: JSON.stringify(payload),
				signal: this.combineSignals(req, ctx),
				// Never replay the injected credential to a redirect target; a
				// 3xx is returned to the client unchanged.
				redirect: "manual",
			});
		} catch (error) {
			if (this.lifecycle === null || this.lifecycle.signal.aborted) {
				return errorResponse(503, "upstream adapter is stopped", "upstream_stopped", "api_error");
			}
			if (ctx.signal.aborted || req.signal.aborted || isAbortError(error)) {
				return errorResponse(499, "client closed request", "client_closed_request", "invalid_request_error");
			}
			logMeta("warn", "upstream_request_failed", {
				upstream: this.id,
				route,
				durationMs: Date.now() - started,
				error: errorName(error),
			});
			return errorResponse(502, "upstream request failed", "upstream_unreachable", "upstream_error");
		}

		const responseHeaders = new Headers(upstream.headers);
		for (const name of DROPPED_RESPONSE_HEADERS) responseHeaders.delete(name);
		logMeta("debug", "proxied", {
			upstream: this.id,
			client: ctx.clientId,
			route,
			model: ctx.model.id,
			status: upstream.status,
			durationMs: Date.now() - started,
		});
		return new Response(upstream.body, {
			status: upstream.status,
			statusText: upstream.statusText,
			headers: responseHeaders,
		});
	}

	/* ----------------------------- internals ----------------------------- */

	private isStopped(): boolean {
		return this.state === "stopped" || this.lifecycle === null || this.lifecycle.signal.aborted;
	}

	private refreshState(): void {
		if (this.state !== "ready" && this.state !== "degraded") return;
		this.state = this.healthy ? "ready" : "degraded";
	}

	private scopedSignal(timeoutMs: number): AbortSignal {
		const signals: AbortSignal[] = [AbortSignal.timeout(timeoutMs)];
		if (this.lifecycle !== null) signals.push(this.lifecycle.signal);
		return anySignal(signals);
	}

	private combineSignals(req: Request, ctx: RequestContext): AbortSignal {
		const signals: AbortSignal[] = [ctx.signal, req.signal];
		if (this.lifecycle !== null) signals.push(this.lifecycle.signal);
		return anySignal(signals);
	}

	private upstreamHeaders(): Headers {
		const headers = new Headers();
		headers.set("accept", "application/json");
		applyUpstreamAuth(headers, this.config.auth);
		return headers;
	}

	private async startEgressGate(): Promise<void> {
		const gate = this.egressGate;
		if (gate === null || typeof gate.start !== "function") return;
		try {
			await gate.start();
		} catch (error) {
			logMeta("warn", "egress_gate_start_failed", { upstream: this.id, error: errorName(error) });
		}
	}

	private async checkEgress(): Promise<{ allowed: boolean; reason?: string }> {
		const policy = this.config.egress.policy;
		if (policy === "off") return { allowed: true };

		const gate = this.egressGate;
		const failClosed = this.config.egress.failClosed;
		let verdict: EgressCheck;
		if (gate === null) {
			verdict = { ok: !failClosed, reason: "egress gate unavailable" };
		} else {
			try {
				verdict = await gate.ensure();
			} catch (error) {
				logMeta("warn", "egress_gate_check_failed", { upstream: this.id, error: errorName(error) });
				verdict = { ok: !failClosed, reason: "egress gate unavailable" };
			}
		}

		if (verdict.ok) {
			// The real `../egress` gate reports monitor denials as ok + reason.
			if (policy === "monitor" && verdict.reason !== undefined) {
				logMeta("warn", "egress_monitor_denied", { upstream: this.id, reason: verdict.reason });
			}
			return { allowed: true };
		}
		if (policy === "monitor") {
			logMeta("warn", "egress_monitor_denied", { upstream: this.id, reason: verdict.reason ?? "denied" });
			return { allowed: true };
		}
		logMeta("warn", "egress_enforce_refused", {
			upstream: this.id,
			reason: verdict.reason ?? "denied",
			failClosed,
		});
		return { allowed: false, reason: verdict.reason };
	}

	private startHealthTimer(): void {
		const health = this.config.health;
		if (health === undefined || this.healthTimer !== null) return;
		const timer = setInterval(() => {
			void this.runHealthCheck();
		}, health.intervalMs);
		timer.unref();
		this.healthTimer = timer;
	}

	private async runHealthCheck(): Promise<void> {
		const health = this.config.health;
		if (health === undefined || this.healthInFlight) return;
		if (this.lifecycle === null || this.state === "stopped") return;

		this.healthInFlight = true;
		let ok = false;
		let failure: string | undefined;
		try {
			const response = await fetch(joinHealthUrl(this.config.baseUrl, health.path), {
				method: "GET",
				headers: this.upstreamHeaders(),
				signal: this.scopedSignal(health.timeoutMs),
				// Health probes carry the upstream credential; do not follow 3xx.
				redirect: "manual",
			});
			ok = response.ok;
			if (!ok) failure = `health check returned HTTP ${response.status}`;
			await cancelResponseBody(response);
		} catch (error) {
			if (this.isStopped()) return;
			failure = `health check failed: ${errorMessage(error)}`;
		} finally {
			this.healthInFlight = false;
		}
		if (this.isStopped()) return;

		this.healthy = ok;
		this.healthError = ok ? undefined : failure;
		this.lastCheckedAt = Date.now();
		this.refreshState();
		if (!ok) logMeta("warn", "health_check_failed", { upstream: this.id, path: health.path });
	}

	private refreshDiscovered(): Promise<ExposedModel[]> {
		const pending = this.refreshInFlight;
		if (pending !== null) return pending;
		const models = this.config.models;
		const discoveryPath = models.source === "discover" ? models.discoveryPath || DEFAULT_DISCOVERY_PATH : "";
		const generation = ++this.refreshGeneration;
		const run = this.discoverModels()
			.then(refreshed => {
				if (this.isStopped()) return this.cachedModels.slice();
				this.cachedModels = refreshed;
				this.discoveryError = undefined;
				this.lastCheckedAt = Date.now();
				return this.cachedModels.slice();
			})
			.catch(error => {
				if (!this.isStopped()) {
					this.discoveryError = `model discovery failed: ${errorMessage(error)}`;
					this.lastCheckedAt = Date.now();
					logMeta("warn", "model_discovery_failed", {
						upstream: this.id,
						path: discoveryPath,
						error: errorName(error),
						cached: this.cachedModels.length,
					});
				}
				return this.cachedModels.slice();
			})
			.finally(() => {
				if (this.refreshGeneration === generation) this.refreshInFlight = null;
			});
		this.refreshInFlight = run;
		return run;
	}

	private async discoverModels(): Promise<ExposedModel[]> {
		const models = this.config.models;
		if (models.source !== "discover") return staticExposedModels(this.config);
		const timeoutMs = this.config.health?.timeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
		const discoveryPath = models.discoveryPath || DEFAULT_DISCOVERY_PATH;
		const response = await fetch(joinUpstreamUrl(this.config.baseUrl, discoveryPath), {
			method: "GET",
			headers: this.upstreamHeaders(),
			signal: this.scopedSignal(timeoutMs),
			// Discovery carries the upstream credential; do not follow 3xx.
			redirect: "manual",
		});
		if (!response.ok) {
			await cancelResponseBody(response);
			throw new Error(`model discovery returned HTTP ${response.status}`);
		}
		let payload: unknown;
		try {
			payload = await response.json();
		} catch {
			throw new Error("model discovery returned invalid JSON");
		}
		const entries = extractModelEntries(payload);
		const exposed: ExposedModel[] = [];
		const seen = new Set<string>();
		for (const entry of entries) {
			const spec = modelSpecFromDiscovery(entry);
			if (spec === null || seen.has(spec.id)) continue;
			seen.add(spec.id);
			exposed.push(toExposedModel(this.config, spec, models.prefix));
		}
		return exposed;
	}
}

/**
 * Create the adapter for a `serve` upstream. The config must be normalized
 * (`parseConfig()` output): defaults are applied and secrets are env names.
 *
 * The optional second parameter is an injection point; the registry calls
 * this factory with only the config.
 */
export function createServeAdapter(config: UpstreamConfig, options: ServeAdapterOptions = {}): UpstreamAdapter {
	return new ServeUpstreamAdapter(config, options);
}
