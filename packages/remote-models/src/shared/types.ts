/**
 * Shared contract for the remote-models package.
 *
 * One model gateway face for remotely deployed models:
 * - `serve`   — remote inference endpoints (vLLM / LiteLLM / llama.cpp / ...)
 * - `forward` — credential-forwarding gateways (auth-gateway / ...)
 *
 * Forward upstreams speak either OpenAI-compatible HTTP (`wire: openai`) or
 * the OMP pi-native protocol (`wire: pi-native`).
 *
 * Pure data types only: no I/O, no environment reads. Config parsing lives in
 * `./config.ts`, model/route helpers in `./models.ts`.
 */

/* ------------------------------------------------------------------------- */
/* Config schema (normalized: defaults applied by parseConfig)                */
/* ------------------------------------------------------------------------- */

export const CONFIG_VERSION = 1 as const;

export type ServerAuthMode = "bearer" | "none" | "mtls+bearer";

export interface TlsConfig {
	certPath: string;
	keyPath: string;
	/** CA bundle that signs client certificates (required for mTLS). */
	clientCaPath?: string;
	/** Require a client certificate during the TLS handshake. */
	requireClientCert?: boolean;
}

export interface AuthClientConfig {
	id: string;
	/** Environment variable that holds this client's bearer token. */
	tokenEnv: string;
	/** Optional exposed-model allow-list; omit to allow every exposed model. */
	allowModels?: string[];
}

export interface ServerAuthConfig {
	mode: ServerAuthMode;
	/** Non-empty iff `mode` is "bearer" or "mtls+bearer". */
	clients: AuthClientConfig[];
}

export interface ServerLimits {
	maxBodyBytes: number;
	maxConcurrentStreams: number;
	requestsPerMinute: number;
	upstreamTimeoutMs: number;
}

export interface ServerSection {
	/** `host:port`, IPv6 hosts in brackets. */
	listen: string;
	tls?: TlsConfig;
	auth: ServerAuthConfig;
	limits: ServerLimits;
}

/**
 * Per-device edge credential for the tools route. Separate from
 * `ServerAuthConfig.clients`: a model token never authenticates the tools
 * bridge, and a tools token never authenticates `/v1/*` or `/v1beta/*`.
 */
export interface ToolsClientConfig {
	id: string;
	/** Environment variable that holds this device's edge tools token. */
	tokenEnv: string;
}

/**
 * Optional tool-bridge ingress (default disabled).
 *
 * When enabled, the edge exposes exactly one WebSocket route (`path`) on the
 * same listener/TLS as the model API, authenticates the device with a tools
 * token, then proxies frames to a loopback tool-broker (`upstreamUrl`),
 * injecting its own broker bridge token (`upstreamTokenEnv`). Client
 * credentials are never forwarded upstream.
 *
 * `path`, `upstreamUrl`, `clients`, and `upstreamTokenEnv` are required when
 * `enabled` is true and may be omitted otherwise.
 */
export interface ToolsConfig {
	enabled: boolean;
	/** Exact WebSocket request path, e.g. "/v1/tools/bridge". */
	path?: string;
	/** Loopback broker bridge URL, e.g. "ws://127.0.0.1:8789/v1/tools/bridge". */
	upstreamUrl?: string;
	/** Edge tools credentials, one per device (distinct from model clients). */
	clients?: ToolsClientConfig[];
	/** Environment variable holding the broker bridge token injected upstream. */
	upstreamTokenEnv?: string;
}

export interface ServerConfig {
	version: typeof CONFIG_VERSION;
	server: ServerSection;
	upstreams: UpstreamConfig[];
	tools: ToolsConfig;
}

/* ------------------------------------------------------------------------- */
/* Upstreams                                                                  */
/* ------------------------------------------------------------------------- */

export type UpstreamType = "serve" | "forward";

/** Upstream wire protocol. Gemini is forward-only; at most one Gemini upstream. */
export type UpstreamWire = "openai" | "gemini" | "pi-native";

export type UpstreamAuthType = "none" | "bearer" | "inject";

export interface UpstreamAuthNone {
	type: "none";
}

export interface UpstreamAuthBearer {
	type: "bearer";
	/** Environment variable holding the upstream bearer token. */
	tokenEnv: string;
}

export interface UpstreamAuthInject {
	type: "inject";
	/** Environment variable holding the header value. */
	tokenEnv: string;
	/** Header name the value is written to. */
	header: string;
}

export type UpstreamAuth = UpstreamAuthNone | UpstreamAuthBearer | UpstreamAuthInject;

export type ModelSource = "static" | "discover";

export type RemoteModelInput = "text" | "image";

export interface RemoteModelCost {
	input?: number;
	output?: number;
	cacheRead?: number;
	cacheWrite?: number;
}

/** One upstream model as written in static config. `id` is upstream-native. */
export interface RemoteModelSpec {
	id: string;
	name?: string;
	ownedBy?: string;
	input?: RemoteModelInput[];
	contextWindow?: number;
	maxTokens?: number;
	cost?: RemoteModelCost;
	/** OpenAI `created` value; defaults to 0. */
	created?: number;
}

export interface StaticModelsConfig {
	source: "static";
	/** Exposed-id prefix; empty string when unset. */
	prefix: string;
	entries: RemoteModelSpec[];
}

export interface DiscoverModelsConfig {
	source: "discover";
	/** Exposed-id prefix; empty string when unset. */
	prefix: string;
	/** Path queried against `baseUrl` for `/v1/models`-style discovery. */
	discoveryPath: string;
}

export type ModelsConfig = StaticModelsConfig | DiscoverModelsConfig;

export interface HealthConfig {
	/** Request path, e.g. "/healthz". */
	path: string;
	intervalMs: number;
	timeoutMs: number;
}

export type EgressPolicy = "enforce" | "monitor" | "off";

export interface UpstreamEgressConfig {
	policy: EgressPolicy;
	/** Refuse requests when a fresh egress verdict is unavailable. */
	failClosed: boolean;
	/** Trace/ip-echo endpoints used to learn the local egress IP. */
	probeUrls: string[];
	/** Allowed egress IPs, CIDRs, or ASNs (gate allow-list syntax). */
	allowed: string[];
	intervalMs: number;
	freshnessMs: number;
}

export type UpstreamLifecycleType = "none" | "ssh" | "volc";

export interface LifecycleConfig {
	type: UpstreamLifecycleType;
}

export interface IngressConfig {
	anthropicMessages: boolean;
}

export interface UpstreamConfig {
	id: string;
	type: UpstreamType;
	/** Wire protocol spoken upstream; defaults to "openai". */
	wire: UpstreamWire;
	/** http(s) origin plus optional path prefix; may already end in `/v1`. */
	baseUrl: string;
	auth: UpstreamAuth;
	models: ModelsConfig;
	health?: HealthConfig;
	/** Always present after parsing; defaults depend on `type`. */
	egress: UpstreamEgressConfig;
	lifecycle: LifecycleConfig;
	ingress: IngressConfig;
}

/* ------------------------------------------------------------------------- */
/* Models exposed to clients                                                  */
/* ------------------------------------------------------------------------- */

/** A model as seen by remote-model clients (prefix applied, upstream resolved). */
export interface ExposedModel {
	/** Prefix-applied model id returned by `/v1/pi/models` and used in requests. */
	id: string;
	/** The upstream's own model id, sent upstream after routing. */
	upstreamId: string;
	/** Owning upstream config id. */
	upstream: string;
	upstreamType: UpstreamType;
	name: string;
	input: RemoteModelInput[];
	contextWindow?: number;
	maxTokens?: number;
	cost?: RemoteModelCost;
	ownedBy: string;
	created: number;
	/** Raw `/v1/pi/models` spec for pi-native upstreams; never contains credentials. */
	piNative?: Record<string, unknown>;
}

/* ------------------------------------------------------------------------- */
/* Runtime contracts                                                          */
/* ------------------------------------------------------------------------- */

export type UpstreamState = "stopped" | "starting" | "ready" | "degraded" | "error";

export interface UpstreamStatus {
	id: string;
	type: UpstreamType;
	state: UpstreamState;
	healthy: boolean;
	/** Number of models this upstream currently exposes. */
	modelCount: number;
	/** ISO timestamp of the last health/model check, or null before start. */
	checkedAt: string | null;
	lastError?: string;
	/** Optional egress snapshot; shape is owned by the egress gate. */
	egress?: unknown;
}

/** Per-request context handed to an upstream adapter. */
export interface RequestContext {
	clientId: string;
	/** Incoming route, e.g. "/v1/chat/completions". */
	route: string;
	model: ExposedModel;
	signal: AbortSignal;
	startedAt: number;
	/** Body size cap for adapters that stream request bodies (server limit). */
	maxBodyBytes?: number;
}

/**
 * Adapter contract. `start()` prepares health/discovery/egress monitoring,
 * `refreshModels()` returns the current prefix-applied catalog, and
 * `handle()` proxies one request upstream (OpenAI-compatible paths).
 */
export interface UpstreamAdapter {
	readonly id: string;
	readonly type: UpstreamType;
	start(): Promise<void>;
	stop(): Promise<void>;
	status(): UpstreamStatus;
	refreshModels(): Promise<ExposedModel[]>;
	handle(req: Request, ctx: RequestContext): Promise<Response>;
}

export type EgressCheck = { ok: boolean; reason?: string };

/**
 * Egress gate contract. `ensure()` is called before upstream traffic:
 * `enforce` policies refuse on `ok: false`; `monitor` policies log and pass.
 */
export interface EgressGate {
	ensure(): Promise<EgressCheck>;
	status(): unknown;
	stop(): Promise<void> | void;
}
