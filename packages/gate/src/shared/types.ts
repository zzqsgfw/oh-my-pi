/**
 * Stable data model for the OMP gate.
 *
 * Shared by the host tooling (`omp gate ...`), the container proxy, and the
 * host-uk self-check. Pure: no I/O and no Node APIs, so container bundles can
 * import it without pulling host dependencies.
 */

/** Runtime gate mode. The mode lives in gate state, not in config.json. */
export type GateMode = "on" | "dry-run" | "off";

export const GATE_MODES = ["on", "dry-run", "off"] as const;

export function isGateMode(value: unknown): value is GateMode {
	return value === "on" || value === "dry-run" || value === "off";
}

/* ------------------------------------------------------------------------- */
/* config.json schema                                                         */
/* ------------------------------------------------------------------------- */

export interface GateConfig {
	gate: GateSection;
	dns: DnsConfig;
	traces: TracesConfig;
	purity: PurityConfig;
	egress: EgressConfig;
	providers: ProvidersConfig;
	tuning: TuningConfig;
}

export interface GateSection {
	/** Loopback port for the CONNECT proxy and admin API. */
	port: number;
	/** Mode a freshly started gate uses when state has no persisted mode. */
	defaultMode: GateMode;
}

export type DnsProtocol = "udp" | "tcp";

export interface DnsLeakConfig {
	url: string;
	forbidCountries: string[];
	requireCountries: string[];
	requireAnyResolver: boolean;
}

export interface DnsConfig {
	servers: string[];
	candidates: string[][];
	protocol: DnsProtocol;
	timeoutMs: number;
	cacheTtlSec: number;
	leak: DnsLeakConfig;
}

export interface TracesConfig {
	/** Trace host key (chatgpt, claude, cloudflare, ...) to hostname. */
	hosts: Record<string, string>;
	/** Expected `loc`; empty string disables the check. */
	requireLoc: string;
	requireWarpOff: boolean;
	requireGatewayOff: boolean;
	requireApiOpenai: boolean;
}

/** Purity benchmarks the gate knows how to execute. */
export type PurityBenchmarkName = "cdnping" | "ip125" | "risk";

export const PURITY_BENCHMARK_NAMES = ["cdnping", "ip125", "risk"] as const;

/** Sources that return the common PuritySource shape (risk returns RiskSnapshot). */
export type PurityProbeName = "cdnping" | "ip125";

export type PurityFlagName = "proxy" | "vpn" | "tor" | "abuser" | "hosting";

export const PURITY_FLAG_NAMES = ["proxy", "vpn", "tor", "abuser", "hosting"] as const;

export type HostingPolicy = "allow" | "warn" | "block";

export interface PuritySourceConfig {
	url: string;
	timeoutMs: number;
}

export interface PuritySourcesConfig {
	cdnping: PuritySourceConfig;
	ip125: PuritySourceConfig;
	risk: PuritySourceConfig;
}

export interface PurityConfig {
	sources: PuritySourcesConfig;
	/** Sources that must answer successfully before the verdict can pass. */
	requireSources: PurityBenchmarkName[];
	/** Flags that block when true. */
	hardFlags: PurityFlagName[];
	blockSuspicious: boolean;
	maxRisk: number;
	minTrustScore: number;
	classification: {
		denyRegex: string[];
		hosting: HostingPolicy;
	};
	country: {
		/** Compare source country against the trace `loc`. */
		mustMatchTrace: boolean;
		forbid: string[];
	};
	asn: {
		allow: string[];
		deny: string[];
	};
	isp: {
		allow: string[];
		deny: string[];
	};
	signals: {
		deny: string[];
	};
}

export interface EgressConfig {
	/** Trace/ip-echo endpoints used for egress probes. */
	probeUrls: string[];
	/** Allowed egress IPs or CIDR ranges (company Singapore exit). */
	allowed: string[];
	intervalMs: number;
	freshnessMs: number;
	/** Refuse when probes cannot produce a fresh answer past the grace period. */
	failClosed: boolean;
}

export interface ProvidersConfig {
	/** Providers whose traffic must pass the gate. */
	gated: string[];
	/** Provider name to trace host keys its requests must agree with. */
	hosts: Record<string, string[]>;
}

export interface TuningConfig {
	/** Dot paths the tuning skill may change. */
	allowedPaths: string[];
	maxIterations: number;
	minImprovement: number;
}

/**
 * Guardrail paths are immutable during tuning. `config apply` hashes them and
 * rejects a draft that changes any of them. Prefix matching covers subpaths.
 */
export const GUARDRAIL_PATHS = [
	"egress.allowed",
	"purity.hardFlags",
	"purity.maxRisk",
	"purity.minTrustScore",
	"purity.country",
	"dns.leak.forbidCountries",
	"providers.gated",
] as const;

export type GuardrailPath = (typeof GUARDRAIL_PATHS)[number];

export function isGuardrailPath(path: string): boolean {
	return GUARDRAIL_PATHS.some(guardrail => path === guardrail || path.startsWith(`${guardrail}.`));
}

/** Default tunables, matching the design document. */
export const DEFAULT_TUNABLE_PATHS = [
	"dns.servers",
	"dns.candidates",
	"dns.protocol",
	"dns.timeoutMs",
	"dns.cacheTtlSec",
] as const;

export const DEFAULT_TRACE_HOSTS: Readonly<Record<string, string>> = {
	chatgpt: "chatgpt.com",
	claude: "claude.ai",
	cloudflare: "1.1.1.1",
};

/** Providers gated by default; domestic providers stay out. */
export const DEFAULT_GATED_PROVIDERS: readonly string[] = [
	"openai-codex",
	"codex",
	"openai",
	"anthropic",
	"antigravity-cli",
	"uk-relay",
];

export const DEFAULT_PROVIDER_HOSTS: Readonly<Record<string, readonly string[]>> = {
	"openai-codex": ["chatgpt", "cloudflare"],
	codex: ["chatgpt", "cloudflare"],
	openai: ["chatgpt", "cloudflare"],
	anthropic: ["claude", "cloudflare"],
	"antigravity-cli": ["cloudflare"],
	"uk-relay": ["cloudflare"],
};

/** Countries OpenAI/Anthropic block or heavily risk-control (ip.net.coffee list). */
export const RESTRICTED_COUNTRIES: readonly string[] = ["CN", "HK", "MO", "RU", "KP", "IR", "SY", "CU", "BY", "VE"];

/**
 * Default config. Environment-specific values (`dns.servers`,
 * `egress.probeUrls`, `egress.allowed`) are intentionally empty; the config
 * file on each host supplies them.
 */
export function createDefaultGateConfig(): GateConfig {
	return {
		gate: { port: 3128, defaultMode: "dry-run" },
		dns: {
			servers: [],
			candidates: [],
			protocol: "udp",
			timeoutMs: 2500,
			cacheTtlSec: 300,
			leak: {
				url: "https://d.ip.net.coffee",
				forbidCountries: ["CN"],
				requireCountries: ["SG"],
				requireAnyResolver: true,
			},
		},
		traces: {
			hosts: { ...DEFAULT_TRACE_HOSTS },
			requireLoc: "SG",
			requireWarpOff: true,
			requireGatewayOff: true,
			requireApiOpenai: true,
		},
		purity: {
			sources: {
				cdnping: { url: "https://cdnping.org", timeoutMs: 10_000 },
				ip125: { url: "https://ip125.com", timeoutMs: 10_000 },
				risk: { url: "https://ip.net.coffee", timeoutMs: 8_000 },
			},
			requireSources: [...PURITY_BENCHMARK_NAMES],
			hardFlags: ["tor", "proxy", "vpn", "abuser"],
			blockSuspicious: true,
			maxRisk: 50,
			minTrustScore: 0,
			classification: { denyRegex: [], hosting: "warn" },
			country: { mustMatchTrace: true, forbid: [...RESTRICTED_COUNTRIES] },
			asn: { allow: [], deny: [] },
			isp: { allow: [], deny: [] },
			signals: { deny: [] },
		},
		egress: {
			probeUrls: [],
			allowed: [],
			intervalMs: 10_000,
			freshnessMs: 15_000,
			failClosed: true,
		},
		providers: {
			gated: [...DEFAULT_GATED_PROVIDERS],
			hosts: Object.fromEntries(
				Object.entries(DEFAULT_PROVIDER_HOSTS).map(([provider, hosts]) => [provider, [...hosts]]),
			),
		},
		tuning: {
			allowedPaths: [...DEFAULT_TUNABLE_PATHS],
			maxIterations: 6,
			minImprovement: 0,
		},
	};
}

/* ------------------------------------------------------------------------- */
/* Probe snapshots and verdicts                                               */
/* ------------------------------------------------------------------------- */

export interface TraceSnapshot {
	ip: string;
	loc: string;
	colo: string;
	warp: string;
	gateway: string;
	at: string;
}

/** ip.net.coffee `/api/iprisk/<ip>` result. */
export interface RiskSnapshot {
	ip: string;
	countryCode: string;
	asn: number | null;
	isp: string;
	trustScore: number | null;
	isDatacenter: boolean | null;
	isResidential: boolean | null;
	isVpn: boolean | null;
	isProxy: boolean | null;
	isTor: boolean | null;
	isAbuser: boolean | null;
	isCrawler: boolean | null;
	at: string;
}

export interface PurityFlags {
	proxy: boolean | null;
	vpn: boolean | null;
	tor: boolean | null;
	abuser: boolean | null;
	hosting: boolean | null;
}

/** Common shape of cdnping / ip125 responses. */
export interface PuritySource {
	at: string;
	ip: string;
	countryCode: string;
	asn: number | null;
	isp: string;
	classification: string;
	risk: number | null;
	native: string;
	signals: string[];
	flags: PurityFlags;
	suspicious: boolean | null;
}

export interface PuritySnapshot {
	at: string;
	ip: string;
	cdnping: PuritySource | null;
	ip125: PuritySource | null;
	risk: RiskSnapshot | null;
	errors: string[];
}

export interface DnsGeo {
	ip: string;
	countryCode: string;
	isp: string;
}

export interface DnsSnapshot {
	resolvers: string[];
	geo: DnsGeo[];
	hasChinaResolver: boolean;
	ispSet: string[];
	at: string;
}

/** Aggregate produced by `omp gate bench` and by full checks. */
export interface FullCheck {
	at: string;
	traces: Partial<Record<string, TraceSnapshot>>;
	traceErrors: Partial<Record<string, string>>;
	risks: Partial<Record<string, RiskSnapshot>>;
	purity: PuritySnapshot | null;
	dns: DnsSnapshot | null;
	apiOpenai: boolean;
}

export type EgressProbeState = "ok" | "drift" | "probe_failed" | "unknown";

export interface EgressProbeResult {
	ok: boolean;
	ip: string | null;
	url: string | null;
	at: string;
	error: string | null;
}

export interface EgressStatus {
	state: EgressProbeState;
	ip: string | null;
	allowed: boolean;
	url: string | null;
	checkedAt: string | null;
	expiresAt: string | null;
	stale: boolean;
	problems: string[];
}

/* ------------------------------------------------------------------------- */
/* Refusals                                                                   */
/* ------------------------------------------------------------------------- */

/** Values emitted in `X-OMP-Gate-Reason` and persisted in `lastRefusal`. */
export const REFUSAL_REASONS = [
	"egress_ip_drift",
	"egress_probe_failed",
	"egress_not_allowed",
	"egress_stale",
	"purity_hard_flag",
	"purity_suspicious",
	"purity_risk",
	"purity_trust_score",
	"purity_country",
	"purity_source_missing",
	"dns_leak",
	"trace_mismatch",
	"trace_unreachable",
	"api_openai_unreachable",
	"config_invalid",
	"forbidden_target",
] as const;

export type RefusalReason = (typeof REFUSAL_REASONS)[number];

export interface RefusalEvent {
	at: string;
	reason: RefusalReason;
	/** CONNECT authority (host:port) when the refusal came from a tunnel. */
	target: string | null;
	provider: string | null;
	problems: string[];
}

/* ------------------------------------------------------------------------- */
/* Verdicts                                                                   */
/* ------------------------------------------------------------------------- */

export interface EgressVerdict {
	ok: boolean;
	status: EgressStatus;
	reason?: RefusalReason;
}

export interface TraceVerdict {
	ok: boolean;
	problems: string[];
	warnings: string[];
	reason?: RefusalReason;
}

export interface DnsVerdict {
	ok: boolean;
	problems: string[];
	warnings: string[];
	reason?: RefusalReason;
}

export interface PurityEvaluationInput {
	snapshot: PuritySnapshot | null;
	/** Expected country (`trace.loc`) when `country.mustMatchTrace` is set. */
	expectedCountry?: string | null;
}

export interface PurityVerdict {
	ok: boolean;
	problems: string[];
	warnings: string[];
	snapshot: PuritySnapshot | null;
	reason?: RefusalReason;
}

export interface GateVerdict {
	ok: boolean;
	mode: GateMode;
	checkedAt: string;
	fromCache: boolean;
	reason?: RefusalReason;
	problems: string[];
	warnings: string[];
	egress: EgressStatus | null;
	traces: Partial<Record<string, TraceSnapshot>>;
	purity: PuritySnapshot | null;
	dns: DnsSnapshot | null;
	apiOpenai: boolean;
}

/* ------------------------------------------------------------------------- */
/* Persistent state and health                                                */
/* ------------------------------------------------------------------------- */

export const GATE_STATE_VERSION = 1 as const;

export type GateHealthStatus = "ok" | "degraded" | "unhealthy";

export interface GateHealth {
	status: GateHealthStatus;
	healthy: boolean;
	checkedAt: string;
	reasons: string[];
	egress: EgressStatus | null;
}

export type TuningSessionStatus = "active" | "applied" | "expired" | "cancelled";

export interface TuningSessionState {
	id: string;
	status: TuningSessionStatus;
	startedAt: string;
	expiresAt: string;
	draftPath: string;
	iterations: number;
	baseline: FullCheck | null;
	lastAppliedAt: string | null;
}

/** Shape of the gate's `/state` document (and of the persisted state file). */
export interface GateState {
	version: typeof GATE_STATE_VERSION;
	pid: number | null;
	startedAt: string;
	updatedAt: string;
	mode: GateMode;
	configPath: string | null;
	configHash: string;
	health: GateHealth;
	egress: EgressStatus | null;
	lastCheck: FullCheck | null;
	lastVerdict: GateVerdict | null;
	activeTunnels: number;
	lastRefusal: RefusalEvent | null;
	tuning: TuningSessionState | null;
}

export function emptyGateState(mode: GateMode, configHash: string, nowIso: string): GateState {
	return {
		version: GATE_STATE_VERSION,
		pid: null,
		startedAt: nowIso,
		updatedAt: nowIso,
		mode,
		configPath: null,
		configHash,
		health: {
			status: "degraded",
			healthy: false,
			checkedAt: nowIso,
			reasons: ["egress_probe_pending"],
			egress: null,
		},
		egress: null,
		lastCheck: null,
		lastVerdict: null,
		activeTunnels: 0,
		lastRefusal: null,
		tuning: null,
	};
}

/* ------------------------------------------------------------------------- */
/* Injection points                                                           */
/* ------------------------------------------------------------------------- */

/** Minimal clock so watchers, config stores, and tunnels are deterministic in tests. */
export interface Clock {
	now(): number;
	isoNow(): string;
	sleep(ms: number): Promise<void>;
}

export const SYSTEM_CLOCK: Clock = {
	now: () => Date.now(),
	isoNow: () => new Date().toISOString(),
	sleep: (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)),
};

export interface EgressProbeRequest {
	urls: readonly string[];
	timeoutMs: number;
	signal?: AbortSignal;
}

export interface EgressProbe {
	probe(request: EgressProbeRequest): Promise<EgressProbeResult>;
}

export interface IpWatcherOptions {
	config: EgressConfig;
	probe: EgressProbe;
	clock?: Clock;
	/** Overrides `config.allowed`, e.g. the host-uk side checking a different exit. */
	expected?: readonly string[];
	/** Called for every completed check. */
	onVerdict?: (verdict: EgressVerdict) => void;
}

/**
 * Watches the local egress IP.
 *
 * Contract:
 * - `start()` probes once, then polls every `intervalMs`.
 * - `ensure()` is what a new CONNECT calls: fresh cache may be reused, otherwise
 *   it probes; fail-closed behavior is applied here.
 * - `onDrift` listeners fire when the status transitions from ok to not-ok.
 */
export interface IpWatcher {
	start(): Promise<EgressVerdict>;
	stop(): Promise<void>;
	/** Force a probe and update the cache. */
	check(): Promise<EgressVerdict>;
	/** Cached verdict when fresh, otherwise probe. */
	ensure(): Promise<EgressVerdict>;
	/** Cached status without probing. */
	status(): EgressStatus;
	onDrift(listener: (verdict: EgressVerdict) => void | Promise<void>): () => void;
}

/** Evaluates purity snapshots against PurityConfig. The config is bound at construction. */
export interface PurityEvaluator {
	readonly config: PurityConfig;
	evaluate(input: PurityEvaluationInput): PurityVerdict;
}

export interface TunnelTarget {
	host: string;
	port: number;
}

export type TunnelCloseReason = RefusalReason | "shutdown" | "peer_close";

export interface TunnelInfo {
	readonly id: string;
	readonly target: TunnelTarget;
	readonly provider: string | null;
	readonly openedAt: string;
	readonly bytesUp: number;
	readonly bytesDown: number;
}

export interface TunnelHandle {
	readonly info: TunnelInfo;
	close(reason: TunnelCloseReason): void;
}

/**
 * Tracks live CONNECT tunnels so a drift or shutdown can tear them all down.
 * Implementations must be safe to call from the watcher callback.
 */
export interface TunnelRegistry {
	readonly size: number;
	register(tunnel: TunnelHandle): () => void;
	get(id: string): TunnelHandle | null;
	list(): TunnelInfo[];
	closeAll(reason: TunnelCloseReason): number;
}
