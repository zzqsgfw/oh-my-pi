/**
 * Stable service interfaces for the OMP gate.
 *
 * Host code (commands, bench, launcher, admin client) and container code
 * (CONNECT server, mode machine) are written against these contracts so unit
 * tests can swap in fakes and ephemeral ports. No implementations live here.
 */

import type { Duplex } from "node:stream";
import type { GatePaths } from "./paths";
import type {
	Clock,
	DnsSnapshot,
	EgressProbe,
	FullCheck,
	GateConfig,
	GateMode,
	GateState,
	GateVerdict,
	IpWatcher,
	PurityEvaluator,
	TunnelRegistry,
} from "./types";

/* ------------------------------------------------------------------------- */
/* Network injection                                                          */
/* ------------------------------------------------------------------------- */

/** Bound fetch implementation; defaults to globalThis.fetch. */
export type FetchLike = typeof fetch;

export type AddressFamily = 4 | 6;

export interface ResolvedAddress {
	address: string;
	family: AddressFamily;
}

/** DNS used for CONNECT target resolution and private/metadata filtering. */
export interface HostResolver {
	resolve(hostname: string): Promise<ResolvedAddress[]>;
}

export interface ConnectRequest {
	host: string;
	port: number;
	signal?: AbortSignal;
}

/** Opens the upstream TCP stream for a CONNECT tunnel. Resolves after connect. */
export interface Connector {
	connect(request: ConnectRequest): Promise<Duplex>;
}

/** DNS-leak probe; returns null when the check could not run. */
export interface DnsLeakProbe {
	probe(signal?: AbortSignal): Promise<DnsSnapshot | null>;
}

export interface GateLogger {
	debug(message: string, fields?: Record<string, unknown>): void;
	info(message: string, fields?: Record<string, unknown>): void;
	warn(message: string, fields?: Record<string, unknown>): void;
	error(message: string, fields?: Record<string, unknown>): void;
}

/* ------------------------------------------------------------------------- */
/* Container server                                                           */
/* ------------------------------------------------------------------------- */

export interface GateStateStore {
	read(): Promise<GateState | null>;
	write(state: GateState): Promise<void>;
}

export interface GateServerOptions {
	config: GateConfig;
	configHash: string;
	mode: GateMode;
	adminToken: string;
	probe: EgressProbe;
	resolver: HostResolver;
	connector: Connector;
	purity?: PurityEvaluator;
	dnsLeakProbe?: DnsLeakProbe;
	clock?: Clock;
	logger?: GateLogger;
	stateStore?: GateStateStore;
	/** Path for the default file-backed state store when `stateStore` is omitted. */
	statePath?: string;
	/** Pre-built watcher; when omitted the server builds one from probe + config. */
	ipWatcher?: IpWatcher;
	/** Injected for tests that need to observe or pre-populate tunnels. */
	tunnels?: TunnelRegistry;
	/** Reuse window for a successful full check on new CONNECTs. */
	checkCacheMs?: number;
}

export interface GateServer {
	readonly port: number;
	/** Loopback base URL, e.g. `http://127.0.0.1:3128`. */
	readonly url: string;
	readonly tunnels: TunnelRegistry;
	readonly ipWatcher: IpWatcher;
	start(): Promise<void>;
	stop(): Promise<void>;
	getState(): GateState;
	setMode(mode: GateMode): Promise<GateState>;
	checkNow(): Promise<GateVerdict>;
	reloadConfig(config: GateConfig, configHash: string): Promise<GateState>;
}

export const GATE_ADMIN_ROUTES = {
	health: "/healthz",
	state: "/state",
	mode: "/admin/mode",
	check: "/admin/check",
	reload: "/admin/reload",
} as const;

export const GATE_ADMIN_TOKEN_HEADER = "x-omp-gate-token";
export const GATE_REFUSAL_REASON_HEADER = "x-omp-gate-reason";

export interface GateHealthResponse {
	ok: boolean;
	mode: GateMode;
	version: string;
	pid: number | null;
	uptimeMs: number;
}

export interface GateAdminModeRequest {
	mode: GateMode;
}

export interface GateAdminReloadRequest {
	config?: GateConfig;
	configHash?: string;
}

/* ------------------------------------------------------------------------- */
/* Host config store                                                          */
/* ------------------------------------------------------------------------- */

export interface ConfigValidationIssue {
	/** Dot path into the config, or "" for a whole-document error. */
	path: string;
	message: string;
}

export interface ConfigValidationResult {
	ok: boolean;
	issues: ConfigValidationIssue[];
	config: GateConfig | null;
	hash: string | null;
	guardrailHash: string | null;
}

export interface LoadedGateConfig {
	config: GateConfig;
	path: string;
	hash: string;
	guardrailHash: string;
	raw: string;
}

export interface TuningSession {
	id: string;
	/** Bearer token required by `apply` and `update finish`; stored on disk, never in gate state. */
	token: string;
	draftPath: string;
	createdAt: string;
	expiresAt: string;
	/** Guardrail hash captured when the session opened; apply rejects drift. */
	guardrailHash: string;
	/** Mode the `/ip-gate update` finalizer targets. Defaults to `on`. */
	finishMode?: "on" | "dry-run";
}

export interface CreateDraftOptions {
	base?: GateConfig;
	ttlMs?: number;
	/** Mode the update finalizer targets once tuning ends. Defaults to `on`. */
	finishMode?: "on" | "dry-run";
}

/** Result of consuming an update session for its finalizer. */
export interface UpdateSessionInfo {
	session: TuningSession;
	/** True when the token already applied a config; finishing is still allowed. */
	applied: boolean;
}

export interface GateDraft {
	session: TuningSession;
	path: string;
	config: GateConfig;
}

export interface ApplyConfigRequest {
	sessionToken: string;
	draftPath?: string;
	/** In-memory draft; takes precedence over draftPath when both are set. */
	draft?: GateConfig;
	/**
	 * Live gate mode when the caller checked it. Config is read-only outside
	 * `dry-run`, so a non-dry-run mode is rejected by the store itself.
	 */
	mode?: GateMode;
}

export interface ApplyConfigResult {
	applied: boolean;
	configPath: string;
	backupPath: string | null;
	hash: string;
	/** Tunable paths whose values differ from the previous live config. */
	changedPaths: string[];
	issues: ConfigValidationIssue[];
}

export interface ConfigStoreOptions {
	paths: Pick<GatePaths, "configPath" | "draftPath" | "stateDir">;
	clock?: Clock;
	/** Tuning session lifetime. */
	sessionTtlMs?: number;
}

export interface ConfigStore {
	load(): Promise<LoadedGateConfig>;
	/** Write defaults when missing; never overwrite an existing config. */
	ensure(): Promise<LoadedGateConfig>;
	readDraft(path?: string): Promise<GateConfig>;
	validate(candidate: unknown): ConfigValidationResult;
	createDraft(options?: CreateDraftOptions): Promise<GateDraft>;
	apply(request: ApplyConfigRequest): Promise<ApplyConfigResult>;
	/** Consume the token once an update finishes; null when missing, expired, or already finished. */
	consumeUpdateSession(token: string): Promise<UpdateSessionInfo | null>;
	restore(backupPath: string): Promise<LoadedGateConfig>;
	hash(config: GateConfig): string;
	guardrailHash(config: GateConfig): string;
}

/* ------------------------------------------------------------------------- */
/* Host admin client                                                          */
/* ------------------------------------------------------------------------- */

export interface HostClientOptions {
	baseUrl: string;
	token?: string;
	fetch?: FetchLike;
	timeoutMs?: number;
}

export interface HostClient {
	health(): Promise<GateHealthResponse>;
	state(): Promise<GateState>;
	setMode(mode: GateMode): Promise<GateState>;
	check(): Promise<GateVerdict>;
	reload(request?: GateAdminReloadRequest): Promise<GateState>;
}

/* ------------------------------------------------------------------------- */
/* Host bench                                                                 */
/* ------------------------------------------------------------------------- */

export interface BenchOptions {
	config?: GateConfig;
	configPath?: string;
	/** Run against a shadow gate; never touches live forwarding. */
	shadow?: boolean;
	timeoutMs?: number;
}

export interface BenchResult {
	at: string;
	check: FullCheck;
	mode: GateMode | null;
	configHash: string;
	configPath: string | null;
	gateUrl: string | null;
	shadow: boolean;
}

export interface BenchRunner {
	run(options?: BenchOptions): Promise<BenchResult>;
}

/* ------------------------------------------------------------------------- */
/* Docker                                                                     */
/* ------------------------------------------------------------------------- */

export interface DockerPortBinding {
	hostIp: string;
	hostPort: number;
	containerPort: number;
}

export interface DockerMount {
	source: string;
	target: string;
	readOnly?: boolean;
}

export interface DockerRunSpec {
	name: string;
	image: string;
	detach?: boolean;
	ports?: readonly DockerPortBinding[];
	env?: Readonly<Record<string, string>>;
	mounts?: readonly DockerMount[];
	readOnly?: boolean;
	capDrop?: readonly string[];
	noNewPrivileges?: boolean;
	user?: string;
	network?: string;
	labels?: Readonly<Record<string, string>>;
	command?: readonly string[];
	extraArgs?: readonly string[];
}

export interface DockerContainerInfo {
	name: string;
	id: string;
	image: string;
	/** Docker state string: created, running, exited, ... */
	state: string;
	running: boolean;
	createdAt: string | null;
	ports: DockerPortBinding[];
	labels: Record<string, string>;
}

export interface DockerExecResult {
	exitCode: number;
	stdout: string;
	stderr: string;
}

export interface DockerBuildSpec {
	contextDir: string;
	dockerfile: string;
	tag: string;
	args?: Readonly<Record<string, string>>;
}

/** Thin Docker CLI contract so launcher unit tests never need Docker. */
export interface DockerRunner {
	version(): Promise<string>;
	inspect(name: string): Promise<DockerContainerInfo | null>;
	run(spec: DockerRunSpec): Promise<string>;
	start(name: string): Promise<void>;
	stop(name: string, timeoutSec?: number): Promise<void>;
	remove(name: string, options?: { force?: boolean }): Promise<void>;
	logs(name: string, options?: { tail?: number }): Promise<string>;
	exec(name: string, argv: readonly string[], options?: { timeoutMs?: number }): Promise<DockerExecResult>;
	imageExists(image: string): Promise<boolean>;
	build(spec: DockerBuildSpec): Promise<void>;
}
