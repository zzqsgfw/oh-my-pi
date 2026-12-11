/**
 * Loopback CONNECT gate server.
 *
 * Modes (docs/custom/omp-gate.md §2):
 *   on       per-connection egress + purity + DNS checks; failure => 403
 *   dry-run  same checks, recorded, but forwarding always proceeds
 *   off      no checks at all (the background egress loop is stopped); the
 *            CONNECT is forwarded as-is
 *
 * A refused CONNECT never opens an upstream socket and never sends a byte to
 * one; the client sees a plain HTTP 403 with `X-OMP-Gate-Reason`, which OMP
 * surfaces as an ordinary provider network error.
 *
 * Config is read-only to the container: this server never writes config files.
 * `/admin/reload` may swap the in-memory config when the host pushes an
 * already-validated one; persistence stays host-side.
 */

import * as http from "node:http";
import type { Duplex } from "node:stream";
import { createHash, timingSafeEqual } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { version as GATE_VERSION } from "../../package.json" with { type: "json" };
import type {
	GateHealthResponse,
	GateServer,
	GateServerOptions,
	GateStateStore,
	HostResolver,
	ResolvedAddress,
} from "../shared/interfaces";
import { GATE_ADMIN_ROUTES, GATE_ADMIN_TOKEN_HEADER } from "../shared/interfaces";
import { createIpWatcher } from "../shared/ip-watch";
import { GateAllowlistStore } from "./allowlist";
import { evaluateDns, evaluatePurity, evaluateTraces } from "../shared/purity";
import { createRefusalEvent, formatTarget } from "../shared/refusal";
import {
	type Clock,
	type EgressProbe,
	type EgressStatus,
	type FullCheck,
	type GateConfig,
	type GateHealth,
	type GateMode,
	type GateState,
	type GateVerdict,
	type IpWatcher,
	type PurityEvaluator,
	type PuritySnapshot,
	type RefusalReason,
	type TunnelRegistry,
	type TunnelTarget,
	SYSTEM_CLOCK,
	emptyGateState,
	isGateMode,
} from "../shared/types";
import { targetProblems, type TargetPolicy } from "./dns";
import { modePolicy, shouldRefuse } from "./modes";
import { ContainerTunnelRegistry } from "./tunnel";

/** Container-only extension: purity snapshots are collected outside this module. */
export interface PuritySnapshotProvider {
	probe(signal?: AbortSignal): Promise<PuritySnapshot | null>;
}

/** Container-only extension: full purity/trace/DNS/API collection (shared collector). */
export interface FullCheckProvider {
	run(signal?: AbortSignal): Promise<FullCheck>;
}

/** Container-only options on top of the shared server contract. */
export interface ContainerGateServerOptions extends GateServerOptions {
	/** Domain/port allow rules for CONNECT targets. Defaults to ports 80/443. */
	targetPolicy?: TargetPolicy;
	/** Purity snapshot source; without it the purity evaluator cannot run. */
	purityProbe?: PuritySnapshotProvider;
	/** Full check collector; takes precedence over purityProbe/dnsLeakProbe. */
	fullCheck?: FullCheckProvider;
	/** Upstream TCP connect timeout. */
	connectTimeoutMs?: number;
	/** Test/embedding override for the health version string. */
	version?: string;
	/** Bind address; always loopback by default and intentionally not public. */
	listenHost?: string;
	/** Config file path reported in `/state`; never written by the container. */
	configPath?: string;
	/** Listen port override; 0 binds an ephemeral port (shadow benches). */
	port?: number;
	/** Rebuild the CONNECT resolver on `/admin/reload`. */
	resolverFactory?: (config: GateConfig) => HostResolver;
	/** Rebuild the egress IP probe on `/admin/reload` (config-bound DNS). */
	probeFactory?: (config: GateConfig) => EgressProbe;
	/** Rebuild the purity evaluator on `/admin/reload`. */
	purityFactory?: (config: GateConfig) => PurityEvaluator | null;
	/** Rebuild the full-check collector on `/admin/reload`. */
	fullCheckFactory?: (config: GateConfig) => FullCheckProvider | null;
	/** Trusted-provider allowlist file; read live, skipped checks only. */
	allowlistPath?: string;
}

export interface FileGateStateStoreOptions {
	path: string;
}

/** Minimal atomic file-backed state store (state dir may be a writable mount). */
export class FileGateStateStore implements GateStateStore {
	readonly filePath: string;

	constructor(options: FileGateStateStoreOptions) {
		this.filePath = options.path;
	}

	async read(): Promise<GateState | null> {
		try {
			const raw = await fs.readFile(this.filePath, "utf8");
			return JSON.parse(raw) as GateState;
		} catch {
			return null;
		}
	}

	async write(state: GateState): Promise<void> {
		await fs.mkdir(path.dirname(this.filePath), { recursive: true });
		const temp = `${this.filePath}.${process.pid}.tmp`;
		await fs.writeFile(temp, `${JSON.stringify(state, null, 2)}\n`, "utf8");
		await fs.rename(temp, this.filePath);
	}
}

const CONNECT_OK = "HTTP/1.1 200 Connection Established\r\n\r\n";
const MAX_ADMIN_BODY_BYTES = 1024 * 1024;
const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;

/** Whether `on` needs a real DNS-leak snapshot to claim the DNS check passed. */
function dnsCheckRequired(config: GateConfig): boolean {
	return config.dns.leak.requireAnyResolver || config.dns.leak.requireCountries.length > 0;
}

function tokensMatch(provided: string, expected: string): boolean {
	if (expected.length === 0) return false;
	const left = createHash("sha256").update(provided).digest();
	const right = createHash("sha256").update(expected).digest();
	return timingSafeEqual(left, right);
}

function cloneState(state: GateState): GateState {
	return structuredClone(state);
}

/**
 * Every gate refusal is a plain 403 with the reason header. The task and the
 * design pin `X-OMP-Gate-Reason` on 403s (drift is the canonical case); OMP
 * surfaces it as an ordinary provider network error and ends the turn.
 */
function refusalResponse(reason: RefusalReason): string {
	return [
		"HTTP/1.1 403 Forbidden",
		`X-OMP-Gate-Reason: ${reason}`,
		"Content-Length: 0",
		"Connection: close",
		"",
		"",
	].join("\r\n");
}

function parseAuthority(authority: string): TunnelTarget | null {
	if (!authority) return null;
	let host: string;
	let portText: string;
	if (authority.startsWith("[")) {
		const end = authority.indexOf("]");
		if (end < 0) return null;
		host = authority.slice(1, end);
		const rest = authority.slice(end + 1);
		if (!rest.startsWith(":")) return null;
		portText = rest.slice(1);
	} else {
		const index = authority.lastIndexOf(":");
		if (index <= 0) return null;
		host = authority.slice(0, index);
		portText = authority.slice(index + 1);
	}
	if (!/^\d{1,5}$/.test(portText)) return null;
	const port = Number.parseInt(portText, 10);
	if (port <= 0 || port > 65535) return null;
	if (host.length === 0 || host.length > 253) return null;
	if (/[\s/\\@#"']/.test(host)) return null;
	return { host, port };
}

function readBody(req: http.IncomingMessage): Promise<string> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		let total = 0;
		req.on("data", chunk => {
			const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
			total += buffer.length;
			if (total > MAX_ADMIN_BODY_BYTES) {
				reject(new Error("request body too large"));
				req.destroy();
				return;
			}
			chunks.push(buffer);
		});
		req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
		req.on("error", reject);
	});
}

function sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
	const payload = `${JSON.stringify(body)}\n`;
	res.writeHead(statusCode, {
		"content-type": "application/json; charset=utf-8",
		"content-length": Buffer.byteLength(payload),
		"cache-control": "no-store",
	});
	res.end(payload);
}

export class ContainerGateServer implements GateServer {
	private readonly options: ContainerGateServerOptions;
	private readonly clock: Clock;
	private readonly log: NonNullable<GateServerOptions["logger"]>;
	private readonly adminToken: string;
	private readonly targetPolicy: TargetPolicy;
	private readonly connectTimeoutMs: number;
	private readonly version: string;
	private readonly listenHost: string;
	private readonly stateStore: GateStateStore | null;
	private readonly tunnelsImpl: ContainerTunnelRegistry;
	private readonly ownsWatcher: boolean;

	private config: GateConfig;
	private configHash: string;
	private resolver: HostResolver;
	private watcher: IpWatcher;
	/** Whether the background egress loop has been started (never in `off`). */
	private watcherRunning = false;
	private purity: PurityEvaluator | null;
	private purityProbe: PuritySnapshotProvider | null;
	private dnsLeakProbe: NonNullable<GateServerOptions["dnsLeakProbe"]> | null;
	private fullCheck: FullCheckProvider | null;

	private server: http.Server | null = null;
	private boundPort = 0;
	private startedAtMs = 0;
	private started = false;
	private clientSockets = new Set<Duplex>();
	private persisted: Promise<void> = Promise.resolve();

	private state: GateState;
	private lastVerdict: GateVerdict | null = null;
	private lastVerdictAtMs = 0;
	private checkCacheMs: number;
	private readonly allowlist: GateAllowlistStore;

	constructor(options: ContainerGateServerOptions) {
		if (!options.adminToken) throw new Error("adminToken is required");
		this.options = options;
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.log = options.logger ?? {
			debug: () => {},
			info: () => {},
			warn: () => {},
			error: () => {},
		};
		this.adminToken = options.adminToken;
		this.targetPolicy = {
			allowedPorts: options.targetPolicy?.allowedPorts ?? [80, 443],
			allowedDomains: options.targetPolicy?.allowedDomains,
			deniedDomains: options.targetPolicy?.deniedDomains,
		};
		this.connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
		this.version = options.version ?? GATE_VERSION;
		this.listenHost = options.listenHost ?? "127.0.0.1";
		this.stateStore =
			options.stateStore ?? (options.statePath ? new FileGateStateStore({ path: options.statePath }) : null);
		this.tunnelsImpl = (options.tunnels as ContainerTunnelRegistry | undefined) ?? new ContainerTunnelRegistry();
		this.config = options.config;
		this.configHash = options.configHash;
		this.resolver = options.resolver;
		this.purity = options.purity ?? null;
		this.purityProbe = options.purityProbe ?? null;
		this.dnsLeakProbe = options.dnsLeakProbe ?? null;
		this.fullCheck = options.fullCheck ?? null;
		this.checkCacheMs = Math.max(0, options.checkCacheMs ?? options.config.egress.freshnessMs);
		this.allowlist = new GateAllowlistStore(options.allowlistPath, (message, fields) =>
			this.log.warn(message, fields),
		);
		this.ownsWatcher = !options.ipWatcher;
		this.watcher = options.ipWatcher ?? this.createWatcher();
		this.state = emptyGateState(options.mode, options.configHash, this.clock.isoNow());
		this.state.configPath = options.configPath ?? null;
	}

	get port(): number {
		return this.boundPort;
	}

	get url(): string {
		return `http://${this.listenHost}:${this.boundPort}`;
	}

	get tunnels(): TunnelRegistry {
		return this.tunnelsImpl;
	}

	get ipWatcher(): IpWatcher {
		return this.watcher;
	}

	/* --------------------------------------------------------------------- */
	/* Lifecycle                                                              */
	/* --------------------------------------------------------------------- */

	async start(): Promise<void> {
		if (this.started) return;
		this.started = true;
		this.startedAtMs = this.clock.now();
		const persisted = this.stateStore ? await this.stateStore.read() : null;
		const nowIso = this.clock.isoNow();
		// The startup mode is authoritative (GateServerOptions.mode); only the
		// tuning session is carried over from a previous process.
		this.state = emptyGateState(this.options.mode, this.configHash, nowIso);
		this.state.configPath = this.options.configPath ?? null;
		this.state.startedAt = nowIso;
		if (persisted && persisted.tuning) this.state.tuning = persisted.tuning;
		this.state.pid = process.pid;

		const server = http.createServer((req, res) => {
			this.handleAdmin(req, res).catch(error => {
				this.log.warn("admin request failed", { error: String(error) });
				try {
					sendJson(res, 500, { ok: false, error: "internal error" });
				} catch {
					// response already sent
				}
			});
		});
		server.on("connect", (req, clientSocket, head) => {
			void this.handleConnect(req, clientSocket, head).catch(error => {
				// A refused CONNECT must surface as a plain provider error, never an
				// unhandled rejection.
				this.log.warn("CONNECT handler failed", { error: String(error) });
				if (!clientSocket.destroyed) clientSocket.destroy();
			});
		});
		server.on("connection", socket => {
			this.clientSockets.add(socket);
			socket.on("close", () => this.clientSockets.delete(socket));
		});
		server.on("clientError", (_error, socket) => {
			if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
			socket.destroy();
		});

		await new Promise<void>((resolve, reject) => {
			const onError = (error: Error) => {
				server.off("listening", onListening);
				reject(error);
			};
			const onListening = () => {
				server.off("error", onError);
				resolve();
			};
			server.once("error", onError);
			server.once("listening", onListening);
			server.listen(this.options.port ?? this.options.config.gate.port, this.listenHost);
		});
		const address = server.address();
		this.boundPort =
			address && typeof address === "object" ? address.port : (this.options.port ?? this.options.config.gate.port);
		this.server = server;

		this.wireDrift();
		// `off` is pure forwarding: no background probing and no egress state to
		// advance until the mode is switched (design §2/§6).
		if (this.state.mode !== "off") await this.startWatcher();
		this.recomputeHealth();
		this.state.updatedAt = this.clock.isoNow();
		await this.persist();
		this.log.info("gate listening", { url: this.url, mode: this.state.mode });
	}

	async stop(): Promise<void> {
		if (!this.started) return;
		this.started = false;
		await this.stopWatcher();
		this.tunnelsImpl.closeAll("shutdown");
		for (const socket of this.clientSockets) socket.destroy();
		this.clientSockets.clear();
		const server = this.server;
		this.server = null;
		if (server) {
			await new Promise<void>(resolve => {
				server.close(() => resolve());
			});
		}
		this.state.pid = null;
		this.state.updatedAt = this.clock.isoNow();
		await this.persist();
	}

	/**
	 * Start the background egress watcher. `off` never runs it, and an explicit
	 * `check()`/`checkNow()` works without it.
	 */
	private async startWatcher(): Promise<void> {
		if (this.watcherRunning) return;
		this.watcherRunning = true;
		const verdict = await this.watcher.start().catch(error => {
			this.log.warn("initial egress probe failed", { error: String(error) });
			return null;
		});
		if (verdict) this.onWatcherVerdict(verdict);
	}

	/** Stop the background loop; the watcher stays usable for one-shot checks. */
	private async stopWatcher(): Promise<void> {
		this.watcherRunning = false;
		await this.watcher.stop().catch(() => undefined);
	}

	/* --------------------------------------------------------------------- */
	/* State / mode                                                           */
	/* --------------------------------------------------------------------- */

	getState(): GateState {
		const snapshot = cloneState(this.state);
		snapshot.activeTunnels = this.tunnelsImpl.size;
		return snapshot;
	}

	async setMode(mode: GateMode): Promise<GateState> {
		if (!isGateMode(mode)) throw new Error(`invalid gate mode: ${String(mode)}`);
		this.state.mode = mode;
		// `off` runs no background checks; switching back starts the same watcher
		// instance, so its drift listeners stay wired.
		if (mode === "off") await this.stopWatcher();
		else await this.startWatcher();
		this.state.updatedAt = this.clock.isoNow();
		this.recomputeHealth();
		this.log.info("gate mode changed", { mode });
		await this.persist();
		return this.getState();
	}

	async reloadConfig(config: GateConfig, configHash: string): Promise<GateState> {
		this.config = config;
		this.configHash = configHash;
		this.checkCacheMs = Math.max(0, this.options.checkCacheMs ?? config.egress.freshnessMs);
		// Adapters are config-bound (DNS servers, timeouts, source URLs); a reload
		// must rebuild them or the new config only affects the mode machine.
		if (this.options.resolverFactory) this.resolver = this.options.resolverFactory(config);
		if (this.options.purityFactory) this.purity = this.options.purityFactory(config);
		if (this.options.fullCheckFactory) this.fullCheck = this.options.fullCheckFactory(config);
		// Cached check results belong to the old config.
		this.lastVerdict = null;
		this.lastVerdictAtMs = 0;
		this.state.lastVerdict = null;
		this.state.lastCheck = null;
		if (this.ownsWatcher) {
			await this.stopWatcher();
			this.watcher = this.createWatcher();
			this.wireDrift();
			// Rebuild the watcher even in `off`, but keep the loop stopped there.
			if (this.state.mode !== "off") await this.startWatcher();
		}
		this.state.configHash = configHash;
		this.state.updatedAt = this.clock.isoNow();
		this.recomputeHealth();
		this.log.info("gate config reloaded", { configHash });
		await this.persist();
		return this.getState();
	}

	async checkNow(): Promise<GateVerdict> {
		return this.evaluate(true);
	}

	/* --------------------------------------------------------------------- */
	/* Checks                                                                 */
	/* --------------------------------------------------------------------- */

	private createWatcher(): IpWatcher {
		return createIpWatcher({
			config: this.config.egress,
			probe: this.options.probeFactory?.(this.config) ?? this.options.probe,
			clock: this.clock,
			onVerdict: verdict => {
				this.onWatcherVerdict(verdict);
			},
		});
	}

	private wireDrift(): void {
		this.watcher.onDrift(async verdict => {
			if (this.state.mode === "off") return;
			// A cached passing verdict must not survive an observed drift.
			this.lastVerdict = null;
			this.lastVerdictAtMs = 0;
			// Trusted providers are exempt from drift teardown. Their streams must
			// not be reset when the company egress flaps; only non-allowlisted
			// tunnels are closed. New allowlisted CONNECTs are already handled at
			// the entry check.
			const live = this.tunnelsImpl.list();
			const keep = new Set<string>();
			for (const info of live) {
				if (await this.allowlist.isAllowed(info.target.host)) keep.add(info.id);
			}
			const closed = this.tunnelsImpl.closeWhere("egress_ip_drift", info => keep.has(info.id));
			this.log.warn("egress drift detected", {
				ip: verdict.status.ip,
				tunnelsClosed: closed,
				tunnelsKept: keep.size,
				problems: verdict.status.problems,
			});
			this.onWatcherVerdict(verdict);
		});
	}

	private onWatcherVerdict(verdict: { ok: boolean; status: EgressStatus }): void {
		if (!verdict.ok) {
			// The watcher is authoritative for egress; never reuse an older passing
			// full-check verdict once the current probe fails.
			this.lastVerdict = null;
			this.lastVerdictAtMs = 0;
		}
		this.state.egress = verdict.status;
		this.state.updatedAt = this.clock.isoNow();
		this.recomputeHealth();
		void this.persist();
	}

	private recomputeHealth(): void {
		const nowIso = this.clock.isoNow();
		const egress = this.state.egress;
		const reasons: string[] = [];
		let status: GateHealth["status"] = "degraded";
		let healthy = false;
		if (this.state.mode === "off") {
			// `off` is a user mode: the gate must never keep OMP from starting.
			healthy = true;
			status = "ok";
		} else if (!egress) {
			reasons.push("egress_probe_pending");
		} else if (!egress.allowed) {
			reasons.push(...(egress.problems.length > 0 ? egress.problems : ["egress_probe_pending"]));
			if (egress.state === "probe_failed" && !this.config.egress.failClosed) {
				// `failClosed: false` explicitly tolerates an unknown egress.
				healthy = true;
				status = "degraded";
			} else {
				status = "unhealthy";
			}
		} else if (egress.state !== "ok") {
			reasons.push(...egress.problems);
			status = "degraded";
		} else {
			healthy = true;
			status = "ok";
		}
		if (this.lastVerdict && !this.lastVerdict.ok && this.state.mode !== "off") {
			// Purity/DNS/trace problems degrade the reported status but do not
			// declare the gate process unhealthy: the gate itself refuses traffic
			// in `on` and only records in dry-run, and a launcher restart must not
			// kill live tunnels because a benchmark score is low.
			reasons.push(...this.lastVerdict.problems);
			if (healthy && status === "ok") status = "degraded";
		}
		this.state.health = {
			status,
			healthy,
			checkedAt: nowIso,
			reasons: [...new Set(reasons)],
			egress,
		};
	}

	private async evaluate(forceEgress: boolean): Promise<GateVerdict> {
		const egressVerdict = forceEgress ? await this.watcher.check() : await this.watcher.ensure();
		const problems = [...egressVerdict.status.problems];
		const warnings: string[] = [];
		let ok = egressVerdict.ok;
		let reason: RefusalReason | undefined = egressVerdict.reason;

		let puritySnapshot: PuritySnapshot | null = null;
		let dnsSnapshot: GateVerdict["dns"] = null;
		let traces: GateVerdict["traces"] = {};
		let apiOpenai = false;
		let collected: FullCheck | null = null;

		if (this.fullCheck) {
			try {
				collected = await this.fullCheck.run();
				puritySnapshot = collected.purity;
				dnsSnapshot = collected.dns;
				traces = collected.traces;
				apiOpenai = collected.apiOpenai;
				const expectedCountry = Object.values(collected.traces).find(trace => trace?.loc)?.loc ?? null;

				const purityVerdict = this.purity
					? this.purity.evaluate({ snapshot: puritySnapshot, expectedCountry })
					: evaluatePurity(this.config.purity, { snapshot: puritySnapshot, expectedCountry });
				problems.push(...purityVerdict.problems);
				warnings.push(...purityVerdict.warnings);
				if (!purityVerdict.ok) {
					ok = false;
					reason ??= purityVerdict.reason ?? "purity_suspicious";
				}

				const traceVerdict = evaluateTraces(this.config.traces, {
					traces: collected.traces,
					traceErrors: collected.traceErrors,
					apiOpenai: collected.apiOpenai,
				});
				problems.push(...traceVerdict.problems);
				warnings.push(...traceVerdict.warnings);
				if (!traceVerdict.ok) {
					ok = false;
					reason ??= traceVerdict.reason ?? "trace_mismatch";
				}

				const dnsVerdict = evaluateDns(this.config.dns, collected.dns);
				problems.push(...dnsVerdict.problems);
				warnings.push(...dnsVerdict.warnings);
				if (!dnsVerdict.ok) {
					ok = false;
					reason ??= dnsVerdict.reason ?? "dns_leak";
				}
				if (collected.dns === null && this.state.mode === "on" && dnsCheckRequired(this.config)) {
					// "The leak check did not run" is not evidence that DNS is clean.
					ok = false;
					reason ??= "dns_leak";
					problems.push("DNS leak check did not run");
				}
			} catch (error) {
				const message = `full check failed: ${error instanceof Error ? error.message : String(error)}`;
				if (this.state.mode === "on") {
					// `on` must not forward when the checks could not run.
					ok = false;
					reason ??= "config_invalid";
					problems.push(message);
				} else {
					warnings.push(message);
				}
			}
		} else {
			if (this.purity && this.purityProbe) {
				try {
					puritySnapshot = await this.purityProbe.probe();
				} catch (error) {
					warnings.push(`purity probe failed: ${error instanceof Error ? error.message : String(error)}`);
				}
				if (puritySnapshot) {
					const purityVerdict = this.purity.evaluate({ snapshot: puritySnapshot, expectedCountry: null });
					problems.push(...purityVerdict.problems);
					warnings.push(...purityVerdict.warnings);
					if (!purityVerdict.ok) {
						ok = false;
						reason ??= purityVerdict.reason ?? "purity_suspicious";
					}
				} else {
					warnings.push("purity snapshot unavailable");
				}
			} else if (this.purity) {
				warnings.push("purity evaluator has no snapshot provider");
			}

			if (this.dnsLeakProbe) {
				try {
					dnsSnapshot = await this.dnsLeakProbe.probe();
				} catch (error) {
					warnings.push(`DNS leak probe failed: ${error instanceof Error ? error.message : String(error)}`);
				}
				const dnsVerdict = evaluateDns(this.config.dns, dnsSnapshot);
				problems.push(...dnsVerdict.problems);
				warnings.push(...dnsVerdict.warnings);
				if (!dnsVerdict.ok) {
					ok = false;
					reason ??= dnsVerdict.reason ?? "dns_leak";
				}
				if (dnsSnapshot === null && this.state.mode === "on" && dnsCheckRequired(this.config)) {
					ok = false;
					reason ??= "dns_leak";
					problems.push("DNS leak check did not run");
				}
			}
		}

		const checkedAt = collected?.at ?? this.clock.isoNow();
		const verdict: GateVerdict = {
			ok,
			mode: this.state.mode,
			checkedAt,
			fromCache: false,
			reason: ok ? undefined : (reason ?? "egress_not_allowed"),
			problems: [...new Set(problems)],
			warnings: [...new Set(warnings)],
			egress: egressVerdict.status,
			traces,
			purity: puritySnapshot,
			dns: dnsSnapshot,
			apiOpenai,
		};
		this.lastVerdict = verdict;
		this.lastVerdictAtMs = this.clock.now();
		this.state.lastVerdict = verdict;
		this.state.egress = egressVerdict.status;
		this.state.lastCheck = collected ?? {
			at: checkedAt,
			traces,
			traceErrors: {},
			risks: {},
			purity: puritySnapshot,
			dns: dnsSnapshot,
			apiOpenai,
		};
		this.state.updatedAt = checkedAt;
		this.recomputeHealth();
		void this.persist();
		return verdict;
	}

	private cachedVerdict(): GateVerdict | null {
		if (!this.lastVerdict) return null;
		// Verdicts are evaluated under a mode (`on` refuses on failures that
		// `dry-run` merely records), so a mode switch must re-check.
		if (this.lastVerdict.mode !== this.state.mode) return null;
		if (this.checkCacheMs <= 0) return null;
		if (this.clock.now() - this.lastVerdictAtMs > this.checkCacheMs) return null;
		// The watcher is authoritative for egress: a background probe may have
		// observed drift after this verdict was cached. Never let the check cache
		// outlive a failed/stale egress status.
		const egress = this.watcher.status();
		if (egress.state !== "ok" || egress.stale) return null;
		return { ...structuredClone(this.lastVerdict), fromCache: true, mode: this.state.mode };
	}

	private async currentVerdict(): Promise<GateVerdict> {
		return this.cachedVerdict() ?? this.evaluate(false);
	}

	/* --------------------------------------------------------------------- */
	/* CONNECT                                                                */
	/* --------------------------------------------------------------------- */

	private async handleConnect(req: http.IncomingMessage, client: Duplex, head: Buffer): Promise<void> {
		client.on("error", () => client.destroy());
		const target = parseAuthority(req.url ?? "");
		if (!target) {
			client.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
			return;
		}
		const provider = typeof req.headers["x-omp-provider"] === "string" ? req.headers["x-omp-provider"] : null;
		client.pause();

		let clientClosed = false;
		const onClientClose = () => {
			clientClosed = true;
		};
		client.once("close", onClientClose);
		const cleanupClient = () => client.off("close", onClientClose);

		// Entry decision: allowlisted targets bypass every gate check, including
		// target policy and the gate resolver. This is deliberate: the allowlist
		// is the user's trusted-provider guardrail, and these streams must also
		// survive egress drift (see wireDrift below).
		if (await this.allowlist.isAllowed(target.host)) {
			cleanupClient();
			if (clientClosed || client.destroyed) return;
			this.log.info("allowlisted target; bypassing gate checks", {
				target: formatTarget(target.host, target.port),
			});
			await this.openTunnel(target, provider, client, head, clientClosed || client.destroyed);
			return;
		}

		try {
			const mode = this.state.mode;
			if (mode === "off") {
				await this.openTunnel(target, provider, client, head, clientClosed);
				return;
			}

			// Target policy runs before DNS; resolution runs before any upstream socket.
			const precheck = targetProblems(target, null, this.targetPolicy);
			if (!precheck.ok) {
				this.refuse(client, target, provider, "forbidden_target", precheck.problems);
				return;
			}

			let addresses: ResolvedAddress[] | undefined;
			try {
				addresses = await this.resolver.resolve(target.host);
			} catch (error) {
				if (mode !== "dry-run") {
					this.refuse(client, target, provider, "forbidden_target", [
						`DNS resolution failed for ${target.host}: ${error instanceof Error ? error.message : String(error)}`,
					]);
					return;
				}
				// dry-run never refuses: record the failure and let the system
				// resolver carry the connection (design §11.2).
				this.log.warn("DNS resolution failed; dry-run forwards via the system resolver", {
					target: `${target.host}:${target.port}`,
					error: error instanceof Error ? error.message : String(error),
				});
			}
			if (clientClosed) return;
			if (addresses) {
				const targetCheck = targetProblems(target, addresses, this.targetPolicy);
				if (!targetCheck.ok) {
					this.refuse(client, target, provider, "forbidden_target", targetCheck.problems);
					return;
				}
			}

			if (modePolicy(mode).checks) {
				const verdict = await this.currentVerdict();
				if (clientClosed) return;
				if (shouldRefuse(mode, verdict.ok)) {
					this.refuse(client, target, provider, verdict.reason ?? "egress_not_allowed", verdict.problems);
					return;
				}
				if (!verdict.ok) {
					this.log.info("dry-run check failed; forwarding anyway", {
						target: `${target.host}:${target.port}`,
						reason: verdict.reason,
						problems: verdict.problems,
					});
				}
			}

			await this.openTunnel(target, provider, client, head, clientClosed, addresses);
		} finally {
			cleanupClient();
		}
	}

	private async openTunnel(
		target: TunnelTarget,
		provider: string | null,
		client: Duplex,
		head: Buffer,
		clientClosed: boolean,
		addresses?: ResolvedAddress[],
	): Promise<void> {
		if (clientClosed) return;
		const mode = this.state.mode;
		// In `off` this is the hostname (system resolver); otherwise the validated
		// IP so a rebinding between check and connect cannot redirect the tunnel.
		const connectHost = addresses && addresses.length > 0 ? addresses[0].address : target.host;

		const controller = new AbortController();
		const onAbort = () => controller.abort();
		client.once("close", onAbort);
		const timer = setTimeout(() => controller.abort(), this.connectTimeoutMs);
		timer.unref?.();

		let upstream: Duplex;
		try {
			upstream = await this.options.connector.connect({
				host: connectHost,
				port: target.port,
				signal: controller.signal,
			});
		} catch (error) {
			clearTimeout(timer);
			client.off("close", onAbort);
			this.log.warn("upstream connect failed", {
				target: `${target.host}:${target.port}`,
				address: connectHost,
				error: error instanceof Error ? error.message : String(error),
			});
			if (!client.destroyed) {
				client.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
			}
			return;
		}
		clearTimeout(timer);
		client.off("close", onAbort);
		upstream.on("error", () => {});

		if (clientClosed || client.destroyed) {
			upstream.destroy();
			return;
		}

		client.write(CONNECT_OK);
		if (head.length > 0) upstream.write(head);
		client.resume();

		const handle = this.tunnelsImpl.open({
			id: this.tunnelsImpl.nextId(),
			target,
			provider,
			client,
			upstream,
			openedAt: this.clock.isoNow(),
			onClose: (info, reason) => {
				this.state.activeTunnels = this.tunnelsImpl.size;
				this.state.updatedAt = this.clock.isoNow();
				this.log.debug("tunnel closed", {
					id: info.id,
					target: `${info.target.host}:${info.target.port}`,
					bytesUp: info.bytesUp,
					bytesDown: info.bytesDown,
					reason,
				});
				void this.persist();
			},
		});
		this.state.activeTunnels = this.tunnelsImpl.size;
		this.state.updatedAt = this.clock.isoNow();
		void this.persist();
		this.log.debug("tunnel opened", {
			id: handle.info.id,
			mode,
			target: `${target.host}:${target.port}`,
			address: connectHost,
			provider,
		});
	}

	private refuse(
		client: Duplex,
		target: TunnelTarget,
		provider: string | null,
		reason: RefusalReason,
		problems: string[],
	): void {
		const event = createRefusalEvent({
			reason,
			target: formatTarget(target.host, target.port),
			provider,
			problems,
			clock: this.clock,
		});
		this.state.lastRefusal = event;
		this.state.updatedAt = event.at;
		void this.persist();
		this.log.info("refused CONNECT", {
			target: event.target,
			reason,
			provider,
			problems,
		});
		if (client.destroyed) return;
		client.end(refusalResponse(reason));
	}

	/* --------------------------------------------------------------------- */
	/* Admin                                                                  */
	/* --------------------------------------------------------------------- */

	private adminAuthorized(req: http.IncomingMessage): boolean {
		const header = req.headers[GATE_ADMIN_TOKEN_HEADER] ?? req.headers[GATE_ADMIN_TOKEN_HEADER.toLowerCase()];
		const value = Array.isArray(header) ? header[0] : header;
		return typeof value === "string" && tokensMatch(value, this.adminToken);
	}

	private async handleAdmin(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
		const url = new URL(req.url ?? "/", "http://127.0.0.1");
		const route = url.pathname;
		const method = req.method ?? "GET";

		if (route === GATE_ADMIN_ROUTES.health) {
			if (method !== "GET" && method !== "HEAD") {
				sendJson(res, 405, { ok: false, error: "method not allowed" });
				return;
			}
			const body: GateHealthResponse = {
				ok: this.state.health.healthy && this.state.health.status !== "unhealthy",
				mode: this.state.mode,
				version: this.version,
				pid: this.state.pid,
				uptimeMs: this.startedAtMs > 0 ? this.clock.now() - this.startedAtMs : 0,
			};
			sendJson(res, body.ok ? 200 : 503, body);
			return;
		}

		if (route === GATE_ADMIN_ROUTES.state) {
			if (method !== "GET" && method !== "HEAD") {
				sendJson(res, 405, { ok: false, error: "method not allowed" });
				return;
			}
			sendJson(res, 200, this.getState());
			return;
		}

		const protectedRoutes: string[] = [GATE_ADMIN_ROUTES.mode, GATE_ADMIN_ROUTES.check, GATE_ADMIN_ROUTES.reload];
		if (protectedRoutes.includes(route)) {
			if (!this.adminAuthorized(req)) {
				sendJson(res, 401, { ok: false, error: "missing or invalid admin token" });
				return;
			}
			if (method !== "POST") {
				sendJson(res, 405, { ok: false, error: "method not allowed" });
				return;
			}
			if (route === GATE_ADMIN_ROUTES.mode) {
				let payload: unknown;
				try {
					payload = JSON.parse(await readBody(req));
				} catch {
					sendJson(res, 400, { ok: false, error: "invalid JSON body" });
					return;
				}
				const mode = (payload as { mode?: unknown } | null)?.mode;
				if (!isGateMode(mode)) {
					sendJson(res, 400, { ok: false, error: "invalid mode" });
					return;
				}
				sendJson(res, 200, await this.setMode(mode));
				return;
			}
			if (route === GATE_ADMIN_ROUTES.check) {
				const verdict = await this.checkNow();
				sendJson(res, 200, verdict);
				return;
			}
			// /admin/reload: in-memory config swap only; the container never writes config.
			let payload: { config?: GateConfig; configHash?: string } | null;
			try {
				payload = JSON.parse(await readBody(req)) as { config?: GateConfig; configHash?: string };
			} catch {
				sendJson(res, 400, { ok: false, error: "invalid JSON body" });
				return;
			}
			if (!payload || typeof payload.config !== "object" || payload.config === null) {
				sendJson(res, 400, { ok: false, error: "config object required" });
				return;
			}
			if (typeof payload.configHash !== "string" || payload.configHash.length === 0) {
				sendJson(res, 400, { ok: false, error: "configHash required" });
				return;
			}
			sendJson(res, 200, await this.reloadConfig(payload.config, payload.configHash));
			return;
		}

		sendJson(res, 404, { ok: false, error: "not found" });
	}

	/* --------------------------------------------------------------------- */
	/* Persistence                                                            */
	/* --------------------------------------------------------------------- */

	private persist(): Promise<void> {
		if (!this.stateStore) return Promise.resolve();
		this.state.activeTunnels = this.tunnelsImpl.size;
		const snapshot = cloneState(this.state);
		this.persisted = this.persisted
			.then(() => this.stateStore!.write(snapshot))
			.catch(error => {
				this.log.warn("failed to persist gate state", { error: String(error) });
			});
		return this.persisted;
	}
}

export function createGateServer(options: ContainerGateServerOptions): GateServer {
	return new ContainerGateServer(options);
}
