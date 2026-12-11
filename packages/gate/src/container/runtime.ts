/**
 * Container gate runtime assembly.
 *
 * Builds the real network adapters (config-bound DNS resolver, DNS-bound fetch
 * for the gate's own checks, egress probe, TCP connector, purity collector)
 * and starts a `ContainerGateServer`. `container/main.ts` (the Docker entry)
 * and the host-side shadow-gate runner share this so a benchmark exercises the
 * same code path as live forwarding.
 *
 * Adapters are rebuilt on `/admin/reload`: a config change must affect CONNECT
 * resolution *and* the DNS-leak/purity/trace collection, not just the mode
 * machine (design §7).
 */

import * as fs from "node:fs/promises";
import * as net from "node:net";
import * as path from "node:path";
import type { Connector, GateLogger, GateStateStore, HostResolver } from "../shared/interfaces";
import { createPurityCollector, createPurityEvaluator } from "../shared/purity";
import {
	type Clock,
	type EgressProbe,
	type GateConfig,
	type GateMode,
	type PurityEvaluator,
	SYSTEM_CLOCK,
	isGateMode,
} from "../shared/types";
import { DnsHostResolver } from "./dns";
import { createDnsFetch } from "./fetch";
import { HttpEgressProbe } from "./probe";
import { ContainerGateServer, FileGateStateStore, type FullCheckProvider } from "./server";

/** The startup mode: explicit env override, then persisted state, then config default. */
export function resolveStartupMode(
	config: GateConfig,
	env: Readonly<Record<string, string | undefined>>,
	persistedMode?: GateMode | null,
): GateMode {
	const override = env.OMP_GATE_MODE?.trim();
	if (override && isGateMode(override)) return override;
	if (persistedMode && isGateMode(persistedMode)) return persistedMode;
	return config.gate.defaultMode;
}

/** Best-effort read of the persisted mode; a corrupt state file means "no mode". */
export async function readPersistedMode(stateFile: string): Promise<GateMode | null> {
	try {
		const raw = await fs.readFile(stateFile, "utf8");
		const parsed = JSON.parse(raw) as { mode?: unknown } | null;
		return parsed && isGateMode(parsed.mode) ? parsed.mode : null;
	} catch {
		return null;
	}
}

function failingResolver(message: string): HostResolver {
	return {
		resolve: async () => {
			throw new Error(message);
		},
	};
}

export function createConnector(): Connector {
	return {
		connect: ({ host, port, signal }) => {
			return new Promise<net.Socket>((resolve, reject) => {
				const socket = net.connect({ host, port });
				let settled = false;
				const finish = (error: Error | null) => {
					if (settled) return;
					settled = true;
					signal?.removeEventListener("abort", onAbort);
					if (error) {
						socket.destroy();
						reject(error);
					} else {
						socket.setNoDelay(true);
						resolve(socket);
					}
				};
				const onAbort = () => finish(new Error("upstream connect aborted"));
				if (signal?.aborted) {
					onAbort();
					return;
				}
				signal?.addEventListener("abort", onAbort, { once: true });
				socket.once("connect", () => finish(null));
				socket.once("error", error => finish(error));
			});
		},
	};
}

interface Adapters {
	resolver: HostResolver;
	probe: EgressProbe;
	purity: PurityEvaluator;
	fullCheck: FullCheckProvider;
}

function createAdapters(config: GateConfig, clock: Clock): Adapters {
	const resolver: HostResolver =
		config.dns.servers.length > 0
			? new DnsHostResolver({
					servers: config.dns.servers,
					protocol: config.dns.protocol,
					timeoutMs: config.dns.timeoutMs,
					cacheTtlSec: config.dns.cacheTtlSec,
					clock,
				})
			: failingResolver("no dns.servers configured; refusing to resolve CONNECT targets");
	const fetch = createDnsFetch(resolver);
	// One shared collector drives purity, traces, api.openai, and DNS leak; all
	// of its requests resolve through the configured DNS servers.
	const collector = createPurityCollector(config, { fetch, clock });
	return {
		resolver,
		// The egress probe resolves its probe URLs through the same configured
		// resolver; `globalThis.fetch` would silently use the system resolver.
		probe: new HttpEgressProbe({ clock, fetch }),
		purity: createPurityEvaluator(config.purity),
		fullCheck: { run: () => collector.collectFullCheck() },
	};
}

export interface GateRuntimeOptions {
	config: GateConfig;
	configHash: string;
	mode: GateMode;
	adminToken: string;
	/** Writable state directory; enables state.json persistence (and mode across restarts). */
	stateDir?: string;
	configPath?: string | null;
	/** Trusted-provider allowlist file; read live by the server. */
	allowlistPath?: string;
	/** Bind address. The Docker image publishes only 127.0.0.1 from the host. */
	listenHost?: string;
	/** Listen port; 0 binds an ephemeral port (shadow benches). */
	port?: number;
	clock?: Clock;
	logger?: GateLogger;
	probe?: EgressProbe;
	connector?: Connector;
	stateStore?: GateStateStore;
}

export interface GateRuntime {
	server: ContainerGateServer;
	stop(): Promise<void>;
}

export async function startGateRuntime(options: GateRuntimeOptions): Promise<GateRuntime> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const cache = new WeakMap<GateConfig, Adapters>();
	const adaptersFor = (config: GateConfig): Adapters => {
		let adapters = cache.get(config);
		if (!adapters) {
			adapters = createAdapters(config, clock);
			cache.set(config, adapters);
		}
		return adapters;
	};
	const initial = adaptersFor(options.config);
	const server = new ContainerGateServer({
		config: options.config,
		configHash: options.configHash,
		mode: options.mode,
		adminToken: options.adminToken,
		probe: options.probe ?? initial.probe,
		resolver: initial.resolver,
		connector: options.connector ?? createConnector(),
		clock,
		logger: options.logger,
		stateStore:
			options.stateStore ??
			(options.stateDir ? new FileGateStateStore({ path: path.join(options.stateDir, "state.json") }) : undefined),
		configPath: options.configPath ?? undefined,
		allowlistPath: options.allowlistPath,
		listenHost: options.listenHost ?? "127.0.0.1",
		port: options.port,
		purity: initial.purity,
		fullCheck: initial.fullCheck,
		resolverFactory: config => adaptersFor(config).resolver,
		// An explicit probe override (tests/embeddings) stays authoritative across reloads.
		probeFactory: config => options.probe ?? adaptersFor(config).probe,
		purityFactory: config => adaptersFor(config).purity,
		fullCheckFactory: config => adaptersFor(config).fullCheck,
	});
	await server.start();
	return {
		server,
		stop: () => server.stop(),
	};
}
