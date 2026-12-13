#!/usr/bin/env bun
/**
 * Remote-models ingress server entry point.
 *
 *   omp-relay edge --config <path>
 *   omp-relay edge
 *   OMP_REMOTE_CONFIG=<path> omp-relay edge
 *
 * One pi-native face in front of remote upstream adapters: TLS termination
 * (when configured), bearer auth, per-client limits, pi-native catalog
 * aggregation, and streaming proxying of `/v1/pi/stream`. The optional tools
 * bridge shares the same listener.
 *
 * Non-loopback listeners require mutual TLS *and* bearer auth:
 * `server.tls.requireClientCert: true`, `server.tls.clientCaPath`,
 * `server.auth.mode: "mtls+bearer"`, and at least one client. `parseConfig`
 * rejects such configs; this module re-checks them before binding so callers
 * that construct `ServerConfig` directly cannot start a bare public listener.
 *
 * `createRemoteServer(config, adapters?)` is exported for tests, which inject
 * fake adapters and never touch a real upstream.
 */

import { lookup } from "node:dns/promises";
import { accessSync, constants as fsConstants } from "node:fs";
import type { Server } from "bun";
import pkg from "../../package.json";
import { LOOPBACK_HOSTNAMES, loadConfig, parseListenAddress } from "../shared/config";
import type { ServerConfig, UpstreamAdapter } from "../shared/types";
import { type RelayService, type RelayServiceHealth, runServiceUntilSignal } from "../service";
import { resolveAuthClients } from "./auth";
import { consoleLogSink, createLogger, type LogFn, type LogSink } from "./log";
import {
	ProviderEventHub,
	type ProviderEventIngestServer,
	resolveProviderEventIngestEnv,
	startProviderEventIngestServer,
} from "./provider-events";
import { createRequestHandler } from "./routes";
import { assertDistinctToolTokens, assertLoopbackUpstream, ToolsBridge, type ToolsBridgeWsData } from "./tools-bridge";

/** Package version, reported by `/healthz`. */
export const VERSION: string = typeof pkg.version === "string" ? pkg.version : "0.0.0";

export interface RemoteServerOptions {
	/** Environment used to resolve client tokens; defaults to `process.env`. */
	env?: Record<string, string | undefined>;
	log?: LogFn;
	logSink?: LogSink;
	/** Clock in epoch milliseconds; tests inject a fake clock. */
	now?: () => number;
	/**
	 * Resolver used to verify a loopback listen hostname before binding.
	 * Tests inject a deterministic resolver; production uses `dns.lookup`.
	 */
	resolveListenHost?: ListenHostResolver;
	/**
	 * Resolver used to verify that `tools.upstreamUrl` stays on loopback.
	 * Tests inject a deterministic resolver; production uses `dns.lookup`.
	 */
	resolveToolsUpstreamHost?: ListenHostResolver;
	/**
	 * Shared provider-metadata hub. When omitted, `createRemoteServer`
	 * creates one so tests can ingest events and read the public SSE stream.
	 */
	providerEvents?: ProviderEventHub;
	/** SSE keepalive interval override (tests use a short value). */
	providerEventKeepaliveMs?: number;
}

/** Resolve every address for a listen hostname (tests inject a fake). */
export type ListenHostResolver = (hostname: string) => Promise<readonly string[]>;

const dnsResolveListenHost: ListenHostResolver = async hostname => {
	const records = await lookup(hostname, { all: true });
	return records.map(record => record.address);
};

/** True for an IP literal on the loopback interface. */
function isLoopbackAddress(address: string): boolean {
	const value = address.toLowerCase();
	if (value === "::1") return true;
	if (value.startsWith("::ffff:")) return isLoopbackAddress(value.slice("::ffff:".length));
	return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}

/**
 * The config layer only checks the literal listen hostname. A name such as
 * `localhost` can resolve to a non-loopback address (hosts-file override,
 * DNS injection), which would turn a no-TLS loopback listener into a public
 * cleartext one. Resolve before binding and fail closed.
 */
async function assertLoopbackListenHost(hostname: string, resolve: ListenHostResolver): Promise<void> {
	if (!LOOPBACK_HOSTNAMES.includes(hostname.toLowerCase())) return;
	let addresses: readonly string[];
	try {
		addresses = await resolve(hostname);
	} catch {
		throw new Error(`server.listen hostname "${hostname}" could not be resolved; refusing to bind`);
	}
	if (addresses.length === 0) {
		throw new Error(`server.listen hostname "${hostname}" did not resolve to any address; refusing to bind`);
	}
	if (addresses.some(address => !isLoopbackAddress(address))) {
		throw new Error(`server.listen hostname "${hostname}" resolves to a non-loopback address; refusing to bind`);
	}
}

/** A started ingress server plus its adapters. */
export interface RemoteServer {
	readonly server: Server<ToolsBridgeWsData>;
	readonly hostname: string;
	readonly port: number;
	readonly adapters: readonly UpstreamAdapter[];
	/** In-memory provider-metadata fan-out (no persistence, no replay). */
	readonly providerEvents: ProviderEventHub;
	/** Loopback ingest listener; undefined when `OMP_PROVIDER_EVENTS_TOKEN` is unset. */
	readonly providerEventsIngest: ProviderEventIngestServer | undefined;
	/** Stop accepting requests, wait for in-flight ones, then stop adapters. */
	stop(): Promise<void>;
}

/**
 * Build adapters from config through the upstream registry.
 *
 * Imported lazily so the server entry point (and tests that inject adapters)
 * does not require the concrete adapter implementations at module load.
 */
async function loadDefaultAdapters(config: ServerConfig): Promise<UpstreamAdapter[]> {
	const { createAdapter } = await import("../adapters/upstreams/registry");
	return config.upstreams.map(upstream => createAdapter(upstream));
}

/** Startup check: TLS material must exist and be readable by this process. */
function assertReadableTlsFile(filePath: string, field: string): void {
	let readable = false;
	try {
		accessSync(filePath, fsConstants.R_OK);
		readable = true;
	} catch {
		readable = false;
	}
	if (!readable) throw new Error(`server.tls.${field}: file is missing or unreadable: ${filePath}`);
}

/**
 * Start an ingress server for `config`.
 *
 * Adapters are started first; one adapter failing to start is logged and the
 * server continues (that upstream reports non-ready via `/healthz`). Auth
 * tokens are resolved before any adapter starts, so a missing token env fails
 * the whole startup instead of leaving a half-open server.
 */
export async function createRemoteServer(
	config: ServerConfig,
	adapters?: readonly UpstreamAdapter[],
	options: RemoteServerOptions = {},
): Promise<RemoteServer> {
	const log = options.log ?? createLogger(options.logSink ?? consoleLogSink);
	const env = options.env ?? process.env;

	// Fail fast on unset token env vars (fail closed).
	const modelClients = resolveAuthClients(config.server.auth, env);
	// Invalid OMP_PROVIDER_EVENTS_PORT configuration also fails before any
	// listener or adapter starts.
	const providerEventsIngestConfig = resolveProviderEventIngestEnv(env);
	const providerEvents =
		options.providerEvents ??
		new ProviderEventHub({
			onDrop: info => {
				// Metadata only: the dropped payload is never logged.
				const fields = { event: "provider.events.dropped", reason: "queue_overflow" };
				log(info.clientId === undefined ? fields : { ...fields, client: info.clientId });
			},
		});

	// Long-lived provider-event SSE responses must be aborted before
	// `server.stop()`, which otherwise waits for them indefinitely.
	const providerEventShutdown = new AbortController();

	// The tool bridge is optional, but when enabled its credentials and
	// loopback upstream are resolved before binding: a missing/short tools
	// token or a non-loopback broker URL must never leave a half-open edge.
	const toolsBridge = new ToolsBridge({
		config: config.tools,
		env: options.env,
		log,
		now: options.now,
	});
	if (toolsBridge.auth !== undefined) {
		assertDistinctToolTokens(modelClients, toolsBridge.auth);
		if (config.tools.upstreamUrl !== undefined) {
			await assertLoopbackUpstream(
				config.tools.upstreamUrl,
				options.resolveToolsUpstreamHost ?? dnsResolveListenHost,
			);
		}
	}

	const { hostname, port } = parseListenAddress(config.server.listen);
	await assertLoopbackListenHost(hostname, options.resolveListenHost ?? dnsResolveListenHost);
	const tls = config.server.tls;
	// `parseConfig` already enforces this; repeat it for callers that build a
	// `ServerConfig` directly (tests, embedders) so a public listener can never
	// start without TLS + mutual TLS + bearer auth.
	if (!LOOPBACK_HOSTNAMES.includes(hostname.toLowerCase())) {
		if (tls === undefined) throw new Error("server.tls is required when server.listen is not loopback");
		if (tls.requireClientCert !== true) {
			throw new Error("server.tls.requireClientCert must be true when server.listen is not loopback");
		}
		if (tls.clientCaPath === undefined) {
			throw new Error("server.tls.clientCaPath is required when server.listen is not loopback");
		}
		if (config.server.auth.mode !== "mtls+bearer") {
			throw new Error('server.auth.mode must be "mtls+bearer" when server.listen is not loopback');
		}
		if (config.server.auth.clients.length === 0) {
			throw new Error("server.auth.clients must list at least one client when server.listen is not loopback");
		}
	}
	if (tls !== undefined) {
		if (tls.requireClientCert === true && tls.clientCaPath === undefined) {
			throw new Error("server.tls.clientCaPath is required when server.tls.requireClientCert is true");
		}
		assertReadableTlsFile(tls.certPath, "certPath");
		assertReadableTlsFile(tls.keyPath, "keyPath");
		if (tls.clientCaPath !== undefined) assertReadableTlsFile(tls.clientCaPath, "clientCaPath");
	}

	const resolvedAdapters = adapters === undefined ? await loadDefaultAdapters(config) : [...adapters];
	const seenIds = new Set<string>();
	for (const adapter of resolvedAdapters) {
		if (seenIds.has(adapter.id)) throw new Error(`duplicate adapter id "${adapter.id}"`);
		seenIds.add(adapter.id);
	}

	for (const adapter of resolvedAdapters) {
		try {
			await adapter.start();
		} catch {
			log({ event: "upstream.start_error", upstream: adapter.id, reason: "start_failed" });
		}
	}

	const handler = createRequestHandler({
		config,
		adapters: resolvedAdapters,
		version: VERSION,
		log,
		env,
		now: options.now,
		providerEvents,
		providerEventKeepaliveMs: options.providerEventKeepaliveMs,
		providerEventShutdown: providerEventShutdown.signal,
	});

	// Bun flushes response headers with the first body byte; a slow first
	// token on an SSE stream would otherwise hit Bun's 10s default idle
	// timeout. Use the configured upstream budget (Bun caps this at 255s).
	const idleTimeout = Math.max(1, Math.min(255, Math.ceil(config.server.limits.upstreamTimeoutMs / 1000)));

	let server: Server<ToolsBridgeWsData>;
	try {
		// The socket peer address is logged for rejected requests only; the
		// uk-forward fail2ban profile bans on it.
		const fetchHandler = (
			request: Request,
			bunServer: Server<ToolsBridgeWsData>,
		): Promise<Response> | Response | undefined => {
			const remote = bunServer.requestIP(request)?.address;
			// The tools route is matched exactly and authenticates with its own
			// token namespace. A successful upgrade returns undefined.
			const url = new URL(request.url);
			if (toolsBridge.matches(url)) return toolsBridge.handle(request, bunServer, remote);
			return handler(request, remote);
		};
		server = Bun.serve<ToolsBridgeWsData>(
			tls === undefined
				? {
						hostname,
						port,
						idleTimeout,
						fetch: fetchHandler,
						websocket: toolsBridge.websocket,
					}
				: {
						hostname,
						port,
						idleTimeout,
						fetch: fetchHandler,
						websocket: toolsBridge.websocket,
						tls: {
							cert: Bun.file(tls.certPath),
							key: Bun.file(tls.keyPath),
							// mTLS: request a client certificate and reject peers
							// without one signed by the configured CA.
							...(tls.requireClientCert === true && tls.clientCaPath !== undefined
								? {
										ca: Bun.file(tls.clientCaPath),
										requestCert: true,
										rejectUnauthorized: true,
									}
								: {}),
						},
					},
		);
	} catch (error) {
		await Promise.all(resolvedAdapters.map(adapter => Promise.resolve(adapter.stop()).catch(() => undefined)));
		throw error;
	}

	let providerEventsIngest: ProviderEventIngestServer | undefined;
	if (providerEventsIngestConfig !== undefined) {
		try {
			providerEventsIngest = startProviderEventIngestServer({
				hub: providerEvents,
				token: providerEventsIngestConfig.token,
				port: providerEventsIngestConfig.port,
				log,
			});
		} catch (error) {
			// The metadata ingest channel is part of the configured edge; do
			// not leave the public listener half-open when it cannot bind.
			toolsBridge.stop();
			try {
				await server.stop();
			} catch {
				// Already stopped.
			}
			await Promise.all(resolvedAdapters.map(adapter => Promise.resolve(adapter.stop()).catch(() => undefined)));
			throw error;
		}
	}

	log({ event: "server.start" });

	let stopped = false;
	async function stop(): Promise<void> {
		if (stopped) return;
		stopped = true;
		// Close metadata SSE responses first; removing hub subscribers alone
		// leaves their HTTP responses open, and Bun's stop() waits for them.
		providerEventShutdown.abort();
		if (providerEventsIngest !== undefined) {
			try {
				await providerEventsIngest.stop();
			} catch {
				// Already stopped.
			}
		}
		// Drop subscribers; the public SSE responses are closed by server.stop().
		providerEvents.close();
		toolsBridge.stop();
		try {
			await server.stop();
		} catch {
			// Already stopped.
		}
		await Promise.all(resolvedAdapters.map(adapter => Promise.resolve(adapter.stop()).catch(() => undefined)));
		log({ event: "server.stop" });
	}

	return { server, hostname, port, adapters: resolvedAdapters, providerEvents, providerEventsIngest, stop };
}

/**
 * Lifecycle wrapper around one {@link createRemoteServer} instance.
 *
 * `start()` is idempotent and resolves once the listener is bound. `health()`
 * reports whether this process has a live listener; `close()` stops accepting
 * requests, waits for in-flight work, and stops adapters.
 */
export class EdgeService implements RelayService {
	readonly name = "edge";

	readonly #config: ServerConfig;
	readonly #options: RemoteServerOptions;
	#running: RemoteServer | undefined;
	#started = false;
	#starting: Promise<void> | undefined;

	constructor(config: ServerConfig, options: RemoteServerOptions = {}) {
		this.#config = config;
		this.#options = options;
	}

	async start(): Promise<void> {
		if (this.#running !== undefined) return;
		if (this.#starting !== undefined) return await this.#starting;
		this.#starting = (async () => {
			this.#running = await createRemoteServer(this.#config, undefined, this.#options);
			this.#started = true;
		})();
		try {
			await this.#starting;
		} finally {
			this.#starting = undefined;
		}
	}

	health(): RelayServiceHealth {
		const running = this.#running;
		if (running !== undefined) {
			return { ok: true, detail: `listening on ${running.hostname}:${running.port}` };
		}
		return { ok: false, detail: this.#started ? "stopped" : "not started" };
	}

	async close(): Promise<void> {
		const running = this.#running;
		this.#running = undefined;
		if (running === undefined) return;
		await running.stop();
	}
}

interface CliArgs {
	configPath?: string;
}

function parseCliArgs(argv: readonly string[]): CliArgs {
	// The documented entrypoint is `omp-relay edge --config <path>`; the bare
	// `edge --config <path>` form stays supported for embedding scripts.
	let configPath: string | undefined;
	const args = argv[0] === "serve" ? argv.slice(1) : argv;
	for (let index = 0; index < args.length; index++) {
		const arg = args[index]!;
		if (arg === "--config") {
			const value = args[index + 1];
			if (value === undefined || value.length === 0) throw new Error("--config requires a path");
			configPath = value;
			index++;
		} else if (arg.startsWith("--config=")) {
			const value = arg.slice("--config=".length);
			if (value.length === 0) throw new Error("--config requires a path");
			configPath = value;
		} else {
			throw new Error(`unknown argument: ${arg}`);
		}
	}
	return configPath === undefined ? {} : { configPath };
}

/** Options for {@link runRemoteServerCli}. */
export interface RemoteServerCliOptions {
	/** Environment used for `OMP_REMOTE_CONFIG` and token resolution; defaults to `process.env`. */
	env?: Record<string, string | undefined>;
}

/** A service created from CLI argv plus the logger used for its lifecycle. */
export interface EdgeCliService {
	service: EdgeService;
	log: LogFn;
}

/**
 * Resolve `omp-relay edge` argv into a not-yet-started service.
 *
 * Returns undefined (and sets exit code 2) when no config was selected. The
 * caller owns `start()`/`close()`; `runRemoteServerCli` and `omp-relay` share
 * this so there is exactly one startup path.
 */
export async function createEdgeCliService(
	argv: readonly string[] = process.argv.slice(2),
	options: RemoteServerCliOptions = {},
): Promise<EdgeCliService | undefined> {
	const env = options.env ?? process.env;
	const args = parseCliArgs(argv);
	const configPath = args.configPath ?? env.OMP_REMOTE_CONFIG?.trim();
	if (configPath === undefined || configPath.length === 0) {
		console.error("usage: omp-relay edge --config <path>  (or set OMP_REMOTE_CONFIG)");
		process.exitCode = 2;
		return undefined;
	}

	const config = await loadConfig(configPath);
	const log = createLogger();
	return { service: new EdgeService(config, { log, env }), log };
}

/**
 * Run the `omp-relay edge` CLI.
 *
 * Exported so the `omp-relay` binary can embed the server without a second
 * process. A usage error sets exit code 2 and returns; on success this
 * resolves only after SIGTERM/SIGINT has closed the service.
 */
export async function runRemoteServerCli(
	argv: readonly string[] = process.argv.slice(2),
	options: RemoteServerCliOptions = {},
): Promise<void> {
	const resolved = await createEdgeCliService(argv, options);
	if (resolved === undefined) return;
	await runServiceUntilSignal(resolved.service, {
		onSignal: signal => resolved.log({ event: "server.shutdown", reason: signal }),
	});
}

if (import.meta.main) {
	runRemoteServerCli(process.argv.slice(2)).catch((error: unknown) => {
		console.error(error instanceof Error ? error.message : String(error));
		process.exit(1);
	});
}
