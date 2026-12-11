#!/usr/bin/env bun
/**
 * Remote-models ingress server entry point.
 *
 *   omp-remote serve --config <path>
 *   omp-remote --config <path>
 *   OMP_REMOTE_CONFIG=<path> omp-remote
 *
 * One OpenAI-compatible face in front of remote upstream adapters:
 * TLS termination (when configured), bearer auth, per-client limits, model
 * catalog aggregation, and streaming proxying of `/v1/chat/completions` plus
 * native Gemini `/v1beta/*` passthrough.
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
import { resolveAuthClients } from "./auth";
import { consoleLogSink, createLogger, type LogFn, type LogSink } from "./log";
import { createRequestHandler } from "./routes";
import {
	assertDistinctToolTokens,
	assertLoopbackUpstream,
	ToolsBridge,
	type ToolsBridgeWsData,
} from "./tools-bridge";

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
	const { createAdapter } = await import("../upstreams/registry");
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

	// Fail fast on unset token env vars (fail closed).
	const modelClients = resolveAuthClients(config.server.auth, options.env);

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
		env: options.env,
		now: options.now,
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

	log({ event: "server.start" });

	let stopped = false;
	async function stop(): Promise<void> {
		if (stopped) return;
		stopped = true;
		toolsBridge.stop();
		try {
			await server.stop();
		} catch {
			// Already stopped.
		}
		await Promise.all(resolvedAdapters.map(adapter => Promise.resolve(adapter.stop()).catch(() => undefined)));
		log({ event: "server.stop" });
	}

	return { server, hostname, port, adapters: resolvedAdapters, stop };
}

interface CliArgs {
	configPath?: string;
}

function parseCliArgs(argv: readonly string[]): CliArgs {
	// The documented entrypoint is `omp-remote serve --config <path>`; the bare
	// `omp-remote --config <path>` form stays supported for embedding scripts.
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

async function main(argv: readonly string[]): Promise<void> {
	const args = parseCliArgs(argv);
	const configPath = args.configPath ?? process.env.OMP_REMOTE_CONFIG?.trim();
	if (configPath === undefined || configPath.length === 0) {
		console.error("usage: omp-remote serve --config <path>  (or set OMP_REMOTE_CONFIG)");
		process.exitCode = 2;
		return;
	}

	const config = await loadConfig(configPath);
	const log = createLogger();
	const running = await createRemoteServer(config, undefined, { log });

	let stopping = false;
	const shutdown = (signal: "SIGTERM" | "SIGINT"): void => {
		if (stopping) return;
		stopping = true;
		log({ event: "server.shutdown", reason: signal });
		running.stop().then(
			() => process.exit(0),
			() => process.exit(1),
		);
	};
	process.once("SIGTERM", () => shutdown("SIGTERM"));
	process.once("SIGINT", () => shutdown("SIGINT"));
}

if (import.meta.main) {
	main(process.argv.slice(2)).catch((error: unknown) => {
		console.error(error instanceof Error ? error.message : String(error));
		process.exit(1);
	});
}
