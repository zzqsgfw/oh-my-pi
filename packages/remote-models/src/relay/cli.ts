#!/usr/bin/env bun
/**
 * `omp-relay` — the single relay-host entry point.
 *
 *   omp-relay edge [--config <path>]           run the edge server in-process
 *   omp-relay tools [--config <path>]          run the tools broker in-process
 *   omp-relay login <provider> [args...]       exec omp-auth login <provider> [args...]
 *   omp-relay auth broker|gateway|login [args...]
 *                                              exec omp-auth <subcommand> [args...]
 *
 * Authentication lives in the separate `omp-auth` binary; this layer only
 * validates argv and hands it over. Children are spawned directly (never
 * through a shell) with the HOME shared by the broker/gateway services, so a
 * login writes to the store those services read.
 */
import { existsSync, readFileSync } from "node:fs";
import { createEdgeCliService } from "./index";
import { prepareVncBrowserOpener } from "./browser";
import { createToolsBrokerService } from "../adapters/tools-broker/index";
import { runServiceUntilSignal } from "../service";

/** Default omp-auth location; `OMP_AUTH_BIN` overrides it. */
export const DEFAULT_OMP_AUTH_BIN = "/usr/local/bin/omp-auth";
/** Install manifest written by `connect`; its `service.home` is the service HOME. */
export const INSTALL_MANIFEST_PATH = "/etc/omp-relay/install.json";
/** omp-auth subcommands reachable through `omp-relay auth`. */
export const AUTH_SUBCOMMANDS = ["broker", "gateway", "login"] as const;
/** Providers are single argv tokens; reject anything that looks like a path or flag soup. */
export const PROVIDER_PATTERN = /^[A-Za-z0-9._-]+$/;

export const USAGE = `usage: omp-relay <command>

commands:
  edge [--config <path>]               run the remote-models edge server
  tools [--config <path>]              run the tools broker
  login <provider> [args...]           exec omp-auth login <provider> [args...]
  auth broker|gateway|login [args...]  exec omp-auth <subcommand> [args...]

environment:
  OMP_AUTH_BIN     omp-auth binary (default: ${DEFAULT_OMP_AUTH_BIN})
  OMP_RELAY_HOME   HOME for omp-auth (default: service.home from
                   ${INSTALL_MANIFEST_PATH}, else the current HOME)
`;

/** Parsed `omp-relay` invocation. */
export type RelayAction =
	| { kind: "help" }
	| { kind: "edge"; argv: string[] }
	| { kind: "tools"; argv: string[] }
	| { kind: "exec-auth"; argv: string[] };

/** A caller mistake: unknown command, missing provider, disallowed auth subcommand. */
export class RelayUsageError extends Error {
	override name = "RelayUsageError";
}

function assertProvider(provider: string): void {
	if (!PROVIDER_PATTERN.test(provider)) {
		throw new RelayUsageError(`invalid provider "${provider}": expected ${PROVIDER_PATTERN}`);
	}
}

/** Index of the provider token in a login tail; `omp-auth login` accepts `--control` before it. */
function loginProviderIndex(tokens: readonly string[]): number {
	return tokens[0] === "--control" ? 1 : 0;
}

/** Parse relay argv into an in-process command, an omp-auth argv, or help. */
export function parseRelayArgs(argv: readonly string[]): RelayAction {
	const [command, ...rest] = argv;
	if (command === undefined || command === "--help" || command === "-h" || command === "help") {
		return { kind: "help" };
	}
	switch (command) {
		case "edge":
			return { kind: "edge", argv: [...rest] };
		case "tools":
			return { kind: "tools", argv: [...rest] };
		case "login": {
			const provider = rest[loginProviderIndex(rest)];
			if (provider === undefined) throw new RelayUsageError("login requires a provider");
			assertProvider(provider);
			return { kind: "exec-auth", argv: ["login", ...rest] };
		}
		case "auth": {
			const subcommand = rest[0];
			if (subcommand === undefined) {
				throw new RelayUsageError(`auth requires one of: ${AUTH_SUBCOMMANDS.join(", ")}`);
			}
			if (!(AUTH_SUBCOMMANDS as readonly string[]).includes(subcommand)) {
				throw new RelayUsageError(
					`auth subcommand "${subcommand}" is not allowed; choose one of: ${AUTH_SUBCOMMANDS.join(", ")}`,
				);
			}
			// Only `login` takes a provider; broker/gateway flags pass through untouched.
			if (subcommand === "login") {
				const provider = rest[1 + loginProviderIndex(rest.slice(1))];
				if (provider !== undefined) assertProvider(provider);
			}
			return { kind: "exec-auth", argv: [...rest] };
		}
		default:
			throw new RelayUsageError(`unknown command: ${command}`);
	}
}

interface InstallManifest {
	service?: { home?: unknown };
}

/**
 * HOME for omp-auth: `OMP_RELAY_HOME` first, then `service.home` from the
 * install manifest, then the inherited HOME. Missing or malformed manifests
 * are ignored rather than fatal.
 */
export function resolveRelayHome(
	env: Record<string, string | undefined> = process.env,
	manifestPath: string = INSTALL_MANIFEST_PATH,
): string | undefined {
	const override = env.OMP_RELAY_HOME?.trim();
	if (override) return override;

	try {
		const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as InstallManifest;
		const home = typeof manifest?.service?.home === "string" ? manifest.service.home.trim() : "";
		if (home.length > 0) return home;
	} catch {
		// Fall back to the inherited HOME.
	}
	return env.HOME;
}

/** omp-auth path: `OMP_AUTH_BIN` when set, else the installed default. */
export function resolveAuthBin(env: Record<string, string | undefined> = process.env): string {
	const override = env.OMP_AUTH_BIN?.trim();
	return override ? override : DEFAULT_OMP_AUTH_BIN;
}

export interface ExecOmpAuthOptions {
	env?: Record<string, string | undefined>;
	/** Overridable for tests; production uses {@link INSTALL_MANIFEST_PATH}. */
	manifestPath?: string;
}

/**
 * Spawn omp-auth with inherited stdio and the shared HOME, then return its
 * exit code. Never goes through a shell.
 */
export async function execOmpAuth(argv: readonly string[], options: ExecOmpAuthOptions = {}): Promise<number> {
	const env: Record<string, string | undefined> = { ...(options.env ?? process.env) };
	const authBin = resolveAuthBin(env);
	if (!existsSync(authBin)) {
		throw new Error(`omp-auth binary not found at ${authBin}; install omp-auth or set OMP_AUTH_BIN`);
	}
	const home = resolveRelayHome(env, options.manifestPath ?? INSTALL_MANIFEST_PATH);
	if (home !== undefined) env.HOME = home;

	// Browser OAuth flows need a display; a VNC relay opens the URL on the
	// desktop as the VNC user. Non-VNC hosts fall back to the printed URL.
	const browserOpener = argv[0] === "login" ? prepareVncBrowserOpener(env) : undefined;
	try {
		const child = Bun.spawn({
			cmd: [authBin, ...argv],
			env,
			stdin: "inherit",
			stdout: "inherit",
			stderr: "inherit",
		});
		return await child.exited;
	} finally {
		browserOpener?.cleanup();
	}
}

export interface RelayCliOptions {
	env?: Record<string, string | undefined>;
	/** Overridable for tests; production uses {@link INSTALL_MANIFEST_PATH}. */
	manifestPath?: string;
}

/**
 * Dispatch one `omp-relay` invocation and return the process exit code.
 * The edge/tools servers keep running instead of returning; only early
 * failures (usage, bad config, missing token) surface as an exit code.
 */
export async function runRelayCli(
	argv: readonly string[] = process.argv.slice(2),
	options: RelayCliOptions = {},
): Promise<number> {
	const action = parseRelayArgs(argv);
	const env = options.env ?? process.env;
	switch (action.kind) {
		case "help":
			process.stdout.write(USAGE);
			return 0;
		case "edge": {
			const resolved = await createEdgeCliService(action.argv, { env });
			// A usage error (no config selected) has already set exit code 2.
			if (resolved === undefined) return typeof process.exitCode === "number" ? process.exitCode : 0;
			return await runServiceUntilSignal(resolved.service, {
				onSignal: signal => resolved.log({ event: "server.shutdown", reason: signal }),
			});
		}
		case "tools": {
			const service = createToolsBrokerService(action.argv, { env });
			return await runServiceUntilSignal(service, {
				onSignal: signal => {
					console.log(JSON.stringify({ event: "shutdown", ts: new Date().toISOString(), signal }));
				},
			});
		}
		case "exec-auth":
			return await execOmpAuth(action.argv, { env, manifestPath: options.manifestPath });
	}
}

if (import.meta.main) {
	runRelayCli(process.argv.slice(2)).then(
		code => process.exit(code),
		(error: unknown) => {
			console.error(`omp-relay: ${error instanceof Error ? error.message : String(error)}`);
			if (error instanceof RelayUsageError) {
				console.error(USAGE.trimEnd());
				process.exit(2);
			}
			process.exit(1);
		},
	);
}
