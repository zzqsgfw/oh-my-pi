#!/usr/bin/env bun
/**
 * `omp-auth` — minimal auth-only build of omp.
 *
 * The binary answers exactly three verbs by delegating to the existing
 * coding-agent CLI handlers (no business logic is re-implemented here):
 *
 *   omp-auth broker  [--bind=host:port] [--trust-proxy-headers]
 *   omp-auth gateway [--bind=host:port] [--trust-proxy-headers] [--no-auth]
 *   omp-auth login   <provider> [--control]
 *
 * The imports are relative source imports so the bundle is built from the
 * business source in this workspace without adding a package.json dependency
 * on `@oh-my-pi/pi-coding-agent`.
 */

import * as readline from "node:readline";
import { AuthStorage, getOAuthProviders, type SqliteAuthCredentialStore } from "@oh-my-pi/pi-ai";
import { openLocalAuthCredentialStore } from "@oh-my-pi/pi-ai/auth-broker";
import { runAuthBrokerCommand } from "../../../coding-agent/src/cli/auth-broker-cli";
import { runAuthGatewayCommand } from "../../../coding-agent/src/cli/auth-gateway-cli";
import {
	ControlPresentation,
	runOAuthLoginWithPresentation,
	runTerminalOAuthLogin,
} from "../../../coding-agent/src/cli/oauth-terminal";

export const AUTH_LITE_USAGE = `omp-auth — minimal auth-only build (auth broker, auth gateway, provider login)

Usage:
  omp-auth broker  [--bind=host:port] [--trust-proxy-headers]
  omp-auth gateway [--bind=host:port] [--trust-proxy-headers] [--no-auth]
  omp-auth login   <provider> [--control]
  omp-auth help

Commands:
  broker   Serve the credential vault (auth broker).
  gateway  Serve the auth-injecting forward proxy (auth gateway).
  login    Run the OAuth login flow for <provider> against the local store.

Options:
  -b, --bind=host:port    Listen address for broker / gateway.
  --trust-proxy-headers   Trust forwarded peer-IP headers from a reverse proxy.
  --no-auth               Gateway only: disable inbound bearer-token auth.
  --control               Login only: JSON events on stdout, JSON answers on stdin.
  -h, --help              Show this help.`;

/** Raised for unknown subcommands, unknown flags, and missing arguments. */
export class AuthLiteUsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "AuthLiteUsageError";
	}
}

export interface AuthLiteBrokerFlags {
	/** Listen address (`host:port`); the handler falls back to its default. */
	bind?: string;
	/** Trust `X-Forwarded-*` peer-IP headers from a reverse proxy. */
	trustProxyHeaders?: boolean;
}

export interface AuthLiteGatewayFlags extends AuthLiteBrokerFlags {
	/** Disable inbound bearer-token auth (loopback use). */
	noAuth?: boolean;
}

/** Flags for `omp-auth login`; `--control` may sit before or after the provider. */
export interface AuthLiteLoginFlags {
	provider: string;
	/** Drive the login with JSON frames on stdout / JSON answers on stdin. */
	control?: boolean;
}

/** Pure parse result — one variant per `omp-auth` subcommand. */
export type AuthLiteCommand =
	| { kind: "help" }
	| { kind: "broker"; flags: AuthLiteBrokerFlags }
	| { kind: "gateway"; flags: AuthLiteGatewayFlags }
	| { kind: "login"; flags: AuthLiteLoginFlags };

const HELP_FLAGS: ReadonlySet<string> = new Set(["-h", "--help"]);

function usage(message: string): never {
	throw new AuthLiteUsageError(message);
}

/** Split `--name=value` into name and inline value; `undefined` when no `=`. */
function splitOption(token: string): { name: string; inline?: string } {
	const eq = token.indexOf("=");
	if (eq === -1) return { name: token };
	return { name: token.slice(0, eq), inline: token.slice(eq + 1) };
}

function parseServeFlags(tokens: readonly string[], allowNoAuth: boolean): AuthLiteGatewayFlags {
	const flags: AuthLiteGatewayFlags = {};
	for (let i = 0; i < tokens.length; i++) {
		const token = tokens[i]!;
		if (!token.startsWith("-") || token === "-") usage(`unexpected argument '${token}'`);
		const { name, inline } = splitOption(token);
		switch (name) {
			case "-b":
			case "--bind": {
				const value = inline ?? tokens[++i];
				if (value === undefined || value === "" || (inline === undefined && value.startsWith("-"))) {
					usage(`${name} requires host:port`);
				}
				flags.bind = value;
				break;
			}
			case "--trust-proxy-headers":
				if (inline !== undefined) usage("--trust-proxy-headers does not take a value");
				flags.trustProxyHeaders = true;
				break;
			case "--no-auth":
				if (!allowNoAuth) usage("--no-auth is only valid for the gateway subcommand");
				if (inline !== undefined) usage("--no-auth does not take a value");
				flags.noAuth = true;
				break;
			default:
				usage(`unknown option '${token}'`);
		}
	}
	return flags;
}

function parseLogin(tokens: readonly string[]): AuthLiteLoginFlags {
	let provider: string | undefined;
	let control = false;
	for (const token of tokens) {
		if (token === "--control") {
			control = true;
			continue;
		}
		if (token.startsWith("-")) usage(`unknown option '${token}' for login`);
		if (provider !== undefined) {
			usage(`unexpected argument '${token}' (login takes exactly one provider)`);
		}
		provider = token;
	}
	if (provider === undefined) usage("login requires a provider id (e.g. omp-auth login anthropic)");
	return control ? { provider, control: true } : { provider };
}

/**
 * Parse `omp-auth` argv (without the executable / `bun` prefix).
 *
 * Pure: no I/O, no environment reads. Throws {@link AuthLiteUsageError} for
 * unknown subcommands, unknown options, and missing/extra positionals.
 */
export function parseAuthLiteArgs(argv: readonly string[]): AuthLiteCommand {
	const [sub, ...rest] = argv;
	if (sub === undefined) usage("missing subcommand (expected: broker, gateway, or login)");
	if (sub === "help" || HELP_FLAGS.has(sub)) {
		if (rest.length > 0) usage(`unexpected arguments after '${sub}': ${rest.join(" ")}`);
		return { kind: "help" };
	}
	if (sub !== "broker" && sub !== "gateway" && sub !== "login") {
		usage(`unknown subcommand '${sub}' (expected: broker, gateway, or login)`);
	}
	if (rest.some(token => HELP_FLAGS.has(token))) return { kind: "help" };
	switch (sub) {
		case "broker":
			return { kind: "broker", flags: parseServeFlags(rest, false) };
		case "gateway":
			return { kind: "gateway", flags: parseServeFlags(rest, true) };
		default:
			return { kind: "login", flags: parseLogin(rest) };
	}
}

/** Options for {@link runAuthLiteLogin}; storage/streams are injection seams for tests. */
export interface AuthLiteLoginOptions {
	/** Use the JSON control protocol instead of the terminal (no readline/TTY). */
	control?: boolean;
	/** Pre-opened credential store; the CLI closes only a store it opened itself. */
	storage?: AuthStorage;
	/** Login input stream. Defaults to stdin in both modes. */
	input?: NodeJS.ReadableStream;
	/** Login output stream. Defaults to stdout in both modes. */
	output?: NodeJS.WritableStream;
}

/**
 * Log in `provider` against the local credential store, reusing coding-agent's
 * OAuth flow. The URL is always opened: the relay may expose a VNC desktop
 * (see server/browser.ts). The broker's own `auth-broker login` intentionally
 * leaves browser opening off; omp-auth knows it is the relay-side login.
 *
 * Non-control mode keeps the historical terminal behavior. Control mode
 * installs {@link ControlPresentation}: every interaction is a JSON line on
 * `output`, success ends with a `result` frame, and any failure ends with an
 * `error` frame plus a non-zero exit code.
 */
export async function runAuthLiteLogin(provider: string, options: AuthLiteLoginOptions = {}): Promise<void> {
	const presentation = options.control
		? new ControlPresentation({ input: options.input, output: options.output })
		: undefined;
	let openedStore: SqliteAuthCredentialStore | undefined;
	let storage = options.storage;
	try {
		const providers = getOAuthProviders();
		const info = providers.find(candidate => candidate.id === provider);
		if (info === undefined) {
			const known = providers
				.map(candidate => candidate.id)
				.sort()
				.join(", ");
			const message = `Unknown OAuth provider '${provider}'. Known: ${known}`;
			// Control clients get the failure as JSON; humans keep the plain line.
			if (presentation) throw new Error(message);
			console.error(message);
			process.exitCode = 1;
			return;
		}
		if (!storage) {
			openedStore = await openLocalAuthCredentialStore();
			storage = new AuthStorage(openedStore);
			await storage.credentials.reload();
		}
		if (presentation) {
			const identity = await runOAuthLoginWithPresentation(storage, info.id, presentation, {
				openBrowser: true,
				signal: presentation.signal,
			});
			presentation.result(identity);
			return;
		}
		const rl = readline.createInterface({
			input: options.input ?? process.stdin,
			output: options.output ?? process.stdout,
		});
		try {
			await runTerminalOAuthLogin(rl, storage, info.id, { openBrowser: true });
		} finally {
			rl.close();
		}
	} catch (error) {
		if (presentation) {
			presentation.error(error);
			process.exitCode = 1;
			return;
		}
		throw error;
	} finally {
		presentation?.dispose();
		openedStore?.close();
	}
}

/**
 * Run `omp-auth` with the given argv (defaults to `process.argv.slice(2)`).
 * Usage errors print the help to stderr and set a non-zero exit code.
 */
export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
	let command: AuthLiteCommand;
	try {
		command = parseAuthLiteArgs(argv);
	} catch (error) {
		if (error instanceof AuthLiteUsageError) {
			process.stderr.write(`omp-auth: ${error.message}\n\n${AUTH_LITE_USAGE}\n`);
			process.exitCode = 1;
			return;
		}
		throw error;
	}
	switch (command.kind) {
		case "help":
			process.stdout.write(`${AUTH_LITE_USAGE}\n`);
			return;
		case "broker":
			await runAuthBrokerCommand({
				action: "serve",
				flags: { bind: command.flags.bind, trustProxyHeaders: command.flags.trustProxyHeaders },
			});
			return;
		case "gateway":
			await runAuthGatewayCommand({
				action: "serve",
				flags: {
					bind: command.flags.bind,
					trustProxyHeaders: command.flags.trustProxyHeaders,
					noAuth: command.flags.noAuth,
				},
			});
			return;
		case "login":
			await runAuthLiteLogin(command.flags.provider, { control: command.flags.control });
			return;
	}
}

if (import.meta.main) await main();
