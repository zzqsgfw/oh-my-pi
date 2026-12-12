#!/usr/bin/env bun
/**
 * `omp-auth` — minimal auth-only build of omp.
 *
 * The binary answers exactly three verbs by delegating to the existing
 * coding-agent CLI handlers (no business logic is re-implemented here):
 *
 *   omp-auth broker  [--bind=host:port] [--trust-proxy-headers]
 *   omp-auth gateway [--bind=host:port] [--trust-proxy-headers] [--no-auth]
 *   omp-auth login   <provider>
 *
 * The imports are relative source imports so the bundle is built from the
 * business source in this workspace without adding a package.json dependency
 * on `@oh-my-pi/pi-coding-agent`.
 */

import * as readline from "node:readline";
import { AuthStorage, getOAuthProviders } from "@oh-my-pi/pi-ai";
import { openLocalAuthCredentialStore } from "@oh-my-pi/pi-ai/auth-broker";
import { runAuthBrokerCommand } from "../../../coding-agent/src/cli/auth-broker-cli";
import { runAuthGatewayCommand } from "../../../coding-agent/src/cli/auth-gateway-cli";
import { runTerminalOAuthLogin } from "../../../coding-agent/src/cli/oauth-terminal";

export const AUTH_LITE_USAGE = `omp-auth — minimal auth-only build (auth broker, auth gateway, provider login)

Usage:
  omp-auth broker  [--bind=host:port] [--trust-proxy-headers]
  omp-auth gateway [--bind=host:port] [--trust-proxy-headers] [--no-auth]
  omp-auth login   <provider>
  omp-auth help

Commands:
  broker   Serve the credential vault (auth broker).
  gateway  Serve the auth-injecting forward proxy (auth gateway).
  login    Run the OAuth login flow for <provider> against the local store.

Options:
  -b, --bind=host:port    Listen address for broker / gateway.
  --trust-proxy-headers   Trust forwarded peer-IP headers from a reverse proxy.
  --no-auth               Gateway only: disable inbound bearer-token auth.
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

/** Pure parse result — one variant per `omp-auth` subcommand. */
export type AuthLiteCommand =
	| { kind: "help" }
	| { kind: "broker"; flags: AuthLiteBrokerFlags }
	| { kind: "gateway"; flags: AuthLiteGatewayFlags }
	| { kind: "login"; flags: { provider: string } };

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

function parseLogin(tokens: readonly string[]): { provider: string } {
	let provider: string | undefined;
	for (const token of tokens) {
		if (token.startsWith("-")) usage(`unknown option '${token}' for login`);
		if (provider !== undefined) {
			usage(`unexpected argument '${token}' (login takes exactly one provider)`);
		}
		provider = token;
	}
	if (provider === undefined) usage("login requires a provider id (e.g. omp-auth login anthropic)");
	return { provider };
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

/**
 * Login reuses coding-agent's terminal OAuth flow but always asks it to open
 * the URL: the relay may expose a VNC desktop (see server/browser.ts). The
 * broker's own `auth-broker login` intentionally leaves browser opening off;
 * omp-auth knows it is the relay-side login.
 */
async function runLogin(provider: string): Promise<void> {
	const providers = getOAuthProviders();
	const info = providers.find(candidate => candidate.id === provider);
	if (info === undefined) {
		const known = providers.map(candidate => candidate.id).sort().join(", ");
		console.error(`Unknown OAuth provider '${provider}'. Known: ${known}`);
		process.exitCode = 1;
		return;
	}
	const store = await openLocalAuthCredentialStore();
	const storage = new AuthStorage(store);
	await storage.credentials.reload();
	const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
	try {
		await runTerminalOAuthLogin(rl, storage, info.id, { openBrowser: true });
	} finally {
		rl.close();
		store.close();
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
			await runLogin(command.flags.provider);
			return;
	}
}

if (import.meta.main) await main();
