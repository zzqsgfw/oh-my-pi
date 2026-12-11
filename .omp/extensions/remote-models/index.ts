/**
 * remote-models — OMP client extension for the remote-models gateway.
 *
 * Per-remote inventory drives everything: one `remotes/<id>.json` file per
 * relay under the remote home (`OMP_REMOTE_HOME`, or `~/.omp/remote-models`),
 * with the legacy single `OMP_REMOTE_CONFIG` file loaded as one remote when no
 * inventory file exists. Each remote registers its own OpenAI-compatible
 * provider and optional native Gemini provider, gets a loopback TLS proxy when
 * CA/client-certificate files are configured, model discovery with static
 * fallbacks, and an independent default-on tool bridge.
 *
 * The process-level `RemoteRuntime` owns the live state: a file watcher
 * re-applies inventory, token and certificate changes automatically (no reload
 * command), the bridge auto-connects on session start, and every session
 * (subagents included) shares the same proxies, bridges and watcher.
 *
 * Commands:
 *   /remote-models                     multi-remote status summary
 *   /remote-models status [remote]     one remote in detail (or the summary)
 *   /remote-models discovery [remote]  forced model discovery probe
 *   /remote-models connect <target> [--provider <name>]
 *                                      install/upgrade a relay over ssh or
 *                                      attach to an existing https relay, then
 *                                      apply the written inventory entry
 *   /remote-models login [remote] [provider]
 *                                      run `omp auth-broker login <provider>`
 *                                      on the relay over ssh, then refresh its
 *                                      model roster; credentials stay on the
 *                                      relay (no local OAuth)
 *   /remote-models remove <remote>     delete the remote file and unregister
 *   /remote-models bridge pause|resume|status [remote]
 *
 * Every mutation applies immediately: connect/remove reload the inventory
 * themselves, and manual file/certificate/token edits are picked up by the
 * watcher. There is deliberately no reload command. Command failures are
 * reported (UI notification + local transcript, stderr when headless) and
 * never abort the session.
 *
 * `OMP_REMOTE_STATUS=1` prints a compact multi-remote summary at extension
 * load (stderr + OMP log) for headless `omp -p` checks. Chat history, tool
 * output and credentials stay local; no token or certificate value is ever
 * printed.
 */
import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import * as path from "node:path";
import type { ExtensionAPI, ExtensionCommandContext } from "@oh-my-pi/pi-coding-agent";
import { getOAuthProviders } from "@oh-my-pi/pi-ai";
import {
	connectRemote,
	type ConnectCallbacks,
	type ConnectCertFiles,
	type ConnectOptions,
	type ConnectProgress,
	type ConnectResult,
} from "./src/connect";
import { sanitizeRelayText } from "./src/bridge/sanitize";
import { remoteHome, type RemoteEntry } from "./src/inventory";
import {
	LoginError,
	buildLoginInvocation,
	loginRemote,
	type LoginCallbacks,
	type LoginRemoteOptions,
	type LoginResult,
} from "./src/login";
import { RemoteRuntime, type RuntimeLogger } from "./src/runtime";
import { formatRuntimeStatus, formatStartupStatus } from "./src/status";

/** Seam types so tests (and embedders) can replace the onboarding modules. */
export type ConnectRemoteFn = (options: ConnectOptions, callbacks?: ConnectCallbacks) => Promise<ConnectResult>;
export type LoginRemoteFn = (options: LoginRemoteOptions, callbacks?: LoginCallbacks) => Promise<LoginResult>;

export interface RemoteModelsExtensionOptions {
	/** Replaces `connectRemote` (tests never touch real ssh/rsync/network). */
	connect?: ConnectRemoteFn;
	/** Replaces `loginRemote` (tests never touch real ssh). */
	login?: LoginRemoteFn;
}

const USAGE =
	"Usage: /remote-models [status [remote] | discovery [remote] | connect <ssh-alias|user@host|https://host> [--provider <name>] [--public-host <host>] | login [remote] [provider] | remove <remote> | bridge [status|pause|resume] [remote]]";
const CONNECT_USAGE =
	"Usage: /remote-models connect <ssh-alias|user@host|https://host> [--provider <name>] [--public-host <host>] [--egress pin|monitor] [--dry-run]\n" +
	"  attach over https also needs: --token-file <path> --ca <path> --cert <path> --key <path>\n" +
	"  first install generates its config; advanced override: --server-config <path> [--service-user <user>] [--force-provider]\n" +
	"  --egress pin generates an enforce/failClosed egress gate from the relay's observed public IP (falls back to monitor with a warning); default is monitor\n" +
	"  --dry-run runs the SSH/443/config preflight and reports the plan without uploading, installing, or writing local state";
const LOGIN_USAGE =
	"Usage: /remote-models login [remote] [provider]\n" +
	"  provider defaults to the remote's provider namespace; pass the relay's auth-broker provider id when they differ";

/** How many relay output lines are echoed into the transcript as they arrive. */
const LOGIN_TRANSCRIPT_LINE_LIMIT = 24;
/** Captured relay output kept for the final summary. */
const LOGIN_CAPTURE_CHARS = 4_000;

type ReportType = "info" | "warning" | "error";

/**
 * One runtime per remote configuration space (remote home + legacy config
 * path). Sessions and subagents inherit the same environment and therefore
 * share one runtime, its watcher, proxies and bridges.
 */
const runtimes = new Map<string, RemoteRuntime>();

function runtimeKey(env: Record<string, string | undefined>): string {
	let home: string;
	try {
		home = remoteHome(env);
	} catch {
		home = env.OMP_REMOTE_HOME?.trim() ?? "<invalid-remote-home>";
	}
	return `${home}\n${env.OMP_REMOTE_CONFIG?.trim() ?? ""}`;
}

function sharedRuntime(env: Record<string, string | undefined>, logger: RuntimeLogger): RemoteRuntime {
	const key = runtimeKey(env);
	let runtime = runtimes.get(key);
	if (runtime === undefined) {
		runtime = new RemoteRuntime({ env, logger });
		runtimes.set(key, runtime);
	}
	return runtime;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

// ---------------------------------------------------------------------------
// connect argument parsing
// ---------------------------------------------------------------------------

interface ParsedConnectArgs {
	target?: string;
	provider?: string;
	forceProvider: boolean;
	tokenFile?: string;
	certFiles: ConnectCertFiles;
	serverConfigFile?: string;
	serviceUser?: string;
	publicHost?: string;
	bridge?: "on" | "off";
	egress?: "pin" | "monitor";
	dryRun: boolean;
	error?: string;
}

/** Parse `connect <target> [--provider <name>] [attach/install flags]`. */
function parseConnectArgs(tokens: readonly string[]): ParsedConnectArgs {
	const parsed: ParsedConnectArgs = { forceProvider: false, certFiles: {}, dryRun: false };
	const certFiles: ConnectCertFiles = {};
	for (let index = 0; index < tokens.length; index++) {
		const token = tokens[index]!;
		if (token === "--force-provider") {
			parsed.forceProvider = true;
			continue;
		}
		if (token === "--dry-run") {
			parsed.dryRun = true;
			continue;
		}
		if (!token.startsWith("--") || token === "--") {
			if (parsed.target !== undefined) {
				parsed.error = `unexpected argument ${JSON.stringify(token)}`;
				return parsed;
			}
			parsed.target = token;
			continue;
		}
		const equals = token.indexOf("=");
		const flag = equals === -1 ? token : token.slice(0, equals);
		let value = equals === -1 ? undefined : token.slice(equals + 1);
		if (value === undefined) {
			const next = tokens[index + 1];
			if (next === undefined || next.startsWith("--")) {
				parsed.error = `${flag} needs a value`;
				return parsed;
			}
			value = next;
			index++;
		}
		if (value.length === 0) {
			parsed.error = `${flag} needs a value`;
			return parsed;
		}
		switch (flag) {
			case "--provider":
				parsed.provider = value;
				break;
			case "--token-file":
				parsed.tokenFile = value;
				break;
			case "--ca":
			case "--ca-file":
				certFiles.caFile = value;
				break;
			case "--cert":
			case "--cert-file":
				certFiles.certFile = value;
				break;
			case "--key":
			case "--key-file":
				certFiles.keyFile = value;
				break;
			case "--server-config":
				parsed.serverConfigFile = value;
				break;
			case "--service-user":
				parsed.serviceUser = value;
				break;
			case "--public-host":
				parsed.publicHost = value;
				break;
			case "--bridge":
				if (value !== "on" && value !== "off") {
					parsed.error = "--bridge must be on or off";
					return parsed;
				}
				parsed.bridge = value;
				break;
			case "--egress":
				if (value !== "pin" && value !== "monitor") {
					parsed.error = "--egress must be pin or monitor";
					return parsed;
				}
				parsed.egress = value;
				break;
			case "--dry-run":
				parsed.error = "--dry-run does not take a value";
				return parsed;
			default:
				parsed.error = `unknown option ${flag}`;
				return parsed;
		}
	}
	if (certFiles.caFile !== undefined || certFiles.certFile !== undefined || certFiles.keyFile !== undefined) {
		parsed.certFiles = certFiles;
	}
	return parsed;
}

/** Compact `ssh done; upload done; ...` summary of the last event per stage. */
function summarizeStages(stages: readonly ConnectProgress[]): string {
	const last = new Map<string, ConnectProgress>();
	for (const event of stages) last.set(event.stage, event);
	return [...last.values()].map(event => `${event.stage} ${event.status}`).join("; ");
}

// ---------------------------------------------------------------------------
// Extension
// ---------------------------------------------------------------------------

export default async function remoteModelsExtension(
	pi: ExtensionAPI,
	options: RemoteModelsExtensionOptions = {},
): Promise<void> {
	const connect = options.connect ?? connectRemote;
	const login = options.login ?? loginRemote;
	const runtime = sharedRuntime(process.env, {
		info: message => pi.logger.info(message),
		error: message => pi.logger.error(message),
	});
	await runtime.ensureLoaded();

	// Register the current provider specs into this session's model registry;
	// the runtime pushes later adds/removes/changes through the same binding.
	const binding = runtime.bind({
		register: (name, config) => pi.registerProvider(name, config),
		unregister: name => {
			try {
				pi.unregisterProvider(name);
			} catch {
				// A host without unregisterProvider (tests/fakes) keeps the old entry.
			}
		},
	});

	const report = (ctx: ExtensionCommandContext, text: string, type: ReportType = "info"): void => {
		if (ctx.hasUI) {
			try {
				ctx.ui.notify(text, type);
			} catch {
				// A restricted UI host may reject notifications.
			}
		} else if (type !== "info") {
			// Print/RPC mode has no notification surface; stderr keeps command
			// failures visible without entering the model context.
			process.stderr.write(`[remote-models] ${text}\n`);
		}
		try {
			pi.sendMessage(
				{
					customType: "remote-models-status",
					content: text,
					display: true,
					attribution: "user",
					// Local UI/transcript only: status text may include absolute
					// paths, so it must never enter the model context.
					excludeFromContext: true,
				},
				{ triggerTurn: false },
			);
		} catch {
			// A headless host may not expose the message queue.
		}
	};

	/** Live progress without spamming the transcript: footer status, stderr when headless. */
	const progress = (ctx: ExtensionCommandContext, label: string, text: string): void => {
		if (ctx.hasUI) {
			try {
				ctx.ui.setStatus("remote-models", `${label}: ${text}`);
			} catch {
				// Status bar not available.
			}
		} else {
			process.stderr.write(`[remote-models ${label}] ${text}\n`);
		}
	};
	const clearProgress = (ctx: ExtensionCommandContext): void => {
		if (!ctx.hasUI) return;
		try {
			ctx.ui.setStatus("remote-models", undefined);
		} catch {
			// Status bar not available.
		}
	};

	/** Append a connect stage to the transcript without feeding it to the model. */
	const logConnectEvent = (ctx: ExtensionCommandContext, event: ConnectProgress): void => {
		try {
			pi.sendMessage(
				{
					customType: "remote-models-connect-progress",
					content: `connect [${event.stage}] ${event.status}${event.message.length > 0 ? `: ${event.message}` : ""}`,
					display: true,
					attribution: "user",
					excludeFromContext: true,
				},
				{ triggerTurn: false },
			);
		} catch {
			// Headless/UI-less hosts may not expose a message queue.
		}
	};

	const reportStatus = async (ctx: ExtensionCommandContext, filter: string | undefined, force: boolean) => {
		await runtime.ensureLoaded();
		// Status refreshes the model rosters (cache-respecting); `discovery`
		// forces a probe. Neither prints token or certificate material.
		await runtime.refreshModels(filter, { force });
		const result = formatRuntimeStatus(runtime.statusView(), {
			...(filter === undefined ? {} : { remote: filter }),
			detail: force || filter !== undefined,
		});
		report(ctx, result.lines.join("\n"), result.ok ? "info" : "warning");
	};

	// -----------------------------------------------------------------------
	// connect
	// -----------------------------------------------------------------------

	const handleConnect = async (tokens: readonly string[], ctx: ExtensionCommandContext): Promise<void> => {
		const parsed = parseConnectArgs(tokens);
		if (parsed.error !== undefined) {
			report(ctx, `remote-models connect: ${parsed.error}\n${CONNECT_USAGE}`, "warning");
			return;
		}
		if (parsed.target === undefined) {
			report(ctx, CONNECT_USAGE, "warning");
			return;
		}
		await runtime.ensureLoaded();

		const stages: ConnectProgress[] = [];
		let currentStage: ConnectProgress["stage"] = "ssh";
		const startedAt = Date.now();
		const onProgress = (event: ConnectProgress): void => {
			stages.push(event);
			currentStage = event.stage;
			const detail = event.message.length > 0 ? ` — ${event.message}` : "";
			progress(ctx, "connect", `${event.stage}: ${event.status}${detail}`);
			logConnectEvent(ctx, event);
		};
		const heartbeat = setInterval(() => {
			const seconds = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
			progress(ctx, "connect", `${currentStage} still running (${seconds}s)`);
			if (seconds > 0 && seconds % 10 === 0) {
				logConnectEvent(ctx, { stage: currentStage, status: "start", message: `still running (${seconds}s)` });
			}
		}, 1000);

		const connectOptions: ConnectOptions = {
			target: parsed.target,
			env: process.env,
			...(parsed.provider === undefined ? {} : { provider: parsed.provider }),
			...(parsed.forceProvider ? { forceProvider: true } : {}),
			...(parsed.tokenFile === undefined ? {} : { tokenFile: parsed.tokenFile }),
			...(Object.keys(parsed.certFiles).length === 0 ? {} : { certFiles: parsed.certFiles }),
			...(parsed.serverConfigFile === undefined ? {} : { serverConfigFile: parsed.serverConfigFile }),
			...(parsed.serviceUser === undefined ? {} : { serviceUser: parsed.serviceUser }),
			...(parsed.publicHost === undefined ? {} : { publicHost: parsed.publicHost }),
			...(parsed.bridge === undefined ? {} : { installTools: parsed.bridge === "on" }),
			...(parsed.egress === undefined ? {} : { egress: parsed.egress }),
			...(parsed.dryRun ? { dryRun: true } : {}),
		};

		let result: ConnectResult;
		try {
			// No requestPassword callback: OMP input is never used to collect a
			// password. The connect module then fails with an ssh-copy-id hint,
			// or the user's own ssh client handles the prompt outside OMP.
			result = await connect(connectOptions, { onProgress });
		} catch (error) {
			clearInterval(heartbeat);
			clearProgress(ctx);
			const message = errorMessage(error);
			pi.logger.error(`[remote-models] connect failed: ${message}`);
			report(ctx, `remote-models connect: FAILED\n  ${message}`, "error");
			return;
		}
		clearInterval(heartbeat);
		clearProgress(ctx);
		// The module returns the authoritative history even when the callback
		// was never invoked for the failing stage.
		const history = result.stages.length > 0 ? result.stages : stages;

		if (!result.ok) {
			const lines = [
				`remote-models connect: FAILED${result.errorCode === undefined ? "" : ` (${result.errorCode})`}`,
				`  ${result.error ?? "unknown error"}`,
			];
			if (result.rolledBack === true) lines.push("  rolled back: previous local/remote state restored");
			for (const event of history) {
				lines.push(`  ${event.stage} ${event.status}: ${event.message}`);
			}
			pi.logger.error(`[remote-models] connect failed: ${result.error ?? "unknown error"}`);
			// Nothing was written and nothing is applied on this path.
			report(ctx, lines.join("\n"), "error");
			return;
		}

		if (result.dryRun === true) {
			const lines = [`remote-models connect: DRY RUN (${result.mode}) - no changes made`];
			lines.push(`  remote: ${result.remoteId} (provider ${result.provider})`);
			if (result.baseUrl.length > 0) lines.push(`  endpoint: ${result.baseUrl}`);
			for (const item of result.plan ?? []) lines.push(`  ${item}`);
			const stageSummary = summarizeStages(history);
			if (stageSummary.length > 0) lines.push(`  stages: ${stageSummary}`);
			for (const warning of result.warnings) lines.push(`  warning: ${warning}`);
			// No inventory was written and nothing is applied in a dry run.
			report(ctx, lines.join("\n"), result.warnings.length === 0 ? "info" : "warning");
			return;
		}

		// connectRemote wrote remotes/<id>.json only after health passed; apply
		// it now instead of waiting for the watcher's debounce.
		const warnings = [...result.warnings];
		let applied = true;
		try {
			const outcome = await runtime.reload("connect");
			if (!outcome.ok) {
				applied = false;
				warnings.push(
					`inventory applied with issues: ${outcome.rejected ?? outcome.issues[0]?.error ?? "see /remote-models status"}`,
				);
			}
		} catch (error) {
			applied = false;
			warnings.push(`inventory reload failed: ${errorMessage(error)}`);
		}
		await runtime.refreshModels(result.remoteId, { force: true }).catch(() => {});

		const view = runtime.statusView().remotes.find(remote => remote.id === result.remoteId);
		for (const failure of [
			view?.providerError,
			view?.proxyError,
			view?.staleError,
			view?.gemini?.error,
			view?.gemini?.proxyError,
		]) {
			if (failure !== undefined) {
				applied = false;
				warnings.push(failure);
			}
		}
		const models = view === undefined ? 0 : view.models.cached + view.models.static;
		const lines = [`remote-models connect: ${applied ? "OK" : "APPLIED WITH WARNINGS"} (${result.mode})`];
		lines.push(`  remote: ${result.remoteId} (provider ${result.provider})`);
		lines.push(`  endpoint: ${result.baseUrl}`);
		if (result.remoteFile !== undefined) lines.push(`  file: remotes/${path.basename(result.remoteFile)}`);
		if (result.health !== undefined) {
			lines.push(
				`  health: healthz ok; ${result.health.ready ? "upstreams ready" : "upstreams not ready"}; ${result.health.models} model(s) reported`,
			);
		}
		const stageSummary = summarizeStages(history);
		if (stageSummary.length > 0) lines.push(`  stages: ${stageSummary}`);
		lines.push(`  models: ${models} available`);
		for (const warning of warnings) lines.push(`  warning: ${warning}`);
		report(ctx, lines.join("\n"), applied && warnings.length === 0 ? "info" : "warning");
	};

	// -----------------------------------------------------------------------
	// login
	// -----------------------------------------------------------------------

	const resolveLoginTarget = (
		tokens: readonly string[],
	): { entry?: RemoteEntry; provider?: string; error?: string } => {
		if (tokens.length > 2) return { error: LOGIN_USAGE };
		const entries = runtime.remoteEntries();
		const ids = entries.map(entry => entry.id).join(", ");
		const [first, second] = tokens;
		if (first !== undefined && second !== undefined) {
			const entry = runtime.remoteEntry(first);
			if (entry === undefined) {
				return { error: `remote "${first}" does not exist${ids.length === 0 ? "" : ` (remotes: ${ids})`}` };
			}
			return { entry, provider: second };
		}
		if (first !== undefined) {
			const entry = runtime.remoteEntry(first);
			if (entry !== undefined) return { entry, provider: entry.provider };
			if (entries.length === 0) return { error: "no remotes configured; run /remote-models connect first" };
			if (entries.length === 1) return { entry: entries[0], provider: first };
			return {
				error: `remote "${first}" does not exist (remotes: ${ids}); pass <remote> <provider> explicitly`,
			};
		}
		if (entries.length === 0) return { error: "no remotes configured; run /remote-models connect first" };
		if (entries.length > 1) {
			return { error: `multiple remotes configured (${ids}); specify one: /remote-models login <remote> [provider]` };
		}
		return { entry: entries[0], provider: entries[0]!.provider };
	};

	const handleLogin = async (tokens: readonly string[], ctx: ExtensionCommandContext): Promise<void> => {
		await runtime.ensureLoaded();
		const target = resolveLoginTarget(tokens);
		if (target.error !== undefined || target.entry === undefined) {
			report(ctx, target.error ?? LOGIN_USAGE, "warning");
			return;
		}
		const entry = target.entry;
		const provider = target.provider ?? entry.provider;

		let displayCommand: string;
		try {
			displayCommand = buildLoginInvocation({ remote: entry, provider }).displayCommand;
		} catch (error) {
			report(ctx, `remote-models login: ${errorMessage(error)}`, "error");
			return;
		}

		const captured: string[] = [];
		let capturedChars = 0;
		let reported = 0;
		const emit = (line: string): void => {
			const clean = sanitizeRelayText(
				line.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/\x1b\][^\x07]*\x07/g, ""),
				400,
			).trimEnd();
			if (clean.length === 0) return;
			captured.push(clean);
			capturedChars += clean.length;
			while (capturedChars > LOGIN_CAPTURE_CHARS && captured.length > 1) {
				capturedChars -= captured.shift()!.length;
			}
			progress(ctx, "login", clean.length > 160 ? `${clean.slice(0, 157)}...` : clean);
			// Relay-side prompts (device URL/code) also belong in the local
			// transcript so the user can scroll back to them.
			if (reported < LOGIN_TRANSCRIPT_LINE_LIMIT) {
				reported++;
				report(ctx, clean);
			}
		};
		const forward = (stream: "stdout" | "stderr") => {
			let rest = "";
			return {
				push(chunk: string): void {
					const lines = `${rest}${chunk}`.split(/\r?\n/);
					rest = lines.pop() ?? "";
					for (const line of lines) {
						if (line.trim().length === 0) continue;
						emit(stream === "stderr" ? `stderr: ${line}` : line);
					}
				},
				flush(): void {
					if (rest.trim().length > 0) emit(stream === "stderr" ? `stderr: ${rest}` : rest);
					rest = "";
				},
			};
		};
		const stdout = forward("stdout");
		const stderr = forward("stderr");

		report(ctx, `remote-models login: running ${displayCommand}`);
		let result: LoginResult;
		try {
			result = await login(
				{ remote: entry, provider },
				{
					onStdout: chunk => stdout.push(chunk),
					onStderr: chunk => stderr.push(chunk),
					onSuccess: async loginResult => {
						// Model catalog may have changed with the new relay login;
						// refresh it now so this remote's status is current.
						await runtime.refreshModels(loginResult.remoteId, { force: true });
					},
				},
			);
		} catch (error) {
			clearProgress(ctx);
			stdout.flush();
			stderr.flush();
			const message = errorMessage(error);
			const cancelled = error instanceof LoginError && error.name === "LoginCancelledError";
			pi.logger.error(`[remote-models] login failed for "${entry.id}": ${message}`);
			const lines = [`remote-models login: ${cancelled ? "CANCELLED" : "FAILED"} (remote "${entry.id}")`, `  ${message}`];
			if (captured.length > 0) {
				lines.push("  relay output:");
				for (const line of captured) lines.push(`    ${line}`);
			}
			report(ctx, lines.join("\n"), cancelled ? "warning" : "error");
			return;
		}
		clearProgress(ctx);
		stdout.flush();
		stderr.flush();

		const view = runtime.statusView().remotes.find(remote => remote.id === entry.id);
		const models = view === undefined ? 0 : view.models.cached + view.models.static;
		const lines = [`remote-models login: OK (remote "${entry.id}", provider "${result.provider}")`];
		lines.push(`  command: ${result.invocation.displayCommand}`);
		lines.push(`  models: ${models} available`);
		if (captured.length > 0) {
			lines.push("  relay output:");
			for (const line of captured) lines.push(`    ${line}`);
		}
		report(ctx, lines.join("\n"));
	};

	// -----------------------------------------------------------------------
	// bridge / remove / status
	// -----------------------------------------------------------------------

	const handleBridgeCommand = async (
		action: string,
		remoteId: string | undefined,
		ctx: ExtensionCommandContext,
	): Promise<void> => {
		await runtime.ensureLoaded();
		let lines: string[];
		switch (action) {
			case "status":
				lines = runtime.bridgeStatus(remoteId);
				break;
			case "pause":
			case "stop":
			case "disconnect":
				lines = runtime.pauseBridge(remoteId);
				break;
			case "resume":
			case "start":
			case "connect":
				lines = runtime.resumeBridge(remoteId);
				break;
			default:
				report(ctx, "Usage: /remote-models bridge [status|pause|resume] [remote]", "warning");
				return;
		}
		report(ctx, `remote-models bridge\n${lines.map(line => `  ${line}`).join("\n")}`);
	};

	const handleRemove = async (remoteId: string | undefined, ctx: ExtensionCommandContext): Promise<void> => {
		if (remoteId === undefined) {
			report(ctx, "Usage: /remote-models remove <remote>", "warning");
			return;
		}
		await runtime.ensureLoaded();
		const result = await runtime.remove(remoteId);
		if (result.ok) {
			const text =
				result.warning === undefined
					? `remote-models: removed "${remoteId}" and unregistered its providers`
					: `remote-models: removed "${remoteId}" and unregistered its providers\n  WARNING: ${result.warning}`;
			report(ctx, text, result.warning === undefined ? "info" : "warning");
			return;
		}
		report(ctx, `remote-models remove: ${result.error}`, "warning");
	};

	/**
	 * Slash-command argument completion. Without this hook OMP falls back to
	 * filesystem completion after the command word, which is why `/remote-models c`
	 * showed unrelated file names instead of subcommands.
	 */
	/**
	 * SSH host aliases from ~/.ssh/config. The completion hook is synchronous,
	 * so this is a small cached reader; OMP's native ssh-config capability uses
	 * the same file but exposes an async loader.
	 */
	let sshHostCache: { mtimeMs: number; hosts: Array<{ value: string; label: string; description: string }> } | undefined;
	const sshHostCompletions = (prefix: string) => {
		const configPath = path.join(homedir(), ".ssh", "config");
		try {
			const mtimeMs = statSync(configPath).mtimeMs;
			if (sshHostCache?.mtimeMs !== mtimeMs) {
				const hosts: Array<{ value: string; label: string; description: string }> = [];
				let blockHosts: string[] = [];
				let hostName: string | undefined;
				let user: string | undefined;
				let port: string | undefined;
				const flush = (): void => {
					for (const name of blockHosts) {
						const target = [user, hostName].filter(Boolean).join("@");
						hosts.push({
							value: name,
							label: name,
							description: target.length > 0 ? `${target}${port === undefined ? "" : `:${port}`}` : "SSH config host",
						});
					}
					blockHosts = [];
					hostName = undefined;
					user = undefined;
					port = undefined;
				};
				for (const line of readFileSync(configPath, "utf8").split(/\r?\n/)) {
					const match = /^\s*([A-Za-z]+)\s*=?\s*(.*)$/.exec(line);
					if (!match) continue;
					const key = match[1]!.toLowerCase();
					const value = match[2]!.trim();
					if (key === "host") {
						flush();
						blockHosts = value.split(/\s+/).filter(name => name.length > 0 && !name.startsWith("!") && !/[*?[]/.test(name));
					} else if (blockHosts.length > 0 && key === "hostname") hostName = value;
					else if (blockHosts.length > 0 && key === "user") user = value;
					else if (blockHosts.length > 0 && key === "port") port = value;
				}
				flush();
				const seen = new Set<string>();
				sshHostCache = { mtimeMs, hosts: hosts.filter(host => (seen.has(host.value) ? false : (seen.add(host.value), true))) };
			}
		} catch {
			return [];
		}
		const head = prefix.toLowerCase();
		return (sshHostCache?.hosts ?? []).filter(host => host.value.toLowerCase().startsWith(head));
	};

	const remoteModelsCompletions = (prefix: string) => {
		const tokens = prefix.trim().split(/\s+/).filter(Boolean);
		const first = (tokens[0] ?? "").toLowerCase();
		const endsWithSpace = /\s$/.test(prefix);
		const subcommands = [
			{ value: "status ", label: "status", description: "Show remote connection, models, bridge and warnings" },
			{ value: "discovery ", label: "discovery", description: "Force a model catalog refresh" },
			{ value: "connect ", label: "connect", description: "Attach or install a relay: ssh-alias, user@host, or https://host" },
			{ value: "login ", label: "login", description: "Run auth-broker login on the selected relay" },
			{ value: "remove ", label: "remove", description: "Remove a locally configured remote" },
			{ value: "bridge ", label: "bridge", description: "Inspect or pause/resume the tool bridge" },
		];
		// The TUI applies an argument completion by replacing the whole argument
		// prefix, not just the token under the cursor. Values must therefore
		// include the subcommand (`connect host-uk `), otherwise accepting a host
		// turns `/remote-models connect ` into `/remote-models host-uk`.
		if (tokens.length <= 1 && !endsWithSpace) {
			return subcommands.filter(item => item.label.startsWith(first));
		}
		if (first === "connect" && !tokens.slice(1).some(token => token.startsWith("--"))) {
			const targetPrefix = tokens.length === 1 ? "" : (tokens[1] ?? "");
			if (tokens.length > 2 || (tokens.length === 2 && endsWithSpace)) return null;
			return sshHostCompletions(targetPrefix).map(host => ({
				value: `connect ${host.value} `,
				label: host.label,
				description: host.description,
			}));
		}
		if (first === "bridge" && tokens.length <= 2) {
			const head = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			return [
				{ value: "bridge status ", label: "status", description: "Bridge state, policy and pause status" },
				{ value: "bridge pause ", label: "pause", description: "Stop bridge execution until resumed" },
				{ value: "bridge resume ", label: "resume", description: "Resume a paused bridge" },
			].filter(item => item.label.startsWith(head));
		}
		if ((first === "status" || first === "discovery" || first === "remove") && tokens.length <= 2) {
			const head = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			try {
				return runtime
					.statusView()
					.remotes.filter(remote => remote.id.toLowerCase().startsWith(head))
					.map(remote => ({ value: `${first} ${remote.id} `, label: remote.id, description: remote.provider }));
			} catch {
				return [];
			}
		}
		if (first === "login" && tokens.length <= 3) {
			// login [remote] [provider]. The credential target is an auth-broker
			// provider, not a model id. With a single relay the handler also
			// accepts the provider-first form, so surface providers directly at
			// the first argument too.
			let remotes: Array<{ id: string; provider: string }> = [];
			try {
				remotes = runtime.statusView().remotes.map(remote => ({ id: remote.id, provider: remote.provider }));
			} catch {
				remotes = [];
			}
			const providers = (() => {
				try {
					return getOAuthProviders()
						.filter(provider => provider.available)
						.map(provider => ({ id: provider.id, name: provider.name }));
				} catch {
					return [];
				}
			})();
			const providerItems = (head: string, remoteId?: string) =>
				providers
					.filter(provider => provider.id.toLowerCase().startsWith(head) || provider.name.toLowerCase().startsWith(head))
					.map(provider => ({
						value: remoteId === undefined ? `login ${provider.id} ` : `login ${remoteId} ${provider.id} `,
						label: provider.id,
						description: provider.name,
					}));
			const remoteHead = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			if (tokens.length === 1) {
				const remoteItems = remotes
					.filter(remote => remote.id.toLowerCase().startsWith(remoteHead))
					.map(remote => ({ value: `login ${remote.id} `, label: remote.id, description: `relay (provider ${remote.provider})` }));
				// Provider-first is unambiguous only with one relay.
				if (remotes.length !== 1) return remoteItems;
				const remote = remotes[0]!;
				return [
					...remoteItems,
					...providerItems(remoteHead).map(item => ({
						...item,
						description: `${item.description} via ${remote.id}`,
					})),
				];
			}
			if (tokens.length === 2 && !endsWithSpace) {
				const remoteItems = remotes
					.filter(remote => remote.id.toLowerCase().startsWith(remoteHead))
					.map(remote => ({ value: `login ${remote.id} `, label: remote.id, description: `relay (provider ${remote.provider})` }));
				if (remotes.length !== 1) return remoteItems;
				const remote = remotes[0]!;
				return [
					...remoteItems,
					...providerItems(remoteHead).map(item => ({
						...item,
						description: `${item.description} via ${remote.id}`,
					})),
				];
			}
			const remoteId = tokens[1];
			if (remoteId === undefined) return null;
			const providerHead = tokens.length === 3 && !endsWithSpace ? (tokens[2] ?? "").toLowerCase() : "";
			return providerItems(providerHead, remoteId);
		}
		return null;
	};

	pi.registerCommand("remote-models", {
		description:
			"remote-models gateway: connect, login, multi-remote status, discovery, remove, tool bridge pause/resume",
		getArgumentCompletions: remoteModelsCompletions,
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			const sub = parts[0]?.toLowerCase() || "status";
			try {
				switch (sub) {
					case "status":
						await reportStatus(ctx, parts[1], false);
						return;
					case "discovery":
						await reportStatus(ctx, parts[1], true);
						return;
					case "connect":
						await handleConnect(parts.slice(1), ctx);
						return;
					case "login":
						await handleLogin(parts.slice(1), ctx);
						return;
					case "remove":
						await handleRemove(parts[1], ctx);
						return;
					case "bridge":
						await handleBridgeCommand(parts[1]?.toLowerCase() || "status", parts[2], ctx);
						return;
					default:
						report(ctx, USAGE, "warning");
						return;
				}
			} catch (error) {
				// A failed command must never take the session down.
				clearProgress(ctx);
				const message = errorMessage(error);
				pi.logger.error(`[remote-models] ${sub} failed: ${message}`);
				report(ctx, `remote-models ${sub}: FAILED\n  ${message}`, "error");
			}
		},
	});

	pi.on("session_start", async () => {
		// First session starts the watcher and the default-on bridges; later
		// sessions join the same process-level runtime.
		await runtime.sessionStart();
	});

	pi.on("session_shutdown", async () => {
		binding.dispose();
		await runtime.sessionShutdown();
	});

	if (process.env.OMP_REMOTE_STATUS === "1" && runtime.claimStartupReport()) {
		// Explicit opt-in so a normal session never pays for a startup probe;
		// subagent sessions reuse the process-wide result instead of re-probing.
		try {
			const result = formatStartupStatus(runtime.statusView());
			const text = result.lines.join("\n");
			process.stderr.write(`${text}\n`);
			pi.logger.info(`[remote-models] startup status ${result.ok ? "ok" : "degraded"}\n${text}`);
		} catch (error) {
			const message = errorMessage(error);
			process.stderr.write(`remote-models status: FAILED\n  ${message}\n`);
			pi.logger.error(`[remote-models] startup status failed: ${message}`);
		}
	}
}
