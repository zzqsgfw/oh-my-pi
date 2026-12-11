/**
 * `/ip-gate` command logic.
 *
 * Host-side and UI-agnostic: the built-in slash command, the RPC/ACP printers,
 * and tests all call `runGateCommand` with a tiny output/confirm surface. The
 * gate process is only reached through `HostClient`; config only through
 * `ConfigStore`. Nothing here imports the coding-agent, so the gate package
 * stays a leaf workspace dependency.
 *
 * `update` requires or enters `dry-run`, opens a tuning session (draft +
 * one-shot apply token), and hands the session facts back so the slash command
 * can send the `ip-gate-tuning` skill prompt. Its finalizer consumes that
 * session and, after the same integrity + full-check validation as `on`,
 * auto-enables the gate unless the update was started with `--stay-dry-run`.
 * `on` still validates the live config and a full egress/purity/DNS check, then
 * requires an explicit user confirmation.
 */

import * as fs from "node:fs/promises";
import type { ConfigStore, GateDraft, HostClient, LoadedGateConfig, TuningSession } from "../shared/interfaces";
import type { GatePaths } from "../shared/paths";
import { resolveGatePaths } from "../shared/paths";
import { refusalMessage } from "../shared/refusal";
import { SYSTEM_CLOCK } from "../shared/types";
import type { Clock, FullCheck, GateConfig, GateMode, GateState, GateVerdict } from "../shared/types";
import { createHostClient } from "./client";
import { GateConfigError, createFileConfigStore } from "./config";
import { addTrustedProviders, readGateAllowlist, removeTrustedProviders, resolveGateAllowlistPath } from "./allowlist";

export const GATE_COMMAND_NAMES = ["status", "update", "dry-run", "off", "on", "allow"] as const;
export type GateCommandName = (typeof GATE_COMMAND_NAMES)[number];

export const GATE_COMMAND_USAGE =
	"Usage: /ip-gate [status|update|dry-run|off|on]\n" +
	"  status   read gate state (no model call)\n" +
	"  update   enter dry-run, tune DNS, then auto-enable unless --stay-dry-run\n" +
	"  dry-run  run checks and record metrics; never refuse\n" +
	"  off      pure forwarding; the gate does not affect provider traffic\n" +
	"  on       refuse traffic that fails egress/purity checks (asks first)\n" +
	"  allow    manage trusted providers that skip egress/purity checks";

/** Output surface a slash-command host provides to the gate commands. */
export interface GateCommandOutput {
	output(text: string): void | Promise<void>;
	/** Titled read-only panel; hosts without one fall back to `output`. */
	report?(title: string, text: string): void;
	/** Interactive confirmation; absent in non-TUI hosts, where `on` is refused. */
	confirm?(title: string, message: string): Promise<boolean>;
}

export interface GateIntegrityStatus {
	ok: boolean;
	signed?: boolean;
	reasons: string[];
}

export interface GateCommandOptions {
	paths?: GatePaths;
	store?: ConfigStore;
	/** Pre-built client (tests); skips URL/token resolution. */
	client?: HostClient;
	gateUrl?: string;
	adminToken?: string;
	clientFactory?: (baseUrl: string, token: string | undefined) => HostClient;
	env?: Record<string, string | undefined>;
	clock?: Clock;
	/** Integrity override; defaults to `FileConfigStore.verifyIntegrity`. */
	verifyIntegrity?: () => Promise<GateIntegrityStatus>;
	requestTimeoutMs?: number;
	/** `/ip-gate update` finalizer target; defaults to `on`. */
	updateFinishMode?: "on" | "dry-run";
	/** `/ip-gate allow` action; bare allow lists the current file. */
	allowAction?: "list" | "add" | "remove";
	allowProviders?: string[];
}

/** Everything the slash command needs to render the tuning skill prompt. */
export interface GateTuningPlan {
	session: TuningSession;
	draftPath: string;
	config: GateConfig;
	configPath: string;
	gateUrl: string;
	mode: GateMode;
	previousMode: GateMode;
	/** What the finalizer targets after tuning: auto-on unless --stay-dry-run. */
	finishMode: "on" | "dry-run";
}

export type GateCommandResult =
	| { status: "handled" }
	| { status: "tuning"; tuning: GateTuningPlan }
	| { status: "failed" };

const HANDLED: GateCommandResult = { status: "handled" };
const FAILED: GateCommandResult = { status: "failed" };

interface CommandEnvironment {
	paths: GatePaths;
	store: ConfigStore;
	clock: Clock;
	env: Record<string, string | undefined>;
	options: GateCommandOptions;
}

function createEnvironment(options: GateCommandOptions): CommandEnvironment {
	const env = options.env ?? (process.env as Record<string, string | undefined>);
	const clock = options.clock ?? SYSTEM_CLOCK;
	const paths = options.paths ?? resolveGatePaths({ env });
	return {
		paths,
		store: options.store ?? createFileConfigStore({ paths, clock }),
		clock,
		env,
		options,
	};
}

function describeError(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function gateUrlForPort(port: number): string {
	return `http://127.0.0.1:${port}`;
}

function gateUrlFor(environment: CommandEnvironment, config: LoadedGateConfig | null): string | undefined {
	const explicit = environment.options.gateUrl?.trim();
	if (explicit) return explicit;
	const fromEnv = environment.env.OMP_GATE_URL?.trim();
	if (fromEnv) return fromEnv;
	return config ? gateUrlForPort(config.config.gate.port) : undefined;
}

async function readAdminToken(filePath: string): Promise<string | undefined> {
	try {
		const token = (await fs.readFile(filePath, "utf8")).trim();
		return token.length > 0 ? token : undefined;
	} catch {
		return undefined;
	}
}

async function createClient(
	environment: CommandEnvironment,
	config: LoadedGateConfig | null,
): Promise<HostClient | undefined> {
	if (environment.options.client) return environment.options.client;
	const url = gateUrlFor(environment, config);
	if (!url) return undefined;
	const token = environment.options.adminToken ?? (await readAdminToken(environment.paths.adminTokenPath));
	if (environment.options.clientFactory) return environment.options.clientFactory(url, token);
	return createHostClient({
		baseUrl: url,
		token,
		timeoutMs: environment.options.requestTimeoutMs ?? 30_000,
	});
}

async function say(runtime: GateCommandOutput, text: string): Promise<void> {
	// Multi-line diagnostics use the report panel where the host has one; a
	// status line would collapse them into a single truncated row.
	if (text.includes("\n") && runtime.report) runtime.report("IP gate", text);
	else await runtime.output(text);
}

async function report(runtime: GateCommandOutput, text: string): Promise<void> {
	if (runtime.report) runtime.report("IP gate", text);
	else await runtime.output(text);
}

async function loadConfigOrReport(
	environment: CommandEnvironment,
	runtime: GateCommandOutput,
): Promise<LoadedGateConfig | null> {
	try {
		return await environment.store.load();
	} catch (error) {
		const hint =
			error instanceof GateConfigError && error.code === "missing"
				? ` (create ${environment.paths.configPath}; the launcher only starts when the file exists)`
				: "";
		await say(runtime, `ip-gate: cannot load config: ${describeError(error)}${hint}`);
		return null;
	}
}

async function readStateOrReport(
	client: HostClient,
	runtime: GateCommandOutput,
	url: string | undefined,
): Promise<GateState | null> {
	try {
		return await client.state();
	} catch (error) {
		await say(
			runtime,
			`ip-gate: cannot reach the gate${url ? ` at ${url}` : ""}: ${describeError(error)}. ` +
				"Start OMP through the gate launcher or check `docker logs omp-gate-container`.",
		);
		return null;
	}
}

async function checkIntegrity(environment: CommandEnvironment): Promise<GateIntegrityStatus | null> {
	if (environment.options.verifyIntegrity) return environment.options.verifyIntegrity();
	const store = environment.store as ConfigStore & { verifyIntegrity?: () => Promise<GateIntegrityStatus> };
	if (typeof store.verifyIntegrity !== "function") return null;
	try {
		return await store.verifyIntegrity();
	} catch (error) {
		return { ok: false, reasons: [describeError(error)] };
	}
}

/* ------------------------------------------------------------------------- */
/* Formatting                                                                 */
/* ------------------------------------------------------------------------- */

function formatFlags(flags: {
	proxy: boolean | null;
	vpn: boolean | null;
	tor: boolean | null;
	abuser: boolean | null;
	hosting: boolean | null;
}): string {
	const active = Object.entries(flags)
		.filter(([, value]) => value === true)
		.map(([key]) => key);
	return active.length > 0 ? active.join(",") : "none";
}

function formatPurity(check: FullCheck): string[] {
	const lines: string[] = [];
	const purity = check.purity;
	if (!purity) return lines;
	if (purity.cdnping) {
		const source = purity.cdnping;
		lines.push(
			`  cdnping: ${source.countryCode || "?"} risk=${source.risk ?? "?"} flags=${formatFlags(source.flags)}`,
		);
	}
	if (purity.ip125) {
		const source = purity.ip125;
		lines.push(`  ip125: ${source.countryCode || "?"} risk=${source.risk ?? "?"} flags=${formatFlags(source.flags)}`);
	}
	if (purity.risk) {
		const risk = purity.risk;
		lines.push(
			`  ip.net.coffee: trust=${risk.trustScore ?? "?"} country=${risk.countryCode || "?"} ` +
				`vpn=${risk.isVpn === true} proxy=${risk.isProxy === true} tor=${risk.isTor === true} ` +
				`datacenter=${risk.isDatacenter === true}`,
		);
	}
	if (purity.errors.length > 0) lines.push(`  purity errors: ${purity.errors.join("; ")}`);
	return lines;
}

function formatCheck(check: FullCheck | null, verdict: GateVerdict | null): string[] {
	if (!check && !verdict) return ["last check: none"];
	const lines: string[] = [];
	if (verdict) {
		const reason = verdict.reason ? ` (${verdict.reason}: ${refusalMessage(verdict.reason)})` : "";
		lines.push(`last check: ${verdict.ok ? "ok" : `failed${reason}`} at ${verdict.checkedAt}`);
		for (const problem of verdict.problems.slice(0, 6)) lines.push(`  - ${problem}`);
		if (verdict.problems.length > 6) lines.push(`  - … ${verdict.problems.length - 6} more`);
	} else if (check) {
		lines.push(`last check: ${check.at}`);
	}
	if (check) {
		const traces = Object.entries(check.traces)
			.filter(([, trace]) => trace !== undefined)
			.map(([key, trace]) => `${key}=${trace?.loc || "?"}@${trace?.ip || "?"}`);
		if (traces.length > 0) lines.push(`  traces: ${traces.join(", ")}`);
		lines.push(...formatPurity(check));
		if (check.dns) {
			lines.push(
				`  dns: ${check.dns.resolvers.length} resolver(s), CN=${check.dns.hasChinaResolver ? "yes" : "no"}, ` +
					`ISPs=${check.dns.ispSet.join(", ") || "unknown"}`,
			);
		}
		lines.push(`  api.openai.com: ${check.apiOpenai ? "reachable" : "unreachable"}`);
	}
	return lines;
}

export interface GateStatusFormatOptions {
	url: string;
	configPath: string | null;
	/** Hash of the config currently on disk; compared with the gate's loaded hash. */
	configHash: string | null;
	integrity: GateIntegrityStatus | null;
}

export function formatGateStatus(state: GateState, options: GateStatusFormatOptions): string {
	const lines: string[] = [`mode: ${state.mode}`];
	const health = state.health;
	lines.push(`health: ${health.status}${health.reasons.length > 0 ? ` (${health.reasons.join("; ")})` : ""}`);
	lines.push(`gate: ${options.url} pid=${state.pid ?? "?"} updated=${state.updatedAt}`);
	if (options.configPath) {
		const hash = state.configHash ? state.configHash.slice(0, 19) : "unknown";
		const integrity = options.integrity
			? options.integrity.ok
				? "verified"
				: `not verified: ${options.integrity.reasons.join("; ")}`
			: "unchecked";
		lines.push(`config: ${options.configPath} (${hash}, ${integrity})`);
		if (options.configHash && state.configHash !== options.configHash) {
			lines.push("warning: the running gate has a different config hash; reload before trusting check results");
		}
	}
	if (state.egress) {
		const egress = state.egress;
		lines.push(
			`egress: ${egress.ip ?? "unknown"} ${egress.allowed ? "allowed" : "not allowed"} state=${egress.state} ` +
				`checked=${egress.checkedAt ?? "never"}${egress.stale ? " (stale)" : ""}`,
		);
		if (egress.problems.length > 0) lines.push(`  egress problems: ${egress.problems.join("; ")}`);
	} else {
		lines.push("egress: not checked yet");
	}
	lines.push(...formatCheck(state.lastCheck, state.lastVerdict));
	lines.push(`tunnels: ${state.activeTunnels}`);
	if (state.lastRefusal) {
		const target = state.lastRefusal.target ? ` target=${state.lastRefusal.target}` : "";
		lines.push(`last refusal: ${state.lastRefusal.reason} at ${state.lastRefusal.at}${target}`);
	}
	if (state.tuning) {
		lines.push(`tuning: ${state.tuning.status} until ${state.tuning.expiresAt} (draft ${state.tuning.draftPath})`);
	}
	return lines.join("\n");
}

export function formatGateVerdict(verdict: GateVerdict): string {
	const reason = verdict.reason ? ` (${verdict.reason}: ${refusalMessage(verdict.reason)})` : "";
	const lines: string[] = [`check: ${verdict.ok ? "ok" : "failed"} at ${verdict.checkedAt}${reason}`];
	if (verdict.egress) lines.push(`egress: ${verdict.egress.ip ?? "unknown"} state=${verdict.egress.state}`);
	if (verdict.problems.length > 0) {
		lines.push("problems:");
		for (const problem of verdict.problems.slice(0, 8)) lines.push(`  - ${problem}`);
	}
	if (verdict.warnings.length > 0) {
		lines.push("warnings:");
		for (const warning of verdict.warnings.slice(0, 4)) lines.push(`  - ${warning}`);
	}
	return lines.join("\n");
}

/* ------------------------------------------------------------------------- */
/* Commands                                                                   */
/* ------------------------------------------------------------------------- */

export async function runGateStatus(
	runtime: GateCommandOutput,
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	const environment = createEnvironment(options);
	let config: LoadedGateConfig | null = null;
	let configError: string | null = null;
	try {
		config = await environment.store.load();
	} catch (error) {
		configError = describeError(error);
	}
	const client = await createClient(environment, config);
	if (!client) {
		await say(runtime, `ip-gate: gate is not configured: ${configError ?? "no config and no gate URL"}`);
		return FAILED;
	}
	const url = gateUrlFor(environment, config);
	const state = await readStateOrReport(client, runtime, url);
	if (!state) return FAILED;
	const integrity = config ? await checkIntegrity(environment) : null;
	await report(
		runtime,
		formatGateStatus(state, {
			url: url ?? "unknown",
			configPath: config?.path ?? state.configPath,
			configHash: config?.hash ?? null,
			integrity,
		}),
	);
	return HANDLED;
}

export async function runGateUpdate(
	runtime: GateCommandOutput,
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	const environment = createEnvironment(options);
	const config = await loadConfigOrReport(environment, runtime);
	if (!config) return FAILED;
	const client = await createClient(environment, config);
	if (!client) {
		await say(runtime, "ip-gate: cannot resolve the gate URL");
		return FAILED;
	}
	const url = gateUrlFor(environment, config);
	const state = await readStateOrReport(client, runtime, url);
	if (!state) return FAILED;
	const previousMode = state.mode;
	if (state.mode !== "dry-run") {
		try {
			await client.setMode("dry-run");
		} catch (error) {
			await say(runtime, `ip-gate: failed to switch ${state.mode} -> dry-run: ${describeError(error)}`);
			return FAILED;
		}
		await say(runtime, `ip-gate: switched ${previousMode} -> dry-run for tuning`);
	}
	if (state.configHash !== config.hash) {
		try {
			await client.reload({ config: config.config, configHash: config.hash });
		} catch (error) {
			await say(runtime, `ip-gate: failed to reload the live config: ${describeError(error)}`);
			return FAILED;
		}
	}
	let draft: GateDraft;
	try {
		draft = await environment.store.createDraft({ finishMode: options.updateFinishMode ?? "on" });
	} catch (error) {
		await say(runtime, `ip-gate: failed to create a tuning session: ${describeError(error)}`);
		return FAILED;
	}
	return {
		status: "tuning",
		tuning: {
			session: draft.session,
			draftPath: draft.path,
			config: draft.config,
			configPath: config.path,
			gateUrl: url ?? "",
			mode: "dry-run",
			previousMode,
			finishMode: options.updateFinishMode ?? "on",
		},
	};
}

export async function runGateSetMode(
	runtime: GateCommandOutput,
	mode: "dry-run" | "off",
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	const environment = createEnvironment(options);
	const config = await loadConfigOrReport(environment, runtime);
	if (!config) return FAILED;
	const client = await createClient(environment, config);
	if (!client) {
		await say(runtime, "ip-gate: cannot resolve the gate URL");
		return FAILED;
	}
	let state: GateState;
	try {
		state = await client.setMode(mode);
	} catch (error) {
		await say(runtime, `ip-gate: failed to set mode ${mode}: ${describeError(error)}`);
		return FAILED;
	}
	const hint =
		mode === "dry-run"
			? "checks run and are recorded; provider traffic is never refused."
			: "pure forwarding; the gate does not affect provider traffic.";
	await say(runtime, `ip-gate: mode ${state.mode}. ${hint}`);
	return HANDLED;
}

export async function runGateOn(
	runtime: GateCommandOutput,
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	const environment = createEnvironment(options);
	const config = await loadConfigOrReport(environment, runtime);
	if (!config) return FAILED;
	const client = await createClient(environment, config);
	if (!client) {
		await say(runtime, "ip-gate: cannot resolve the gate URL");
		return FAILED;
	}
	const url = gateUrlFor(environment, config);
	const state = await readStateOrReport(client, runtime, url);
	if (!state) return FAILED;
	if (state.mode === "on") {
		await say(runtime, "ip-gate: already on.");
		return HANDLED;
	}
	const integrity = await checkIntegrity(environment);
	if (integrity && !integrity.ok) {
		await say(runtime, `ip-gate: refusing to enable: config integrity check failed: ${integrity.reasons.join("; ")}`);
		return FAILED;
	}
	if (state.configHash !== config.hash) {
		try {
			await client.reload({ config: config.config, configHash: config.hash });
		} catch (error) {
			await say(runtime, `ip-gate: refusing to enable: failed to reload the live config: ${describeError(error)}`);
			return FAILED;
		}
	}
	if (!runtime.confirm) {
		await say(
			runtime,
			"ip-gate: refusing to enable without user confirmation; run /ip-gate on in the interactive TUI.",
		);
		return FAILED;
	}
	await say(runtime, "ip-gate: validating egress, purity, DNS, and traces…");
	let verdict: GateVerdict;
	try {
		verdict = await client.check();
	} catch (error) {
		await say(runtime, `ip-gate: refusing to enable: check failed to run: ${describeError(error)}`);
		return FAILED;
	}
	if (!verdict.ok) {
		await say(runtime, `ip-gate: refusing to enable: current check fails.\n${formatGateVerdict(verdict)}`);
		return FAILED;
	}
	const approved = await runtime.confirm(
		"Enable IP gate?",
		"Provider connections will be refused unless egress, purity, DNS, and trace checks pass.\n\n" +
			formatGateVerdict(verdict),
	);
	if (!approved) {
		await say(runtime, "ip-gate: on cancelled.");
		return FAILED;
	}
	let next: GateState;
	try {
		next = await client.setMode("on");
	} catch (error) {
		await say(runtime, `ip-gate: failed to enable: ${describeError(error)}`);
		return FAILED;
	}
	await say(runtime, `ip-gate: mode ${next.mode}. Failed checks now refuse provider connections.`);
	return HANDLED;
}

/** Result of finishing an update session: consumed token, final target mode. */
export interface GateUpdateFinishResult {
	status: "finished" | "failed";
	mode: GateMode | null;
	finishMode: "on" | "dry-run";
	applied: boolean;
	sessionId: string | null;
}

/**
 * Finish an `/ip-gate update` session. The token is consumed first so a
 * finished update cannot be replayed; the gate is only auto-enabled when the
 * session's finishMode is `on` and the gate is still in `dry-run` with every
 * integrity/egress/purity/DNS/trace check passing. Any failure leaves the
 * gate dry-run and reports why.
 */
export async function runGateUpdateFinish(
	runtime: GateCommandOutput,
	sessionToken: string,
	options: GateCommandOptions = {},
): Promise<GateUpdateFinishResult> {
	const environment = createEnvironment(options);
	let info;
	try {
		info = await environment.store.consumeUpdateSession(sessionToken);
	} catch (error) {
		await say(runtime, `ip-gate: update finish refused: ${describeError(error)}`);
		return { status: "failed", mode: null, finishMode: "on", applied: false, sessionId: null };
	}
	if (!info) {
		await say(
			runtime,
			"ip-gate: update finish refused: tuning session not found, expired, or already finished. Gate left unchanged.",
		);
		return { status: "failed", mode: null, finishMode: "on", applied: false, sessionId: null };
	}
	const finishMode = info.session.finishMode ?? "on";
	const base = { finishMode, applied: info.applied, sessionId: info.session.id };
	if (finishMode === "dry-run") {
		await say(runtime, "ip-gate: update finished; gate remains dry-run (--stay-dry-run).");
		return { ...base, status: "finished", mode: "dry-run" };
	}

	const config = await loadConfigOrReport(environment, runtime);
	if (!config) return { ...base, status: "failed", mode: null };
	const client = await createClient(environment, config);
	if (!client) {
		await say(runtime, "ip-gate: update finish refused: cannot resolve the gate URL.");
		return { ...base, status: "failed", mode: null };
	}
	const url = gateUrlFor(environment, config);
	const state = await readStateOrReport(client, runtime, url);
	if (!state) return { ...base, status: "failed", mode: null };
	if (state.mode === "on") {
		await say(runtime, "ip-gate: update finished; gate is already on.");
		return { ...base, status: "finished", mode: "on" };
	}
	if (state.mode !== "dry-run") {
		await say(runtime, `ip-gate: update finished; gate is ${state.mode}, auto-on skipped and mode left unchanged.`);
		return { ...base, status: "failed", mode: state.mode };
	}
	const autoConfirmRuntime: GateCommandOutput = {
		output: runtime.output,
		report: runtime.report,
		confirm: async () => true,
	};
	const onResult = await runGateOn(autoConfirmRuntime, options);
	if (onResult.status === "handled") {
		await say(runtime, "ip-gate: update finished; gate is on.");
		return { ...base, status: "finished", mode: "on" };
	}
	await say(runtime, "ip-gate: update finished; auto-on was blocked. Gate remains dry-run.");
	return { ...base, status: "failed", mode: "dry-run" };
}

/** Manage the trusted-provider allowlist; the gate container reloads it live. */
export async function runGateAllow(
	runtime: GateCommandOutput,
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	const env = options.env ?? (process.env as Record<string, string | undefined>);
	const action = options.allowAction ?? "list";
	const providers = options.allowProviders ?? [];
	if ((action === "add" || action === "remove") && providers.length === 0) {
		await say(runtime, `ip-gate allow: ${action} needs at least one provider`);
		return FAILED;
	}
	const path = resolveGateAllowlistPath(env);
	try {
		if (action === "add") {
			const result = await addTrustedProviders(env, providers);
			await say(
				runtime,
				`ip-gate allow: added ${result.changed.join(", ") || "(nothing)"}; gate reloads ${result.path} live.`,
			);
			await report(runtime, formatGateAllowlist(result.path, result.list));
			return HANDLED;
		}
		if (action === "remove") {
			const result = await removeTrustedProviders(env, providers);
			await say(
				runtime,
				`ip-gate allow: removed ${result.changed.join(", ") || "(nothing)"}; gate reloads ${result.path} live.`,
			);
			await report(runtime, formatGateAllowlist(result.path, result.list));
			return HANDLED;
		}
		const list = await readGateAllowlist(path);
		await report(runtime, formatGateAllowlist(path, list));
		return HANDLED;
	} catch (error) {
		await say(runtime, `ip-gate allow: ${describeError(error)}`);
		return FAILED;
	}
}

function formatGateAllowlist(path: string, list: import("../shared/allowlist").GateAllowlist): string {
	const lines = [`allowlist: ${path}`];
	const entries = Object.entries(list.providers);
	if (entries.length === 0) lines.push("  (empty)");
	for (const [provider, hosts] of entries) lines.push(`  ${provider}: ${hosts.join(", ")}`);
	return lines.join("\n");
}

/** Parse the `/ip-gate` argument text; bare or empty means `status`. */
export function parseGateCommand(args: string): GateCommandName | null {
	const verb = args.trim().split(/\s+/, 1)[0]?.toLowerCase() ?? "";
	if (verb === "") return "status";
	return (GATE_COMMAND_NAMES as readonly string[]).includes(verb) ? (verb as GateCommandName) : null;
}

export async function runGateCommand(
	command: GateCommandName,
	runtime: GateCommandOutput,
	options: GateCommandOptions = {},
): Promise<GateCommandResult> {
	switch (command) {
		case "status":
			return runGateStatus(runtime, options);
		case "update":
			return runGateUpdate(runtime, options);
		case "dry-run":
			return runGateSetMode(runtime, "dry-run", options);
		case "off":
			return runGateSetMode(runtime, "off", options);
		case "on":
			return runGateOn(runtime, options);
		case "allow":
			return runGateAllow(runtime, options);
	}
}
