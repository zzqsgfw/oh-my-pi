/**
 * `omp gate ...` host CLI (design §5).
 *
 *   omp gate bench [--json] [--config <draft> --shadow]
 *   omp gate config init
 *   omp gate config apply --draft <path> --session-token <token>
 *   omp gate update finish --session-token <token>
 *
 * The command lives here (not in the slash-command layer) so the tuning skill
 * has a supported, testable entry point: bench never mutates live forwarding,
 * `config apply` enforces dry-run + guardrails + the tunable whitelist, and a
 * successful apply pushes `/admin/reload` so the live gate actually runs the
 * configuration the skill measured. `update finish` consumes the tuning
 * session and auto-enables the gate through the same checks as `/ip-gate on`,
 * unless the update was started with `--stay-dry-run`.
 */

import * as fs from "node:fs/promises";
import type { BenchResult, BenchRunner, ConfigStore, HostClient } from "../shared/interfaces";
import { type GatePaths, resolveGatePaths } from "../shared/paths";
import { type Clock, type GateMode, SYSTEM_CLOCK } from "../shared/types";
import { createBenchRunner, GateBenchError } from "./bench";
import { type GateCommandOutput, type GateIntegrityStatus, runGateUpdateFinish } from "./commands";
import { createHostClient } from "./client";
import { GateConfigError, createFileConfigStore } from "./config";
import { createInProcessShadowGateRunner, type InProcessShadowGateRunnerOptions } from "./shadow";
import type { ShadowGateRunner } from "./bench";

export const GATE_CLI_USAGE = [
	"Usage: omp gate <bench|config|update>",
	"  bench [--json]                      full check from the live gate (default)",
	"  bench --config <draft> --shadow     run the candidate config on an isolated shadow gate",
	"  config init                         write the default config when none exists",
	"  config apply --draft <path> --session-token <token>",
	"                                      validate + atomically apply a tuning draft, then reload the live gate",
	"  update finish --session-token <token>",
	"                                      finish a tuning session; auto-enables after checks, or stays dry-run when the update used --stay-dry-run",
	"Options: --gate-url <url> (default OMP_GATE_URL or config.gate.port), --json",
].join("\n");

export interface GateCliOptions {
	action: string;
	verb?: string;
	json?: boolean;
	/** Candidate config for `bench --shadow`. */
	configFile?: string;
	shadow?: boolean;
	draftPath?: string;
	sessionToken?: string;
	gateUrl?: string;
	/** Test/embedded integrity override for `update finish`. */
	verifyIntegrity?: () => Promise<GateIntegrityStatus>;
	paths?: GatePaths;
	env?: Record<string, string | undefined>;
	store?: ConfigStore;
	client?: HostClient;
	benchRunner?: BenchRunner;
	shadowRunner?: ShadowGateRunner;
	shadowOptions?: InProcessShadowGateRunnerOptions;
	clock?: Clock;
	timeoutMs?: number;
}

export interface GateCliResult {
	code: number;
	text: string;
	/** Machine-readable document for `--json`. */
	json?: unknown;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function failure(message: string, json?: unknown): GateCliResult {
	return { code: 1, text: message, json };
}

interface Environment {
	env: Record<string, string | undefined>;
	paths: GatePaths;
	store: ConfigStore;
	clock: Clock;
}

function createEnvironment(options: GateCliOptions): Environment {
	const env = options.env ?? (process.env as Record<string, string | undefined>);
	const clock = options.clock ?? SYSTEM_CLOCK;
	const paths = options.paths ?? resolveGatePaths({ env });
	return {
		env,
		paths,
		clock,
		store: options.store ?? createFileConfigStore({ paths, clock }),
	};
}

async function readAdminToken(paths: GatePaths): Promise<string | undefined> {
	try {
		const token = (await fs.readFile(paths.adminTokenPath, "utf8")).trim();
		return token.length > 0 ? token : undefined;
	} catch {
		return undefined;
	}
}

interface LiveGate {
	client: HostClient | null;
	url: string | null;
	error: string | null;
}

/** Resolve the live gate URL/token: `--gate-url`, `OMP_GATE_URL`, then config.gate.port. */
async function resolveLiveGate(environment: Environment, options: GateCliOptions): Promise<LiveGate> {
	if (options.client) {
		return { client: options.client, url: options.gateUrl?.trim() || null, error: null };
	}
	let url = options.gateUrl?.trim() || environment.env.OMP_GATE_URL?.trim() || "";
	if (!url) {
		try {
			url = `http://127.0.0.1:${(await environment.store.load()).config.gate.port}`;
		} catch (error) {
			return {
				client: null,
				url: null,
				error: `cannot read ${environment.paths.configPath}: ${errorMessage(error)}`,
			};
		}
	}
	const token = await readAdminToken(environment.paths);
	return {
		client: createHostClient({ baseUrl: url, token, timeoutMs: options.timeoutMs ?? 15_000 }),
		url,
		error: null,
	};
}

function formatBenchResult(result: BenchResult): string {
	const lines: string[] = [
		`mode: ${result.mode ?? "unknown"}${result.shadow ? " (shadow)" : ""}`,
		`gate: ${result.gateUrl ?? "unknown"}`,
		`config: ${result.configHash.slice(0, 19)}${result.configPath ? ` (${result.configPath})` : ""}`,
		`checked: ${result.check.at}`,
	];
	for (const [host, trace] of Object.entries(result.check.traces)) {
		if (trace) lines.push(`  trace ${host}: loc=${trace.loc || "?"} ip=${trace.ip || "?"} colo=${trace.colo || "?"}`);
	}
	for (const [host, error] of Object.entries(result.check.traceErrors)) {
		if (error) lines.push(`  trace ${host}: ${error}`);
	}
	const purity = result.check.purity;
	if (purity) {
		for (const [name, source] of Object.entries({
			cdnping: purity.cdnping,
			ip125: purity.ip125,
		})) {
			if (source) lines.push(`  ${name}: country=${source.countryCode || "?"} risk=${source.risk ?? "?"}`);
		}
		if (purity.risk) {
			const risk = purity.risk;
			lines.push(
				`  ip.net.coffee: country=${risk.countryCode || "?"} trust=${risk.trustScore ?? "?"} ` +
					`asn=AS${risk.asn ?? "?"} isp=${risk.isp || "?"}`,
			);
		}
		for (const error of purity.errors) lines.push(`  purity error: ${error}`);
	}
	if (result.check.dns) {
		const dns = result.check.dns;
		lines.push(
			`  dns: ${dns.resolvers.length} resolver(s), CN=${dns.hasChinaResolver ? "yes" : "no"}, ` +
				`ISPs=${dns.ispSet.join(", ") || "unknown"}`,
		);
	} else {
		lines.push("  dns: leak check did not run");
	}
	lines.push(`  api.openai.com: ${result.check.apiOpenai ? "reachable" : "unreachable"}`);
	return lines.join("\n");
}

async function runBench(options: GateCliOptions, environment: Environment): Promise<GateCliResult> {
	const shadow = options.shadow === true;
	let baseUrl: string | undefined;
	let token: string | undefined;
	if (!shadow) {
		const live = await resolveLiveGate(environment, options);
		if (!live.client) return failure(`bench: ${live.error ?? "cannot resolve the live gate"}`);
		if (!options.client) {
			if (!live.url) return failure("bench: cannot resolve the live gate URL");
			baseUrl = live.url;
			token = await readAdminToken(environment.paths);
		}
	}
	// A full check waits on DNS-leak polling and purity sources; the client's
	// 10s default is too tight for a real bench.
	const timeoutMs = options.timeoutMs ?? 60_000;
	const runner =
		options.benchRunner ??
		createBenchRunner({
			baseUrl,
			token: options.client ? undefined : token,
			client: options.client,
			configStore: environment.store,
			shadowRunner: options.shadowRunner ?? createInProcessShadowGateRunner(options.shadowOptions),
			clock: environment.clock,
			timeoutMs,
		});
	let result: BenchResult;
	try {
		result = await runner.run({ configPath: options.configFile, shadow });
	} catch (error) {
		if (error instanceof GateBenchError) return failure(`bench failed: ${error.message}`);
		return failure(`bench failed: ${errorMessage(error)}`);
	}
	return { code: 0, text: formatBenchResult(result), json: result };
}

async function runConfigInit(environment: Environment): Promise<GateCliResult> {
	let existed = true;
	try {
		await fs.access(environment.paths.configPath);
	} catch {
		existed = false;
	}
	let loaded;
	try {
		loaded = await environment.store.ensure();
	} catch (error) {
		if (error instanceof GateConfigError) return failure(`config init failed: ${error.message}`);
		return failure(`config init failed: ${errorMessage(error)}`);
	}
	return {
		code: 0,
		text: existed
			? `config already present: ${loaded.path} (${loaded.hash.slice(0, 19)})`
			: `wrote default config: ${loaded.path} (${loaded.hash.slice(0, 19)})`,
		json: { path: loaded.path, hash: loaded.hash, guardrailHash: loaded.guardrailHash, created: !existed },
	};
}

function formatApplyIssues(issues: readonly { path: string; message: string }[]): string {
	return issues.map(issue => `  - ${issue.path || "<config>"}: ${issue.message}`).join("\n");
}

async function runUpdateFinish(options: GateCliOptions, environment: Environment): Promise<GateCliResult> {
	if (!options.sessionToken) return failure("update finish needs --session-token <token>");
	const lines: string[] = [];
	const runtime: GateCommandOutput = {
		output: text => {
			lines.push(text);
		},
	};
	const result = await runGateUpdateFinish(runtime, options.sessionToken, {
		paths: environment.paths,
		env: environment.env,
		store: environment.store,
		clock: environment.clock,
		client: options.client,
		gateUrl: options.gateUrl,
		requestTimeoutMs: options.timeoutMs,
		verifyIntegrity: options.verifyIntegrity,
	});
	const text = lines.join("\n").trim();
	return {
		code: result.status === "finished" ? 0 : 1,
		text: text || "update finish failed",
		json: { ...result, output: lines },
	};
}

async function runConfigApply(options: GateCliOptions, environment: Environment): Promise<GateCliResult> {
	if (!options.draftPath) return failure("config apply needs --draft <path>");
	if (!options.sessionToken) return failure("config apply needs --session-token <token>");

	const live = await resolveLiveGate(environment, options);
	if (!live.client) {
		return failure(`config apply: ${live.error ?? "cannot resolve the live gate"}`);
	}
	let mode: GateMode;
	try {
		mode = (await live.client.state()).mode;
	} catch (error) {
		return failure(
			`config apply: cannot read the live gate state${live.url ? ` at ${live.url}` : ""}: ${errorMessage(error)}. ` +
				"Start OMP through the gate launcher, then retry.",
		);
	}
	if (mode !== "dry-run") {
		return failure(
			`config apply refused: config is read-only in ${mode} mode. ` +
				"Run /ip-gate update (it switches to dry-run) before applying a tuning draft.",
			{ applied: false, mode },
		);
	}

	let result;
	try {
		result = await environment.store.apply({
			sessionToken: options.sessionToken,
			draftPath: options.draftPath,
			mode,
		});
	} catch (error) {
		if (error instanceof GateConfigError) return failure(`config apply failed: ${error.message}`);
		return failure(`config apply failed: ${errorMessage(error)}`);
	}
	if (!result.applied) {
		return {
			code: 1,
			text: `config apply rejected:\n${formatApplyIssues(result.issues)}`,
			json: { ...result, mode, reloaded: false, reloadError: null },
		};
	}

	let reloaded = false;
	let reloadError: string | null = null;
	try {
		const loaded = await environment.store.load();
		await live.client.reload({ config: loaded.config, configHash: result.hash });
		reloaded = true;
	} catch (error) {
		reloadError = errorMessage(error);
	}
	const lines = [
		`applied ${result.changedPaths.length} change(s) to ${result.configPath}`,
		...(result.changedPaths.length > 0 ? [`  changed: ${result.changedPaths.join(", ")}`] : []),
		...(result.backupPath ? [`  backup: ${result.backupPath}`] : []),
		reloaded
			? `  live gate reloaded (${live.url ?? "injected client"})`
			: `  live gate reload failed: ${reloadError}; restart the gate before trusting bench output`,
	];
	return {
		code: reloaded ? 0 : 1,
		text: lines.join("\n"),
		json: { ...result, mode, reloaded, reloadError },
	};
}

export async function runGateCli(options: GateCliOptions): Promise<GateCliResult> {
	const environment = createEnvironment(options);
	try {
		if (options.action === "bench") return await runBench(options, environment);
		if (options.action === "config") {
			if (options.verb === "init") return await runConfigInit(environment);
			if (options.verb === "apply") return await runConfigApply(options, environment);
			return failure(`unknown config action: ${options.verb ?? "(none)"}\n${GATE_CLI_USAGE}`);
		}
		if (options.action === "update") {
			if (options.verb === "finish") return await runUpdateFinish(options, environment);
			return failure(`unknown update action: ${options.verb ?? "(none)"}\n${GATE_CLI_USAGE}`);
		}
		if (options.action === "help" || options.action === "") {
			return { code: 0, text: GATE_CLI_USAGE };
		}
		return failure(`unknown gate command: ${options.action}\n${GATE_CLI_USAGE}`);
	} catch (error) {
		return failure(`gate command failed: ${errorMessage(error)}`);
	}
}
