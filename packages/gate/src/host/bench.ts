/**
 * `omp gate bench` — collect a structured FullCheck from a live gate or from an
 * isolated shadow gate running a candidate config.
 *
 * The live gate is only ever read through its admin API (`/state` and
 * `/admin/check`); candidate configs are handed to an injected
 * `ShadowGateRunner`, so a benchmark can never mutate live forwarding. The
 * container implementation of the shadow gate is intentionally not imported
 * here — tests and the CLI provide the runner.
 */

import * as fs from "node:fs/promises";
import type { BenchOptions, BenchResult, BenchRunner, ConfigStore, FetchLike, HostClient } from "../shared/interfaces";
import { SYSTEM_CLOCK } from "../shared/types";
import type { Clock, FullCheck, GateConfig, GateMode, GateVerdict } from "../shared/types";
import { createHostClient } from "./client";
import { GateConfigError, hashGateConfig, parseGateConfigDocument, validateGateConfig } from "./config";

export type GateBenchErrorCode =
	| "config_invalid"
	| "config_missing"
	| "config_required"
	| "shadow_required"
	| "shadow_unavailable";

export class GateBenchError extends Error {
	readonly code: GateBenchErrorCode;

	constructor(code: GateBenchErrorCode, message: string, options: { cause?: unknown } = {}) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "GateBenchError";
		this.code = code;
	}
}

/** A gate started by a benchmark runner; closing it must stop the instance. */
export interface ShadowGateHandle {
	url: string;
	token?: string;
	mode?: GateMode;
	close(): Promise<void>;
}

export interface ShadowGateStartRequest {
	config: GateConfig;
	configHash: string;
	mode: GateMode;
	/** Budget for the shadow instance to become ready. */
	timeoutMs?: number;
}

/**
 * Injectable shadow-gate factory. The launcher/CLI supplies an implementation
 * that starts an ephemeral gate on a free loopback port; unit tests supply a
 * fake. `start` must resolve only after the shadow gate answers `/healthz`.
 */
export interface ShadowGateRunner {
	start(request: ShadowGateStartRequest): Promise<ShadowGateHandle>;
}

export interface BenchRunnerOptions {
	/** Base URL of the live gate, e.g. `http://127.0.0.1:3128`. */
	baseUrl?: string;
	token?: string;
	fetch?: FetchLike;
	/** Pre-built live client; takes precedence over `baseUrl` + `fetch`. */
	client?: HostClient;
	shadowRunner?: ShadowGateRunner;
	/** Used to load the live config when `--shadow` has no explicit config. */
	configStore?: ConfigStore;
	clock?: Clock;
	timeoutMs?: number;
}

/** Convert a gate verdict into the bench document (risks are only in /state). */
export function checkFromVerdict(verdict: GateVerdict): FullCheck {
	return {
		at: verdict.checkedAt,
		traces: verdict.traces ?? {},
		traceErrors: {},
		risks: {},
		purity: verdict.purity ?? null,
		dns: verdict.dns ?? null,
		apiOpenai: verdict.apiOpenai,
	};
}

function pickFullCheck(lastCheck: FullCheck | null, verdict: GateVerdict): FullCheck {
	if (lastCheck && lastCheck.at >= verdict.checkedAt) {
		return lastCheck;
	}
	return checkFromVerdict(verdict);
}

async function readConfigFile(configPath: string): Promise<GateConfig> {
	let raw: string;
	try {
		raw = await fs.readFile(configPath, "utf8");
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") {
			throw new GateBenchError("config_missing", `config file not found: ${configPath}`, { cause: error });
		}
		throw new GateBenchError("config_invalid", `failed to read config ${configPath}: ${errorMessage(error)}`, {
			cause: error,
		});
	}
	try {
		return parseGateConfigDocument(raw, configPath);
	} catch (error) {
		if (error instanceof GateConfigError) {
			throw new GateBenchError("config_invalid", error.message, { cause: error });
		}
		throw error;
	}
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

class DefaultBenchRunner implements BenchRunner {
	private readonly options: BenchRunnerOptions;
	private readonly clock: Clock;

	constructor(options: BenchRunnerOptions) {
		this.options = options;
		this.clock = options.clock ?? SYSTEM_CLOCK;
	}

	async run(options: BenchOptions = {}): Promise<BenchResult> {
		const candidate = await this.resolveCandidate(options);
		if (candidate && !options.shadow) {
			throw new GateBenchError(
				"shadow_required",
				"a candidate config may only be benchmarked on a shadow gate; pass `--shadow`",
			);
		}
		if (options.shadow) {
			return this.runShadow(candidate, options);
		}
		return this.runLive(options);
	}

	private async resolveCandidate(options: BenchOptions): Promise<GateConfig | null> {
		if (options.config) {
			const validation = validateGateConfig(options.config);
			if (!validation.ok || !validation.config) {
				throw new GateBenchError(
					"config_invalid",
					`candidate config is invalid: ${validation.issues[0]?.message ?? "unknown"}`,
				);
			}
			return validation.config;
		}
		if (options.configPath) {
			return readConfigFile(options.configPath);
		}
		return null;
	}

	private async runLive(options: BenchOptions): Promise<BenchResult> {
		const client = this.liveClient(options.timeoutMs);
		const before = await client.state();
		const verdict = await client.check();
		const after = await client.state();
		return {
			at: this.clock.isoNow(),
			check: pickFullCheck(after.lastCheck ?? before.lastCheck, verdict),
			mode: after.mode,
			configHash: after.configHash,
			configPath: after.configPath,
			gateUrl: this.options.baseUrl ?? null,
			shadow: false,
		};
	}

	private async runShadow(candidate: GateConfig | null, options: BenchOptions): Promise<BenchResult> {
		const config = candidate ?? (await this.liveConfig());
		const runner = this.options.shadowRunner;
		if (!runner) {
			throw new GateBenchError("shadow_unavailable", "no shadow gate runner is configured");
		}
		const configHash = hashGateConfig(config);
		const handle = await runner.start({ config, configHash, mode: "dry-run", timeoutMs: options.timeoutMs });
		try {
			const client = createHostClient({
				baseUrl: handle.url,
				token: handle.token,
				fetch: this.options.fetch,
				timeoutMs: options.timeoutMs ?? this.options.timeoutMs,
			});
			const before = await client.state();
			const verdict = await client.check();
			const after = await client.state();
			return {
				at: this.clock.isoNow(),
				check: pickFullCheck(after.lastCheck ?? before.lastCheck, verdict),
				mode: after.mode,
				// Report the hash of the config we asked the shadow to run; the
				// shadow state's own hash must not mask a wrong-config handoff.
				configHash,
				// The shadow instance's config path is internal and must not be
				// mistaken for the live config file.
				configPath: null,
				gateUrl: handle.url,
				shadow: true,
			};
		} finally {
			await handle.close().catch(() => {});
		}
	}

	private async liveConfig(): Promise<GateConfig> {
		if (!this.options.configStore) {
			throw new GateBenchError(
				"config_required",
				"shadow bench needs a candidate config (`--config <draft>`) or a config store",
			);
		}
		return (await this.options.configStore.load()).config;
	}

	private liveClient(timeoutMs?: number): HostClient {
		if (this.options.client) {
			return this.options.client;
		}
		if (!this.options.baseUrl) {
			throw new GateBenchError("config_required", "live bench needs a gate base URL or an injected client");
		}
		return createHostClient({
			baseUrl: this.options.baseUrl,
			token: this.options.token,
			fetch: this.options.fetch,
			timeoutMs: timeoutMs ?? this.options.timeoutMs,
		});
	}
}

export function createBenchRunner(options: BenchRunnerOptions = {}): BenchRunner {
	return new DefaultBenchRunner(options);
}
