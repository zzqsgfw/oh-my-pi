/**
 * Gate container entrypoint.
 *
 * Reads the (read-only) config mounted by the launcher, builds the runtime
 * from `container/runtime.ts`, and exits cleanly on SIGTERM/SIGINT. The
 * container never writes config; only optional state (`OMP_GATE_STATE_DIR`)
 * and stdout logs are written.
 *
 * Environment:
 *   OMP_GATE_CONFIG             config.json path (default ~/.config/omp/gate/config.json)
 *   OMP_GATE_ADMIN_TOKEN        admin bearer token (required)
 *   OMP_GATE_ADMIN_TOKEN_FILE   alternative token file path
 *   OMP_GATE_STATE_DIR          writable state dir; enables state.json persistence
 *   OMP_GATE_CONFIG_HASH        config hash supplied by the launcher
 *   OMP_GATE_MODE               startup mode override (on|dry-run|off)
 *   OMP_GATE_LISTEN_HOST        bind address (default 0.0.0.0 inside Docker;
 *                               publish with `127.0.0.1:3128:3128` keeps the gate
 *                               loopback-only from the host)
 */

import * as crypto from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import type { GateLogger } from "../shared/interfaces";
import { resolveGatePaths } from "../shared/paths";
import { type GateConfig, type GateMode, SYSTEM_CLOCK, createDefaultGateConfig } from "../shared/types";
import { readPersistedMode, resolveStartupMode, startGateRuntime } from "./runtime";

const logger: GateLogger = {
	debug: (message, fields) => logLine("debug", message, fields),
	info: (message, fields) => logLine("info", message, fields),
	warn: (message, fields) => logLine("warn", message, fields),
	error: (message, fields) => logLine("error", message, fields),
};

function logLine(level: string, message: string, fields?: Record<string, unknown>): void {
	const line = JSON.stringify({ at: new Date().toISOString(), level, message, ...fields });
	if (level === "error" || level === "warn") console.error(line);
	else console.log(line);
}

async function loadConfig(configPath: string): Promise<{ config: GateConfig; raw: string | null }> {
	try {
		const raw = await fs.readFile(configPath, "utf8");
		const parsed = JSON.parse(raw) as Partial<GateConfig>;
		if (!parsed || typeof parsed !== "object") throw new Error("config root must be an object");
		const defaults = createDefaultGateConfig();
		// Shallow-merge known sections so a partial config still boots; host-side
		// validation is the authority for values.
		const config: GateConfig = {
			gate: { ...defaults.gate, ...parsed.gate },
			dns: { ...defaults.dns, ...parsed.dns },
			traces: { ...defaults.traces, ...parsed.traces },
			purity: { ...defaults.purity, ...parsed.purity },
			egress: { ...defaults.egress, ...parsed.egress },
			providers: { ...defaults.providers, ...parsed.providers },
			tuning: { ...defaults.tuning, ...parsed.tuning },
		};
		return { config, raw };
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		if (code === "ENOENT") {
			logger.warn("config file missing; using defaults (egress.allowed is empty => on mode will refuse)", {
				configPath,
			});
			return { config: createDefaultGateConfig(), raw: null };
		}
		throw new Error(
			`cannot read gate config at ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
}

async function readAdminToken(env: NodeJS.ProcessEnv): Promise<string> {
	const direct = env.OMP_GATE_ADMIN_TOKEN?.trim();
	if (direct) return direct;
	const file = env.OMP_GATE_ADMIN_TOKEN_FILE?.trim();
	if (file) {
		const value = (await fs.readFile(file, "utf8")).trim();
		if (value.length > 0) return value;
	}
	throw new Error("OMP_GATE_ADMIN_TOKEN (or OMP_GATE_ADMIN_TOKEN_FILE) is required");
}

export async function main(): Promise<void> {
	const paths = resolveGatePaths();
	const configPath = paths.configPath;
	const adminToken = await readAdminToken(process.env);
	const { config, raw } = await loadConfig(configPath);
	const configHash =
		process.env.OMP_GATE_CONFIG_HASH?.trim() ||
		crypto
			.createHash("sha256")
			.update(raw ?? JSON.stringify(config))
			.digest("hex");
	const stateDir = process.env.OMP_GATE_STATE_DIR?.trim();
	const allowlistPath = process.env.OMP_GATE_ALLOWLIST?.trim() || undefined;
	const stateFile = stateDir ? path.join(stateDir, "state.json") : null;
	// The user's mode choice survives container recreation; `OMP_GATE_MODE`
	// stays an explicit override and `config.gate.defaultMode` only seeds a
	// gate that has never persisted a mode.
	const persistedMode: GateMode | null = stateFile ? await readPersistedMode(stateFile) : null;
	const mode = resolveStartupMode(config, process.env, persistedMode);
	const listenHost = process.env.OMP_GATE_LISTEN_HOST?.trim() || "0.0.0.0";

	const runtime = await startGateRuntime({
		config,
		configHash,
		mode,
		adminToken,
		stateDir,
		configPath,
		allowlistPath,
		listenHost,
		clock: SYSTEM_CLOCK,
		logger,
	});

	const shutdown = async (signal: string) => {
		logger.info("gate shutting down", { signal });
		try {
			await runtime.stop();
		} finally {
			process.exit(0);
		}
	};
	process.once("SIGTERM", () => void shutdown("SIGTERM"));
	process.once("SIGINT", () => void shutdown("SIGINT"));
	process.on("unhandledRejection", reason => {
		// A refused connection must never take the gate down; log and keep serving.
		logger.error("unhandled rejection", { reason: String(reason) });
	});

	logger.info("omp gate ready", {
		url: runtime.server.url,
		mode: runtime.server.getState().mode,
		configPath,
	});
}

if (import.meta.main) {
	main().catch(error => {
		logger.error("gate failed to start", { error: error instanceof Error ? error.message : String(error) });
		process.exit(1);
	});
}
