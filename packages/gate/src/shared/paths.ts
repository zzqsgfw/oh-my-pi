/**
 * Canonical gate paths.
 *
 * The design keeps the gate outside OMP's `~/.omp` config root:
 * - config:  ~/.config/omp/gate/config.json   (OMP_GATE_CONFIG overrides the file)
 * - state:   ~/.local/state/omp/gate/         (OMP_GATE_STATE_DIR overrides the dir)
 *
 * Host code must resolve paths through this module so the launcher, config
 * store, bench, and admin client cannot drift apart.
 */

import * as os from "node:os";
import * as path from "node:path";

export const DEFAULT_GATE_CONTAINER_NAME = "omp-gate-container";

export interface GatePaths {
	home: string;
	configDir: string;
	configPath: string;
	draftPath: string;
	stateDir: string;
	statePath: string;
	logPath: string;
	backupsDir: string;
	adminTokenPath: string;
	sessionsDir: string;
}

export interface GatePathsOptions {
	/** Override the home directory (tests). */
	home?: string;
	/** Environment used for OMP_GATE_* overrides; defaults to process.env. */
	env?: Record<string, string | undefined>;
	/** Explicit config file path; wins over the environment. */
	configPath?: string;
	/** Explicit state directory; wins over the environment. */
	stateDir?: string;
}

export function resolveGatePaths(options: GatePathsOptions = {}): GatePaths {
	const env = options.env ?? process.env;
	const home = options.home ?? os.homedir();

	const envConfig = env.OMP_GATE_CONFIG?.trim();
	const configPath =
		options.configPath ??
		(envConfig && envConfig.length > 0 ? envConfig : path.join(home, ".config", "omp", "gate", "config.json"));

	const envStateDir = env.OMP_GATE_STATE_DIR?.trim();
	const stateDir =
		options.stateDir ??
		(envStateDir && envStateDir.length > 0 ? envStateDir : path.join(home, ".local", "state", "omp", "gate"));

	return {
		home,
		configDir: path.dirname(configPath),
		configPath,
		draftPath: path.join(stateDir, "config.draft.json"),
		stateDir,
		statePath: path.join(stateDir, "state.json"),
		logPath: path.join(stateDir, "gate.log"),
		backupsDir: path.join(stateDir, "backups"),
		adminTokenPath: path.join(stateDir, "admin.token"),
		sessionsDir: path.join(stateDir, "sessions"),
	};
}
