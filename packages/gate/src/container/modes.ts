/**
 * Container view of the on/dry-run/off mode matrix.
 *
 * The authoritative policy lives in `shared/policy.ts`, but that module imports
 * `@oh-my-pi/pi-utils` (canonical JSON hashing); the container bundle must stay
 * self-contained (built-ins + relative modules only), so this file mirrors the
 * small mode matrix and re-exports the dependency-free refusal guard.
 *
 *   on       checks run, failures refuse
 *   dry-run  checks run and are recorded, failures never refuse
 *   off      no checks at all, pure forwarding
 *
 * The active mode is persisted in `GateState.mode`, not in config.json.
 */

import type { GateMode } from "../shared/types";

export { shouldRefuse } from "../shared/refusal";

export interface ModePolicy {
	/** `on` and `dry-run` run checks; `off` is pure forwarding. */
	checks: boolean;
	/** Only `on` refuses traffic. */
	refuses: boolean;
	/** Only `dry-run` may write config (host-side; the container never writes). */
	configWritable: boolean;
	/** Benchmarks are meaningful only while checks run. */
	metrics: boolean;
}

/** Must stay in sync with `modePolicy` in `shared/policy.ts`. */
export function modePolicy(mode: GateMode): ModePolicy {
	return {
		checks: mode !== "off",
		refuses: mode === "on",
		configWritable: mode === "dry-run",
		metrics: mode !== "off",
	};
}
