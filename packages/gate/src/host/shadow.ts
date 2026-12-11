/**
 * Production shadow-gate runner for `omp gate bench --config <draft> --shadow`.
 *
 * Starts the real container runtime in-process on an ephemeral loopback port
 * with the candidate config, so a benchmark exercises the same resolver,
 * DNS-bound fetch, and full check as live forwarding without touching the live
 * container or port. Closing the handle stops the shadow instance.
 */

import { randomBytes } from "node:crypto";
import type { GateLogger } from "../shared/interfaces";
import type { Clock } from "../shared/types";
import type { ShadowGateHandle, ShadowGateRunner, ShadowGateStartRequest } from "./bench";

export interface InProcessShadowGateRunnerOptions {
	clock?: Clock;
	logger?: GateLogger;
}

export function createInProcessShadowGateRunner(options: InProcessShadowGateRunnerOptions = {}): ShadowGateRunner {
	return {
		async start(request: ShadowGateStartRequest): Promise<ShadowGateHandle> {
			// Load the container runtime lazily: live-only benches should not pay
			// for (or link) the proxy implementation.
			const { startGateRuntime } = await import("../container/runtime");
			const token = randomBytes(32).toString("base64url");
			const runtime = await startGateRuntime({
				config: request.config,
				configHash: request.configHash,
				mode: request.mode,
				adminToken: token,
				listenHost: "127.0.0.1",
				port: 0,
				clock: options.clock,
				logger: options.logger,
			});
			return {
				url: runtime.server.url,
				token,
				mode: request.mode,
				close: () => runtime.stop(),
			};
		},
	};
}
