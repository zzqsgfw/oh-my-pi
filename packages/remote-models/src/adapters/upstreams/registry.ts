/**
 * Upstream adapter registry.
 *
 * Contract for the adapter modules:
 *
 *   src/adapters/upstreams/forward.ts -> createForwardAdapter(config)  pi-native forward
 *   src/adapters/upstreams/serve.ts   -> createServeAdapter(config)    OpenAI-compatible serve
 *
 * All receive the *normalized* UpstreamConfig produced by parseConfig():
 * defaults are already applied, secrets are referenced by env var name only.
 * `type` selects the transport: `forward` speaks the OMP pi-native protocol
 * (`wire: "pi-native"`); `serve` speaks OpenAI-compatible HTTP and is kept as
 * design space for vLLM-style engines.
 */

import type { UpstreamAdapter, UpstreamConfig } from "../../shared/types";
import { createForwardAdapter } from "./forward";
import { createServeAdapter } from "./serve";

/** Factory signature shared by createForwardAdapter / createServeAdapter. */
export type AdapterFactory = (config: UpstreamConfig) => UpstreamAdapter;

/** Build the adapter for one upstream config; type picks the impl. */
export function createAdapter(config: UpstreamConfig): UpstreamAdapter {
	switch (config.type) {
		case "forward":
			return createForwardAdapter(config);
		case "serve":
			return createServeAdapter(config);
		default: {
			const unknownType: never = config.type;
			throw new Error(`unknown upstream type: ${String(unknownType)}`);
		}
	}
}
