/**
 * Upstream adapter registry.
 *
 * Contract for the adapter modules:
 *
 *   src/upstreams/forward.ts -> createForwardAdapter(config)  OpenAI-compatible forward
 *   src/upstreams/gemini.ts  -> createGeminiAdapter(config)   native /v1beta passthrough
 *   src/upstreams/serve.ts   -> createServeAdapter(config)    OpenAI-compatible serve
 *
 * All receive the *normalized* UpstreamConfig produced by parseConfig():
 * defaults are already applied, secrets are referenced by env var name only.
 * `wire` selects the protocol: `forward` + `wire: "gemini"` is a native
 * Gemini passthrough; `forward` + `wire: "pi-native"` is the OMP pi-native
 * protocol; every other upstream speaks OpenAI-compatible HTTP.
 */

import type { UpstreamAdapter, UpstreamConfig } from "../shared/types";
import { createForwardAdapter } from "./forward";
import { createGeminiAdapter } from "./gemini";
import { createServeAdapter } from "./serve";

/** Factory signature shared by createForwardAdapter / createServeAdapter. */
export type AdapterFactory = (config: UpstreamConfig) => UpstreamAdapter;

/** Build the adapter for one upstream config; wire/type pick the impl. */
export function createAdapter(config: UpstreamConfig): UpstreamAdapter {
	switch (config.type) {
		case "forward":
			return config.wire === "gemini" ? createGeminiAdapter(config) : createForwardAdapter(config);
		case "serve":
			return createServeAdapter(config);
		default: {
			const unknownType: never = config.type;
			throw new Error(`unknown upstream type: ${String(unknownType)}`);
		}
	}
}
