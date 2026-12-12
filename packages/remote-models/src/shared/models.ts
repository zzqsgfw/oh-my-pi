/**
 * Model catalog helpers: RemoteModelSpec -> ExposedModel, prefix handling,
 * route resolution, and upstream URL joining.
 */

import { type ExposedModel, type RemoteModelInput, type RemoteModelSpec, type UpstreamConfig } from "./types";

export const DEFAULT_DISCOVERY_PATH = "/v1/models";
export const PI_NATIVE_MODELS_PATH = "/v1/pi/models";
export const PI_NATIVE_STREAM_PATH = "/v1/pi/stream";
export const DEFAULT_MODEL_INPUT: readonly RemoteModelInput[] = ["text"];

/** Exposure id = prefix + upstream-native id. Prefix defaults to "". */
export function exposedModelId(prefix: string, upstreamModelId: string): string {
	return `${prefix}${upstreamModelId}`;
}

/** Convert one static spec to the client-facing model descriptor. */
export function toExposedModel(
	upstream: Pick<UpstreamConfig, "id" | "type">,
	spec: RemoteModelSpec,
	prefix = "",
): ExposedModel {
	const id = exposedModelId(prefix, spec.id);
	const model: ExposedModel = {
		id,
		upstreamId: spec.id,
		upstream: upstream.id,
		upstreamType: upstream.type,
		name: spec.name ?? id,
		input: [...(spec.input ?? DEFAULT_MODEL_INPUT)],
		ownedBy: spec.ownedBy ?? upstream.id,
		created: spec.created ?? 0,
	};
	if (spec.contextWindow !== undefined) model.contextWindow = spec.contextWindow;
	if (spec.maxTokens !== undefined) model.maxTokens = spec.maxTokens;
	if (spec.cost !== undefined) model.cost = { ...spec.cost };
	return model;
}

/** Prefix-applied catalog for a static upstream; empty for discover upstreams. */
export function staticExposedModels(upstream: UpstreamConfig): ExposedModel[] {
	if (upstream.models.source !== "static") return [];
	return upstream.models.entries.map(entry => toExposedModel(upstream, entry, upstream.models.prefix));
}

/** A resolved route: exposed id -> upstream config + upstream-native model id. */
export interface ModelRoute {
	upstreamId: string;
	upstreamModelId: string;
	exposed: ExposedModel;
}

/**
 * Resolve an exposed model id to an upstream.
 *
 * Static catalogs win by exact exposed id. Otherwise the discover upstream
 * with the longest matching prefix that leaves a non-empty native id wins.
 * Returns null when nothing matches; callers answer 404.
 */
export function resolveModelRoute(modelId: string, upstreams: readonly UpstreamConfig[]): ModelRoute | null {
	for (const upstream of upstreams) {
		if (upstream.models.source !== "static") continue;
		for (const spec of upstream.models.entries) {
			const exposed = toExposedModel(upstream, spec, upstream.models.prefix);
			if (exposed.id === modelId) {
				return { upstreamId: upstream.id, upstreamModelId: spec.id, exposed };
			}
		}
	}

	let best: { upstream: UpstreamConfig; upstreamModelId: string } | null = null;
	for (const upstream of upstreams) {
		if (upstream.models.source !== "discover") continue;
		const prefix = upstream.models.prefix;
		if (!modelId.startsWith(prefix)) continue;
		const upstreamModelId = modelId.slice(prefix.length);
		if (upstreamModelId.length === 0) continue;
		if (best === null || prefix.length > best.upstream.models.prefix.length) {
			best = { upstream, upstreamModelId };
		}
	}
	if (best === null) return null;
	return {
		upstreamId: best.upstream.id,
		upstreamModelId: best.upstreamModelId,
		exposed: toExposedModel(best.upstream, { id: best.upstreamModelId }, best.upstream.models.prefix),
	};
}

/**
 * Join a request path onto an upstream base URL without duplicating `/v1`.
 *
 * - base "https://h:8000/v1" + "/v1/chat/completions" -> "https://h:8000/v1/chat/completions"
 * - base "https://h:8000"    + "/v1/chat/completions" -> "https://h:8000/v1/chat/completions"
 * - base "https://h:8000/api" + "/v1/models"          -> "https://h:8000/api/v1/models"
 *
 * `baseUrl` never carries a query or fragment (config validation rejects it).
 * A query string on `requestPath` is preserved.
 */
export function joinUpstreamUrl(baseUrl: string, requestPath: string): string {
	const base = new URL(baseUrl);
	const basePath = base.pathname.replace(/\/+$/, "");
	let path = requestPath.trim();
	if (path.length === 0) path = "/";
	if (!path.startsWith("/")) path = `/${path}`;
	if (/\/v1$/.test(basePath)) {
		if (path === "/v1") path = "/";
		else if (path.startsWith("/v1/") || path.startsWith("/v1?")) path = path.slice(3) || "/";
	}
	if (path === "/" && basePath.length > 0) path = "";
	return `${base.origin}${basePath}${path}`;
}
