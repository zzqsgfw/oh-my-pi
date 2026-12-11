/**
 * Model catalog helpers: RemoteModelSpec -> ExposedModel -> OpenAI model JSON,
 * prefix handling, route resolution, and upstream URL joining.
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

/** OpenAI `/v1/models` list entry. */
export interface OpenAIModelJson {
	id: string;
	object: "model";
	created: number;
	owned_by: string;
}

export function toOpenAIModelJson(model: ExposedModel): OpenAIModelJson {
	return {
		id: model.id,
		object: "model",
		created: model.created,
		owned_by: model.ownedBy,
	};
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

/* ------------------------------------------------------------------------- */
/* Gemini native passthrough routes                                           */
/* ------------------------------------------------------------------------- */

export const GEMINI_MODELS_PATH = "/v1beta/models";

/** A `/v1beta/*` route accepted for native passthrough. */
export type GeminiRoute =
	| { kind: "listModels" }
	| { kind: "getModel"; model: string }
	| { kind: "generateContent"; model: string }
	| { kind: "streamGenerateContent"; model: string };

/** Gemini model id charset after percent-decoding; no separators or `..`. */
const GEMINI_MODEL_ID_RE = /^[A-Za-z0-9._-]+$/;

function isGeminiModelId(id: string): boolean {
	return GEMINI_MODEL_ID_RE.test(id) && id !== "." && !id.includes("..");
}

function decodePathname(pathname: string): string | null {
	try {
		return decodeURIComponent(pathname);
	} catch {
		return null;
	}
}

/**
 * Match one of the four passthrough routes on the *decoded* pathname.
 *
 * Returns null for everything else (unknown prefixes, extra path segments,
 * non-Gemini actions, bad percent-encoding, `..`, slashes or colons inside
 * the model id). The server answers 404 for null.
 */
export function matchGeminiRoute(pathname: string): GeminiRoute | null {
	const decoded = decodePathname(pathname);
	if (decoded === null) return null;
	if (decoded === GEMINI_MODELS_PATH) return { kind: "listModels" };
	const prefix = `${GEMINI_MODELS_PATH}/`;
	if (!decoded.startsWith(prefix)) return null;
	const rest = decoded.slice(prefix.length);
	const colon = rest.indexOf(":");
	if (colon >= 0) {
		const model = rest.slice(0, colon);
		const action = rest.slice(colon + 1);
		if (!isGeminiModelId(model)) return null;
		if (action === "generateContent") return { kind: "generateContent", model };
		if (action === "streamGenerateContent") return { kind: "streamGenerateContent", model };
		return null;
	}
	if (!isGeminiModelId(rest)) return null;
	return { kind: "getModel", model: rest };
}

/**
 * Query whitelist for Gemini routes: only `alt=sse` may pass through.
 *
 * `key` (and every other parameter) is rejected so client credentials and
 * unsupported options never reach the upstream. Returns the canonical query
 * to forward ("" or "?alt=sse").
 */
export function validateGeminiQuery(search: string): { ok: true; search: string } | { ok: false; reason: string } {
	if (search.length === 0 || search === "?") return { ok: true, search: "" };
	let params: URLSearchParams;
	try {
		params = new URLSearchParams(search);
	} catch {
		return { ok: false, reason: "invalid_query" };
	}
	let sawAlt = false;
	for (const [name, value] of params) {
		if (name !== "alt") return { ok: false, reason: "forbidden_query" };
		if (value !== "sse" || sawAlt) return { ok: false, reason: "forbidden_query" };
		sawAlt = true;
	}
	return { ok: true, search: sawAlt ? "?alt=sse" : "" };
}
