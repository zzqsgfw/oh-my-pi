/**
 * Fetch-based client for a running gate's loopback admin API.
 *
 * Every failure is a structured `GateClientError` (HTTP status, malformed
 * response, network error, timeout) so `/ip-gate status` and the launcher can
 * report a plain provider-side error without leaking stack traces.
 */

import {
	GATE_ADMIN_ROUTES,
	GATE_ADMIN_TOKEN_HEADER,
	type FetchLike,
	type GateAdminReloadRequest,
	type GateHealthResponse,
	type HostClient,
	type HostClientOptions,
} from "../shared/interfaces";
import { isGateMode } from "../shared/types";
import type { GateMode, GateState, GateVerdict } from "../shared/types";

export type GateClientErrorCode = "http_error" | "invalid_response" | "network_error" | "timeout" | "invalid_url";

export class GateClientError extends Error {
	readonly code: GateClientErrorCode;
	readonly status: number | null;
	readonly url: string | null;
	readonly body: string | null;

	constructor(
		code: GateClientErrorCode,
		message: string,
		options: { status?: number | null; url?: string | null; body?: string | null; cause?: unknown } = {},
	) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "GateClientError";
		this.code = code;
		this.status = options.status ?? null;
		this.url = options.url ?? null;
		this.body = options.body ?? null;
	}
}

const DEFAULT_TIMEOUT_MS = 10_000;
/** Cap on an error response body kept in `GateClientError.body`. */
const MAX_ERROR_BODY_CHARS = 4_096;

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function malformed(url: string, detail: string): GateClientError {
	return new GateClientError("invalid_response", `unexpected gate response from ${url}: ${detail}`, { url });
}

function assertHealth(value: unknown, url: string): GateHealthResponse {
	if (
		!isRecord(value) ||
		typeof value.ok !== "boolean" ||
		!isGateMode(value.mode) ||
		typeof value.version !== "string" ||
		!(value.pid === null || typeof value.pid === "number") ||
		typeof value.uptimeMs !== "number"
	) {
		throw malformed(url, "expected a /healthz document");
	}
	return value as unknown as GateHealthResponse;
}

function assertState(value: unknown, url: string): GateState {
	if (
		!isRecord(value) ||
		typeof value.version !== "number" ||
		!isGateMode(value.mode) ||
		typeof value.updatedAt !== "string" ||
		typeof value.configHash !== "string" ||
		!isRecord(value.health) ||
		typeof value.health.healthy !== "boolean"
	) {
		throw malformed(url, "expected a /state document");
	}
	return value as unknown as GateState;
}

function assertVerdict(value: unknown, url: string): GateVerdict {
	if (
		!isRecord(value) ||
		typeof value.ok !== "boolean" ||
		!isGateMode(value.mode) ||
		typeof value.checkedAt !== "string"
	) {
		throw malformed(url, "expected a check verdict");
	}
	return value as unknown as GateVerdict;
}

/**
 * `HostClient` against `http://127.0.0.1:<port>`.
 *
 * The token is always sent in `x-omp-gate-token`; the gate ignores it on
 * routes that need none. `timeoutMs` bounds each request.
 */
export class FetchHostClient implements HostClient {
	readonly baseUrl: string;
	private readonly token: string | undefined;
	private readonly fetchImpl: FetchLike;
	private readonly timeoutMs: number;

	constructor(options: HostClientOptions) {
		const base = options.baseUrl.trim().replace(/\/+$/, "");
		let parsed: URL;
		try {
			parsed = new URL(base);
		} catch (error) {
			throw new GateClientError(
				"invalid_url",
				`invalid gate base URL "${options.baseUrl}": ${errorMessage(error)}`,
				{
					url: options.baseUrl,
					cause: error,
				},
			);
		}
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
			throw new GateClientError("invalid_url", `gate base URL must be http(s), got ${parsed.protocol}`, {
				url: base,
			});
		}
		this.baseUrl = base;
		this.token = options.token?.trim() || undefined;
		this.fetchImpl = options.fetch ?? globalThis.fetch;
		this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	}

	async health(): Promise<GateHealthResponse> {
		const { body, url } = await this.request(GATE_ADMIN_ROUTES.health, { method: "GET" });
		return assertHealth(body, url);
	}

	async state(): Promise<GateState> {
		const { body, url } = await this.request(GATE_ADMIN_ROUTES.state, { method: "GET" });
		return assertState(body, url);
	}

	async setMode(mode: GateMode): Promise<GateState> {
		if (!isGateMode(mode)) {
			throw new GateClientError("invalid_response", `invalid gate mode "${String(mode)}"`);
		}
		const { body, url } = await this.request(GATE_ADMIN_ROUTES.mode, { method: "POST", body: { mode } });
		return assertState(body, url);
	}

	async check(): Promise<GateVerdict> {
		const { body, url } = await this.request(GATE_ADMIN_ROUTES.check, { method: "POST", body: {} });
		return assertVerdict(body, url);
	}

	async reload(request: GateAdminReloadRequest = {}): Promise<GateState> {
		const { body, url } = await this.request(GATE_ADMIN_ROUTES.reload, { method: "POST", body: request });
		return assertState(body, url);
	}

	private headers(hasBody: boolean): Record<string, string> {
		const headers: Record<string, string> = { accept: "application/json" };
		if (hasBody) {
			headers["content-type"] = "application/json";
		}
		if (this.token) {
			headers[GATE_ADMIN_TOKEN_HEADER] = this.token;
		}
		return headers;
	}

	private async request(
		pathname: string,
		init: { method: "GET" | "POST"; body?: unknown },
	): Promise<{ body: unknown; url: string }> {
		const url = `${this.baseUrl}${pathname}`;
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), this.timeoutMs);
		try {
			let response: Response;
			let text: string;
			try {
				response = await this.fetchImpl(url, {
					method: init.method,
					headers: this.headers(init.body !== undefined),
					body: init.body === undefined ? undefined : JSON.stringify(init.body),
					signal: controller.signal,
				});
				text = await response.text();
			} catch (error) {
				if (controller.signal.aborted) {
					throw new GateClientError("timeout", `gate request timed out after ${this.timeoutMs}ms: ${url}`, {
						url,
						cause: error,
					});
				}
				throw new GateClientError("network_error", `gate request failed: ${url}: ${errorMessage(error)}`, {
					url,
					cause: error,
				});
			}

			if (!response.ok) {
				throw new GateClientError(
					"http_error",
					`gate ${init.method} ${pathname} returned HTTP ${response.status}${summarizeBody(text)}`,
					{ status: response.status, url, body: text.slice(0, MAX_ERROR_BODY_CHARS) },
				);
			}

			let parsed: unknown = null;
			if (text.trim().length > 0) {
				try {
					parsed = JSON.parse(text);
				} catch (error) {
					throw malformed(url, `body is not JSON (${errorMessage(error)})`);
				}
			}
			return { body: parsed, url };
		} finally {
			clearTimeout(timer);
		}
	}
}

function summarizeBody(text: string): string {
	const trimmed = text.trim();
	if (trimmed.length === 0) {
		return "";
	}
	try {
		const parsed = JSON.parse(trimmed) as Record<string, unknown>;
		if (isRecord(parsed)) {
			const message = parsed.error ?? parsed.message ?? parsed.reason;
			if (typeof message === "string" && message.trim().length > 0) {
				return `: ${message.trim()}`;
			}
		}
	} catch {
		// Not JSON; fall through to the truncated raw body.
	}
	const snippet = trimmed.length > 200 ? `${trimmed.slice(0, 200)}…` : trimmed;
	return `: ${snippet}`;
}

export function createHostClient(options: HostClientOptions): HostClient {
	return new FetchHostClient(options);
}
