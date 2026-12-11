/**
 * Server-side client authentication.
 *
 * Config only names environment variables (`tokenEnv`); the matching token is
 * read from the server environment once at startup and kept in memory. Every
 * presented token is compared against *all* configured tokens in constant
 * time, so neither token values nor their positions leak through timing.
 *
 * `auth.mode: "none"` is only legal for loopback listeners (enforced by
 * `parseConfig`); requests are then attributed to a synthetic client.
 * `"mtls+bearer"` means the TLS transport already proved the peer holds a
 * CA-signed client certificate; bearer tokens still map requests to clients
 * (limits, `allowModels`). The certificate itself is never read or logged.
 *
 * `/v1beta/*` (Gemini passthrough) also accepts the edge token in
 * `x-goog-api-key`, because Gemini SDKs send credentials there. The header is
 * consumed for edge auth only and never forwarded upstream.
 */

import { timingSafeEqual as nodeTimingSafeEqual } from "node:crypto";
import type { AuthClientConfig, ServerAuthConfig } from "../shared/types";

/** A configured client with its token resolved from the environment. */
export interface AuthClient {
	id: string;
	token: string;
	/** Optional exposed-model allow-list; `undefined` allows every model. */
	allowModels?: ReadonlySet<string>;
}

export type AuthFailureReason = "missing_token" | "invalid_token";

export type AuthResult = { ok: true; client: AuthClient } | { ok: false; reason: AuthFailureReason };

export interface AuthRegistry {
	mode: "bearer" | "none" | "mtls+bearer";
	/** Synthetic identity used when auth is disabled. */
	anonymousClient: AuthClient;
	authenticate(req: Request, options?: AuthenticateOptions): AuthResult;
}

export interface AuthenticateOptions {
	/** Accept `x-goog-api-key` as an edge-token source (Gemini routes). */
	allowGoogApiKeyHeader?: boolean;
}

const TOKEN_ENCODER = new TextEncoder();
const BEARER_RE = /^Bearer\s+(.+)$/i;

/** Minimum bearer-token length accepted at startup. */
export const MIN_CLIENT_TOKEN_LENGTH = 16;

export class AuthConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "AuthConfigError";
	}
}

/**
 * Constant-time byte comparison that also hides length differences: both
 * buffers are walked to the end of the longer one. Falls back to a manual
 * XOR accumulator when `node:crypto.timingSafeEqual` is unavailable.
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length === b.length && typeof nodeTimingSafeEqual === "function") {
		return nodeTimingSafeEqual(a, b);
	}
	const length = Math.max(a.length, b.length);
	let diff = a.length ^ b.length;
	for (let i = 0; i < length; i++) {
		diff |= ((i < a.length ? a[i] : 0) | 0) ^ ((i < b.length ? b[i] : 0) | 0);
	}
	return diff === 0;
}

/** The token of an `Authorization: Bearer <token>` header, trimmed. */
export function readBearerToken(req: Request): string | undefined {
	const header = req.headers.get("authorization");
	if (!header) return undefined;
	const match = BEARER_RE.exec(header);
	if (!match) return undefined;
	const token = match[1]!.trim();
	return token.length > 0 ? token : undefined;
}

/** The token of an `x-goog-api-key` header (Gemini-style edge credential). */
export function readGoogApiKeyToken(req: Request): string | undefined {
	const header = req.headers.get("x-goog-api-key");
	if (header === null) return undefined;
	const token = header.trim();
	return token.length > 0 ? token : undefined;
}

function readPresentedToken(req: Request, options: AuthenticateOptions | undefined): string | undefined {
	const bearer = readBearerToken(req);
	if (bearer !== undefined) return bearer;
	if (options?.allowGoogApiKeyHeader === true) return readGoogApiKeyToken(req);
	return undefined;
}

/**
 * Resolve every configured client's token from `env`.
 *
 * Fails closed: a missing, empty or too-short (< 16 characters) environment
 * variable is a startup error, naming the client and variable (never a token
 * value).
 */
export function resolveAuthClients(
	auth: ServerAuthConfig,
	env: Record<string, string | undefined> = process.env,
): AuthClient[] {
	if (auth.mode === "none") return [];
	return auth.clients.map((client: AuthClientConfig): AuthClient => {
		const token = env[client.tokenEnv];
		if (token === undefined || token.length === 0) {
			throw new AuthConfigError(`auth client "${client.id}": environment variable ${client.tokenEnv} is not set`);
		}
		if (token.length < MIN_CLIENT_TOKEN_LENGTH) {
			// Never echo the value; name only the client and the env var.
			throw new AuthConfigError(
				`auth client "${client.id}": environment variable ${client.tokenEnv} holds a token shorter than ${MIN_CLIENT_TOKEN_LENGTH} characters`,
			);
		}
		const resolved: AuthClient = { id: client.id, token };
		if (client.allowModels !== undefined) resolved.allowModels = new Set(client.allowModels);
		return resolved;
	});
}

/** Build the request-time auth registry. Throws `AuthConfigError` on missing tokens. */
export function createAuthRegistry(
	auth: ServerAuthConfig,
	env: Record<string, string | undefined> = process.env,
): AuthRegistry {
	const clients = resolveAuthClients(auth, env);
	const anonymousClient: AuthClient = { id: "anonymous", token: "" };

	if (auth.mode === "none") {
		return {
			mode: "none",
			anonymousClient,
			authenticate: () => ({ ok: true, client: anonymousClient }),
		};
	}

	return {
		mode: auth.mode,
		anonymousClient,
		authenticate(req: Request, options?: AuthenticateOptions): AuthResult {
			const presentedToken = readPresentedToken(req, options);
			if (presentedToken === undefined) return { ok: false, reason: "missing_token" };
			const presented = TOKEN_ENCODER.encode(presentedToken);

			// Walk every client even after a hit so the loop's timing does not
			// depend on which (or whether a) token matched.
			let matched: AuthClient | undefined;
			for (const client of clients) {
				if (timingSafeEqual(presented, TOKEN_ENCODER.encode(client.token))) matched = client;
			}
			return matched === undefined ? { ok: false, reason: "invalid_token" } : { ok: true, client: matched };
		},
	};
}

/** True when `client` may use the exposed model id. */
export function isModelAllowed(client: AuthClient, modelId: string): boolean {
	return client.allowModels === undefined || client.allowModels.has(modelId);
}
