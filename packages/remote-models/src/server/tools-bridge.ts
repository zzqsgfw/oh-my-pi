/**
 * Tool-bridge WebSocket proxy for the public edge.
 *
 * One exact route (config `tools.path`, default `/v1/tools/bridge`) accepts a
 * device WebSocket over the same listener/TLS as the model API. The edge:
 *
 *   1. authenticates the device with a tools token (a separate namespace from
 *      model tokens; the TLS layer has already required a client certificate
 *      on public listeners),
 *   2. opens exactly one loopback WebSocket to the tool broker and injects the
 *      broker bridge token — the client's Authorization header, certificate
 *      and token are never forwarded,
 *   3. relays text/binary frames in both directions.
 *
 * Frames that arrive before the broker socket is open are buffered up to
 * `MAX_UPSTREAM_BUFFER_BYTES`; beyond that the device is closed with 1009.
 * The proxy never exposes `/v1/tools/exec` or `/v1/tools/cancel`.
 *
 * Logging is metadata-only: event, clientId, peer address, status/reason and
 * duration. Frame contents, argv, output and tokens never reach the log.
 */

import type { Server, ServerWebSocket } from "bun";
import { lookup } from "node:dns/promises";
import { DEFAULT_TOOLS_PATH, isLoopbackHostname } from "../shared/config";
import type { ToolsClientConfig, ToolsConfig } from "../shared/types";
import { MIN_CLIENT_TOKEN_LENGTH, readBearerToken, timingSafeEqual } from "./auth";
import type { LogFn } from "./log";

/** Frames buffered while the upstream broker socket is still connecting. */
export const MAX_UPSTREAM_BUFFER_BYTES = 512 * 1024;

/** Largest single frame accepted from a device (matches the broker's cap). */
export const MAX_FRAME_BYTES = 2 * 1024 * 1024;

const TOKEN_ENCODER = new TextEncoder();
const LOOPBACK_PROTOCOLS = new Set(["ws:", "wss:"]);

export interface ToolsBridgeClient {
	id: string;
	token: string;
}

/** Resolved tool credentials; tokens are read from the environment once. */
export interface ResolvedToolsAuth {
	clients: ToolsBridgeClient[];
	upstreamToken: string;
}

export class ToolsAuthConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ToolsAuthConfigError";
	}
}

function readEnvToken(
	env: Record<string, string | undefined>,
	name: string,
	label: string,
): string {
	const token = env[name];
	if (token === undefined || token.length === 0) {
		throw new ToolsAuthConfigError(`${label}: environment variable ${name} is not set`);
	}
	if (token.length < MIN_CLIENT_TOKEN_LENGTH) {
		// Never echo the value; name only the label and the env var.
		throw new ToolsAuthConfigError(
			`${label}: environment variable ${name} holds a token shorter than ${MIN_CLIENT_TOKEN_LENGTH} characters`,
		);
	}
	return token;
}

/**
 * Validate an enabled tools section and resolve every token from `env`.
 * Disabled sections resolve to `undefined`. Throws `ToolsAuthConfigError`
 * (startup failure) on missing/too-short tokens or missing fields.
 */
export function resolveToolsAuth(
	config: ToolsConfig,
	env: Record<string, string | undefined> = process.env,
): ResolvedToolsAuth | undefined {
	if (!config.enabled) return undefined;
	if (config.path === undefined || config.path.length === 0) {
		throw new ToolsAuthConfigError("tools.path is required when tools.enabled is true");
	}
	if (config.upstreamUrl === undefined || config.upstreamUrl.length === 0) {
		throw new ToolsAuthConfigError("tools.upstreamUrl is required when tools.enabled is true");
	}
	if (config.upstreamTokenEnv === undefined || config.upstreamTokenEnv.length === 0) {
		throw new ToolsAuthConfigError("tools.upstreamTokenEnv is required when tools.enabled is true");
	}
	const configured: ToolsClientConfig[] = config.clients ?? [];
	if (configured.length === 0) {
		throw new ToolsAuthConfigError("tools.clients must list at least one client when tools.enabled is true");
	}

	const clients = configured.map((client): ToolsBridgeClient => {
		const token = readEnvToken(env, client.tokenEnv, `tools client "${client.id}"`);
		return { id: client.id, token };
	});
	const upstreamToken = readEnvToken(env, config.upstreamTokenEnv, "tools upstream");
	return { clients, upstreamToken };
}

/** Reject token values reused across the model and tools namespaces. */
export function assertDistinctToolTokens(
	modelClients: readonly { id: string; token: string }[],
	toolsAuth: ResolvedToolsAuth,
): void {
	const modelTokens = new Set(modelClients.map(client => client.token));
	for (const client of toolsAuth.clients) {
		if (modelTokens.has(client.token)) {
			throw new ToolsAuthConfigError(
				`tools client "${client.id}" uses the same token value as a model auth client; tools and model tokens must differ`,
			);
		}
	}
	const toolTokens = new Set(toolsAuth.clients.map(client => client.token));
	if (toolTokens.has(toolsAuth.upstreamToken)) {
		throw new ToolsAuthConfigError(
			"tools.upstreamTokenEnv must hold a token distinct from every edge tools token",
		);
	}
}

export type ToolsAuthFailureReason = "missing_token" | "invalid_token";

/**
 * Constant-time tools-token authentication. Every configured client is
 * compared so the loop does not reveal which entry (if any) matched.
 */
export function authenticateToolsRequest(
	req: Request,
	clients: readonly ToolsBridgeClient[],
): { ok: true; client: ToolsBridgeClient } | { ok: false; reason: ToolsAuthFailureReason } {
	const presented = readBearerToken(req);
	if (presented === undefined) return { ok: false, reason: "missing_token" };
	const bytes = TOKEN_ENCODER.encode(presented);
	let matched: ToolsBridgeClient | undefined;
	for (const client of clients) {
		if (timingSafeEqual(bytes, TOKEN_ENCODER.encode(client.token))) matched = client;
	}
	return matched === undefined ? { ok: false, reason: "invalid_token" } : { ok: true, client: matched };
}

/** A frame relayed verbatim: text stays text, binary stays binary. */
export type BridgeFrame = string | Uint8Array;

/**
 * Bounded FIFO for frames received before the upstream socket opens.
 * `push` returns false when the cap would be exceeded; the caller then closes
 * the device with 1009.
 */
export class UpstreamFrameBuffer {
	readonly #maxBytes: number;
	#frames: BridgeFrame[] = [];
	#bytes = 0;

	constructor(maxBytes: number = MAX_UPSTREAM_BUFFER_BYTES) {
		this.#maxBytes = maxBytes;
	}

	get byteLength(): number {
		return this.#bytes;
	}

	get size(): number {
		return this.#frames.length;
	}

	push(frame: BridgeFrame): boolean {
		const size = typeof frame === "string" ? Buffer.byteLength(frame) : frame.byteLength;
		if (size > this.#maxBytes - this.#bytes) return false;
		this.#frames.push(frame);
		this.#bytes += size;
		return true;
	}

	drain(): BridgeFrame[] {
		const frames = this.#frames;
		this.#frames = [];
		this.#bytes = 0;
		return frames;
	}

	clear(): void {
		this.#frames = [];
		this.#bytes = 0;
	}
}

/** Per-connection state attached by `server.upgrade`. */
export interface ToolsBridgeWsData {
	clientId: string;
	remote?: string;
	connectedAt: number;
	upstream?: WebSocket;
	upstreamOpen: boolean;
	closed: boolean;
	buffer: UpstreamFrameBuffer;
}

export interface ToolsBridgeOptions {
	config: ToolsConfig;
	env?: Record<string, string | undefined>;
	log: LogFn;
	/** Clock in epoch milliseconds; tests inject a fake clock. */
	now?: () => number;
}

/**
 * The WebSocket handler and route handler for the tool bridge. One instance
 * per server; at most one device connection is active at a time.
 */
export class ToolsBridge {
	readonly #config: ToolsConfig;
	readonly #log: LogFn;
	readonly #now: () => number;
	readonly #path: string;
	readonly #enabled: boolean;
	readonly #auth: ResolvedToolsAuth | undefined;

	#active: ServerWebSocket<ToolsBridgeWsData> | undefined;
	#pendingClientId: string | undefined;
	#stopped = false;

	constructor(options: ToolsBridgeOptions) {
		this.#config = options.config;
		this.#log = options.log;
		this.#now = options.now ?? Date.now;
		this.#enabled = options.config.enabled;
		this.#path = options.config.path ?? DEFAULT_TOOLS_PATH;
		this.#auth = resolveToolsAuth(options.config, options.env ?? process.env);
	}

	/** Resolved tool credentials (undefined when disabled); for startup checks. */
	get auth(): ResolvedToolsAuth | undefined {
		return this.#auth;
	}

	get path(): string {
		return this.#path;
	}

	get enabled(): boolean {
		return this.#enabled;
	}

	/**
	 * True for the configured route and any trailing/sub-path variant. The
	 * variants are refused with 404 by `handle` so they never fall through to
	 * the model auth surface.
	 */
	matches(url: URL): boolean {
		return url.pathname === this.#path || url.pathname.startsWith(`${this.#path}/`);
	}

	get websocket(): {
		open(ws: ServerWebSocket<ToolsBridgeWsData>): void;
		message(ws: ServerWebSocket<ToolsBridgeWsData>, message: string | Buffer): void;
		close(ws: ServerWebSocket<ToolsBridgeWsData>, code: number, reason: string): void;
		maxPayloadLength: number;
	} {
		return {
			open: ws => this.#handleOpen(ws),
			message: (ws, message) => this.#handleMessage(ws, message),
			close: (ws, code, reason) => this.#handleClose(ws, code, reason),
			maxPayloadLength: MAX_FRAME_BYTES,
		};
	}

	/**
	 * Handle a request that matched the tools path. Returns a `Response` to
	 * reject, or `undefined` after a successful upgrade.
	 */
	handle(
		req: Request,
		server: Server<ToolsBridgeWsData>,
		remote: string | undefined,
	): Response | undefined {
		const url = new URL(req.url);

		// Exact route only: trailing/suffix variants and query strings are not
		// the bridge, even when the origin path matches.
		if (url.pathname !== this.#path) return this.#json(404, "not found");
		if (url.search.length > 0) return this.#json(404, "not found");

		if (!this.#enabled || this.#auth === undefined) return this.#json(404, "not found");

		if (req.method !== "GET") return this.#methodNotAllowed();
		const upgrade = (req.headers.get("upgrade") ?? "").toLowerCase();
		if (!upgrade.split(",").some(token => token.trim() === "websocket")) {
			return this.#methodNotAllowed();
		}

		const auth = authenticateToolsRequest(req, this.#auth.clients);
		if (!auth.ok) {
			this.#log({
				event: "tools.auth.rejected",
				status: 401,
				reason: auth.reason,
				remote,
			});
			return this.#json(401, auth.reason === "missing_token" ? "missing bearer token" : "invalid bearer token", {
				"WWW-Authenticate": "Bearer",
			});
		}

		// One bridge at a time. Reservation happens before the upgrade so two
		// simultaneous requests cannot both pass the check.
		if (this.#active !== undefined || this.#pendingClientId !== undefined) {
			this.#log({ event: "tools.bridge.busy", client: auth.client.id, status: 409, remote });
			return this.#json(409, "a tool bridge is already connected", { "Retry-After": "5" });
		}
		this.#pendingClientId = auth.client.id;

		const upgraded = server.upgrade(req, {
			data: {
				clientId: auth.client.id,
				remote,
				connectedAt: this.#now(),
				upstreamOpen: false,
				closed: false,
				buffer: new UpstreamFrameBuffer(),
			},
		});
		if (!upgraded) {
			this.#pendingClientId = undefined;
			return this.#methodNotAllowed();
		}
		return undefined;
	}

	/** Close the active bridge and refuse new upgrades. */
	stop(): void {
		this.#stopped = true;
		this.#pendingClientId = undefined;
		const ws = this.#active;
		this.#active = undefined;
		if (ws === undefined) return;
		ws.data.closed = true;
		this.#closeUpstream(ws, "server stopping");
		try {
			ws.close(1001, "server stopping");
		} catch {
			// Already closed.
		}
	}

	#handleOpen(ws: ServerWebSocket<ToolsBridgeWsData>): void {
		if (this.#stopped) {
			ws.close(1001, "server stopping");
			return;
		}
		if (this.#pendingClientId !== ws.data.clientId || this.#active !== undefined) {
			// A reservation was lost (stop/close raced the upgrade).
			ws.close(1008, "bridge unavailable");
			return;
		}
		this.#pendingClientId = undefined;
		this.#active = ws;

		const auth = this.#auth;
		const upstreamUrl = this.#config.upstreamUrl;
		if (auth === undefined || upstreamUrl === undefined) {
			ws.close(1011, "tool bridge is not configured");
			this.#release(ws);
			return;
		}

		let upstream: WebSocket;
		try {
			upstream = new WebSocket(upstreamUrl, {
				// Only the edge's own broker credential reaches the broker. The
				// device Authorization header, token and TLS identity stay here.
				headers: { Authorization: `Bearer ${auth.upstreamToken}` },
			});
		} catch {
			this.#fail(ws, "upstream_connect_failed", 1011, "upstream connect failed");
			return;
		}
		upstream.binaryType = "arraybuffer";
		ws.data.upstream = upstream;
		let opened = false;

		upstream.onopen = () => {
			opened = true;
			if (ws.data.closed || this.#active !== ws) {
				this.#closeUpstream(ws, "client closed");
				return;
			}
			ws.data.upstreamOpen = true;
			const buffered = ws.data.buffer.drain();
			for (const frame of buffered) {
				try {
					// Buffered client frames go *to the broker*, never back to
					// the device.
					upstream.send(frame);
				} catch {
					this.#fail(ws, "upstream_send_failed", 1011, "upstream broker send failed");
					return;
				}
			}
			this.#log({
				event: "tools.bridge.open",
				client: ws.data.clientId,
				remote: ws.data.remote,
			});
		};

		upstream.onmessage = event => {
			if (ws.data.closed) return;
			const frame = toBridgeFrame(event.data);
			if (frame === undefined) return;
			try {
				ws.send(frame);
			} catch {
				this.#fail(ws, "client_send_failed", 1011, "client connection failed");
			}
		};

		upstream.onerror = () => {
			this.#fail(ws, "upstream_error", 1011, "upstream broker connection failed");
		};

		upstream.onclose = () => {
			ws.data.upstream = undefined;
			if (ws.data.closed) return;
			// A close before the handshake completed is a connect failure; after
			// it, the broker went away and the device must see the same.
			this.#fail(
				ws,
				opened ? "upstream_closed" : "upstream_connect_failed",
				1011,
				opened ? "upstream broker closed" : "upstream connect failed",
			);
		};
	}

	#handleMessage(ws: ServerWebSocket<ToolsBridgeWsData>, message: string | Buffer): void {
		if (ws.data.closed) return;
		const frame: BridgeFrame = typeof message === "string" ? message : new Uint8Array(message);
		const upstream = ws.data.upstream;
		if (upstream !== undefined && ws.data.upstreamOpen && upstream.readyState === WebSocket.OPEN) {
			try {
				upstream.send(frame);
			} catch {
				this.#fail(ws, "upstream_send_failed", 1011, "upstream broker send failed");
			}
			return;
		}
		if (!ws.data.buffer.push(frame)) {
			this.#fail(ws, "frame_buffer_overflow", 1009, "frames buffered before the broker connected exceed the limit");
		}
	}

	#handleClose(ws: ServerWebSocket<ToolsBridgeWsData>, code: number, _reason: string): void {
		ws.data.closed = true;
		this.#closeUpstream(ws, "client closed");
		const wasActive = this.#active === ws;
		this.#release(ws);
		if (wasActive) {
			this.#log({
				event: "tools.bridge.close",
				client: ws.data.clientId,
				status: code,
				durationMs: Math.max(0, this.#now() - ws.data.connectedAt),
			});
		}
	}

	#release(ws: ServerWebSocket<ToolsBridgeWsData>): void {
		ws.data.buffer.clear();
		if (this.#active === ws) this.#active = undefined;
		if (this.#pendingClientId === ws.data.clientId) this.#pendingClientId = undefined;
	}

	#closeUpstream(ws: ServerWebSocket<ToolsBridgeWsData>, reason: string): void {
		const upstream = ws.data.upstream;
		ws.data.upstream = undefined;
		ws.data.upstreamOpen = false;
		if (upstream === undefined) return;
		if (upstream.readyState === WebSocket.CONNECTING || upstream.readyState === WebSocket.OPEN) {
			try {
				upstream.close(1000, reason);
			} catch {
				// Already closed.
			}
		}
	}

	#fail(ws: ServerWebSocket<ToolsBridgeWsData>, reason: string, code: number, message: string): void {
		if (ws.data.closed) return;
		ws.data.closed = true;
		this.#log({ event: "tools.bridge.error", client: ws.data.clientId, reason });
		this.#closeUpstream(ws, reason);
		this.#release(ws);
		try {
			ws.close(code, message);
		} catch {
			// Already closed.
		}
	}

	#methodNotAllowed(): Response {
		return this.#json(426, "WebSocket upgrade required", {
			Upgrade: "websocket",
			Connection: "Upgrade",
			"Sec-WebSocket-Version": "13",
		});
	}

	#json(status: number, message: string, headers: Record<string, string> = {}): Response {
		return new Response(JSON.stringify({ error: { message } }), {
			status,
			headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
		});
	}
}

function toBridgeFrame(data: unknown): BridgeFrame | undefined {
	if (typeof data === "string") return data;
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) {
		const view = data as ArrayBufferView;
		return new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
	}
	return undefined;
}

/**
 * Startup guard: the configured broker URL must stay on loopback even when
 * the hostname is a name (`localhost`) that a hosts file could redirect.
 */
export async function assertLoopbackUpstream(
	upstreamUrl: string,
	resolve: (hostname: string) => Promise<readonly string[]>,
): Promise<void> {
	let url: URL;
	try {
		url = new URL(upstreamUrl);
	} catch {
		throw new ToolsAuthConfigError("tools.upstreamUrl is not a valid URL");
	}
	if (!LOOPBACK_PROTOCOLS.has(url.protocol)) {
		throw new ToolsAuthConfigError("tools.upstreamUrl must use ws or wss");
	}
	if (!isLoopbackHostname(url.hostname)) {
		throw new ToolsAuthConfigError("tools.upstreamUrl host must be loopback");
	}
	let addresses: readonly string[];
	try {
		addresses = await resolve(url.hostname);
	} catch {
		throw new ToolsAuthConfigError(`tools.upstreamUrl host "${url.hostname}" could not be resolved`);
	}
	if (addresses.length === 0) {
		throw new ToolsAuthConfigError(`tools.upstreamUrl host "${url.hostname}" did not resolve`);
	}
	if (addresses.some(address => !isLoopbackAddress(address))) {
		throw new ToolsAuthConfigError(
			`tools.upstreamUrl host "${url.hostname}" resolves to a non-loopback address; refusing to proxy`,
		);
	}
}

function isLoopbackAddress(address: string): boolean {
	const value = address.toLowerCase();
	if (value === "::1") return true;
	if (value.startsWith("::ffff:")) return isLoopbackAddress(value.slice("::ffff:".length));
	return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}
