/**
 * Fallback for Docker daemons whose configured HTTP(S) proxy is a dead
 * loopback endpoint.
 *
 * `docker build` resolves Dockerfile frontends, base images, and registry
 * tokens through the daemon-wide proxy. When that proxy is configured but no
 * process listens there, the build dies with
 * `proxyconnect tcp: dial tcp <loopback>:<port>: connect: connection refused`
 * before any image layer is resolved. The launcher retries such a build once
 * through an in-process direct CONNECT proxy bound to the exact loopback
 * endpoint named in the Docker error, then closes it.
 *
 * The helper is generic: it has no host-specific ports, it only binds
 * `127.0.0.1`, `localhost`, or `::1`, and every accepted socket is tracked so
 * shutdown cannot leave a listener or tunnel behind.
 */

import * as net from "node:net";

/** Loopback hosts the fallback is allowed to bind. */
export type LoopbackProxyHost = "127.0.0.1" | "localhost" | "::1";

/** Endpoint of a Docker daemon proxy that refused connections. */
export interface LoopbackProxyEndpoint {
	host: LoopbackProxyHost;
	port: number;
}

export class DockerProxyFallbackError extends Error {
	constructor(message: string, options: { cause?: unknown } = {}) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "DockerProxyFallbackError";
	}
}

const LOOPBACK_PROXY_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1", "localhost", "::1"]);
const DEAD_PROXY_PATTERN =
	/proxyconnect tcp:\s*dial tcp\s+(\[[^\]]+\]|[^\s:]+):(\d{1,5}):\s*connect: connection refused/i;
const CONNECT_REQUEST_LINE = /^CONNECT\s+(\S+)\s+HTTP\/1\.[01]\s*$/i;
const MAX_REQUEST_HEAD_BYTES = 16 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;

const RESPONSE_CONNECT_OK = "HTTP/1.1 200 Connection Established\r\n\r\n";
const RESPONSE_BAD_REQUEST = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_METHOD_NOT_ALLOWED = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_BAD_GATEWAY = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

export interface DirectConnectProxyOptions {
	/** Receives per-connection diagnostics; errors are swallowed after this. */
	onError?: (error: Error) => void;
	/** Deadline for receiving the CONNECT request head. */
	handshakeTimeoutMs?: number;
	/** Deadline for connecting to the CONNECT target. */
	connectTimeoutMs?: number;
}

export interface DirectConnectProxy {
	readonly host: LoopbackProxyHost;
	/** Actual bound port (useful when started with port 0). */
	readonly port: number;
	readonly url: string;
	close(): Promise<void>;
}

interface ProxyTarget {
	host: string;
	port: number;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function formatEndpoint(host: string, port: number): string {
	return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function normalizeLoopbackProxyHost(host: string): LoopbackProxyHost | null {
	const normalized = host
		.trim()
		.toLowerCase()
		.replace(/^\[|\]$/g, "");
	return LOOPBACK_PROXY_HOSTS.has(normalized) ? (normalized as LoopbackProxyHost) : null;
}

function collectErrorTexts(error: unknown, seen: Set<unknown> = new Set()): string[] {
	if (typeof error === "string") {
		return [error];
	}
	if (typeof error !== "object" || error === null || seen.has(error)) {
		return [];
	}
	seen.add(error);
	const record = error as Record<string, unknown>;
	const texts: string[] = [];
	for (const key of ["stderr", "stdout", "message"] as const) {
		const value = record[key];
		if (typeof value === "string" && value.length > 0) {
			texts.push(value);
		}
	}
	if (record.cause !== undefined) {
		texts.push(...collectErrorTexts(record.cause, seen));
	}
	return texts;
}

/**
 * Return the loopback proxy endpoint when `error` is a Docker failure caused
 * by that proxy refusing connections. Any other failure (including
 * non-loopback proxies and non-refused errors) returns null.
 */
export function parseDeadDockerProxyEndpoint(error: unknown): LoopbackProxyEndpoint | null {
	for (const text of collectErrorTexts(error)) {
		const match = DEAD_PROXY_PATTERN.exec(text);
		if (!match) {
			continue;
		}
		const host = normalizeLoopbackProxyHost(match[1]);
		if (host === null) {
			continue;
		}
		const port = Number.parseInt(match[2], 10);
		if (!Number.isInteger(port) || port <= 0 || port > 65535) {
			continue;
		}
		return { host, port };
	}
	return null;
}

/** Parse `host:port` / `[v6]:port` from a CONNECT request target. */
function parseAuthority(authority: string): ProxyTarget | null {
	if (!authority) {
		return null;
	}
	let host: string;
	let portText: string;
	if (authority.startsWith("[")) {
		const end = authority.indexOf("]");
		if (end < 0) {
			return null;
		}
		host = authority.slice(1, end);
		const rest = authority.slice(end + 1);
		if (!rest.startsWith(":")) {
			return null;
		}
		portText = rest.slice(1);
	} else {
		const index = authority.lastIndexOf(":");
		if (index <= 0) {
			return null;
		}
		host = authority.slice(0, index);
		portText = authority.slice(index + 1);
	}
	if (!/^\d{1,5}$/.test(portText)) {
		return null;
	}
	const port = Number.parseInt(portText, 10);
	if (port <= 0 || port > 65535) {
		return null;
	}
	if (host.length === 0 || host.length > 253) {
		return null;
	}
	if (/[\s/\\@#"']/.test(host)) {
		return null;
	}
	return { host, port };
}

class LoopbackDirectConnectProxy implements DirectConnectProxy {
	readonly host: LoopbackProxyHost;
	#server: net.Server;
	#port: number;
	#options: DirectConnectProxyOptions;
	#sockets = new Set<net.Socket>();
	#closePromise: Promise<void> | null = null;

	constructor(host: LoopbackProxyHost, port: number, options: DirectConnectProxyOptions) {
		this.host = host;
		this.#port = port;
		this.#options = options;
		this.#server = net.createServer({ allowHalfOpen: false }, socket => this.#accept(socket));
	}

	get port(): number {
		return this.#port;
	}

	get url(): string {
		return `http://${formatEndpoint(this.host, this.#port)}`;
	}

	async listen(): Promise<void> {
		const { promise, resolve, reject } = Promise.withResolvers<void>();
		const onError = (error: Error) => {
			this.#server.off("listening", onListening);
			try {
				this.#server.close(() => {});
			} catch {
				// The listener never started; nothing to release.
			}
			reject(
				new DockerProxyFallbackError(
					`cannot bind direct CONNECT proxy on ${formatEndpoint(this.host, this.#port)}: ${errorMessage(error)}; refusing to bypass Docker's configured proxy`,
					{ cause: error },
				),
			);
		};
		const onListening = () => {
			this.#server.off("error", onError);
			this.#server.on("error", error => this.#report(error));
			const address = this.#server.address();
			if (typeof address === "object" && address !== null) {
				this.#port = address.port;
			}
			resolve();
		};
		this.#server.once("error", onError);
		this.#server.once("listening", onListening);
		try {
			this.#server.listen({ host: this.host, port: this.#port, exclusive: true });
		} catch (error) {
			onError(error instanceof Error ? error : new Error(String(error)));
		}
		await promise;
	}

	close(): Promise<void> {
		this.#closePromise ??= this.#close();
		return this.#closePromise;
	}

	async #close(): Promise<void> {
		const { promise, resolve } = Promise.withResolvers<void>();
		if (!this.#server.listening) {
			for (const socket of this.#sockets) {
				socket.destroy();
			}
			this.#sockets.clear();
			resolve();
			return promise;
		}
		try {
			this.#server.close(() => resolve());
		} catch {
			resolve();
			return promise;
		}
		// Destroy both tunnel directions so `server.close` can finish promptly.
		for (const socket of this.#sockets) {
			socket.destroy();
		}
		this.#sockets.clear();
		const closeAll = (this.#server as net.Server & { closeAllConnections?: () => void }).closeAllConnections;
		if (typeof closeAll === "function") {
			closeAll.call(this.#server);
		}
		return promise;
	}

	#accept(socket: net.Socket): void {
		this.#track(socket);
		socket.on("error", error => this.#report(error));
		let buffer: Buffer = Buffer.alloc(0);
		const handshakeTimer = setTimeout(() => {
			socket.off("data", onData);
			socket.end(RESPONSE_BAD_REQUEST);
		}, this.#options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);
		const finishHandshake = () => {
			clearTimeout(handshakeTimer);
			socket.off("data", onData);
		};
		const onData = (chunk: Buffer) => {
			buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
			const headerEnd = buffer.indexOf("\r\n\r\n");
			if (headerEnd < 0) {
				if (buffer.length > MAX_REQUEST_HEAD_BYTES) {
					finishHandshake();
					socket.end(RESPONSE_BAD_REQUEST);
				}
				return;
			}
			finishHandshake();
			const head = buffer.subarray(0, headerEnd).toString("latin1");
			const rest = Buffer.from(buffer.subarray(headerEnd + 4));
			const requestLine = head.split("\r\n", 1)[0] ?? "";
			const match = CONNECT_REQUEST_LINE.exec(requestLine);
			if (!match) {
				socket.end(RESPONSE_METHOD_NOT_ALLOWED);
				return;
			}
			const target = parseAuthority(match[1]);
			if (target === null) {
				socket.end(RESPONSE_BAD_REQUEST);
				return;
			}
			socket.pause();
			this.#tunnel(socket, target, rest);
		};
		socket.on("data", onData);
		socket.once("close", () => clearTimeout(handshakeTimer));
	}

	#tunnel(client: net.Socket, target: ProxyTarget, rest: Buffer): void {
		const upstream = net.connect({ host: target.host, port: target.port });
		this.#track(upstream);
		let established = false;
		const connectTimer = setTimeout(() => {
			upstream.destroy();
			if (!client.destroyed) {
				client.end(RESPONSE_BAD_GATEWAY);
			}
		}, this.#options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS);
		upstream.once("connect", () => {
			clearTimeout(connectTimer);
			established = true;
			client.write(RESPONSE_CONNECT_OK);
			if (rest.length > 0) {
				upstream.write(rest);
			}
			client.pipe(upstream);
			upstream.pipe(client);
		});
		upstream.on("error", error => {
			clearTimeout(connectTimer);
			this.#report(error);
			if (established) {
				client.destroy();
			} else if (!client.destroyed) {
				client.end(RESPONSE_BAD_GATEWAY);
			}
		});
		upstream.once("close", () => {
			clearTimeout(connectTimer);
			if (established) {
				client.destroy();
			} else if (!client.destroyed && !client.writableEnded) {
				client.end(RESPONSE_BAD_GATEWAY);
			}
		});
		client.once("close", () => {
			clearTimeout(connectTimer);
			upstream.destroy();
		});
	}

	#track(socket: net.Socket): void {
		this.#sockets.add(socket);
		socket.once("close", () => this.#sockets.delete(socket));
	}

	#report(error: unknown): void {
		const normalized = error instanceof Error ? error : new Error(String(error));
		try {
			this.#options.onError?.(normalized);
		} catch {
			// Diagnostics must never destabilize the tunnel.
		}
	}
}

/**
 * Start a direct (blind) HTTP CONNECT proxy bound to `endpoint`. Port 0 binds
 * an ephemeral port (test convenience); the launcher always passes the exact
 * refused endpoint. Binding failures are reported as a clear error instead of
 * silently skipping Docker's configured proxy.
 */
export async function startDirectConnectProxy(
	endpoint: LoopbackProxyEndpoint,
	options: DirectConnectProxyOptions = {},
): Promise<DirectConnectProxy> {
	const host = normalizeLoopbackProxyHost(endpoint.host);
	if (host === null) {
		throw new DockerProxyFallbackError(
			`refusing to start a direct CONNECT proxy for non-loopback endpoint ${formatEndpoint(endpoint.host, endpoint.port)}`,
		);
	}
	if (!Number.isInteger(endpoint.port) || endpoint.port < 0 || endpoint.port > 65535) {
		throw new DockerProxyFallbackError(`invalid direct CONNECT proxy port ${endpoint.port}`);
	}
	const proxy = new LoopbackDirectConnectProxy(host, endpoint.port, options);
	await proxy.listen();
	return proxy;
}
