/**
 * DNS-bound `fetch` for the gate's own benchmark traffic.
 *
 * The full check (purity sources, traces, api.openai.com, DNS leak) must
 * resolve through the same `dns.servers` as CONNECT targets — otherwise
 * `/ip-gate update` changes `dns.servers` without changing the DNS-leak
 * metrics it is trying to improve (design §7). `globalThis.fetch` has no
 * resolver hook, so this adapter drives `node:http(s)` with an explicit
 * `lookup` backed by the injected `HostResolver`.
 *
 * Only the surface the collectors use is implemented: GET/HEAD, text/json
 * bodies, redirect following, and `AbortSignal` cancellation.
 */

import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import type { FetchLike, HostResolver } from "../shared/interfaces";

export interface DnsFetchOptions {
	/** Redirect hops to follow; `fetch` defaults to 20. */
	maxRedirects?: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function flattenHeaders(headers: http.IncomingHttpHeaders): Headers {
	const result = new Headers();
	for (const [key, value] of Object.entries(headers)) {
		if (value === undefined) continue;
		for (const item of Array.isArray(value) ? value : [value]) {
			result.append(key, item);
		}
	}
	return result;
}

/** Minimal `Response` with a buffered body; collectors only use these members. */
function toResponse(url: URL, statusCode: number, headers: http.IncomingHttpHeaders, body: Buffer): Response {
	const text = () => Promise.resolve(body.toString("utf8"));
	return {
		ok: statusCode >= 200 && statusCode < 300,
		status: statusCode,
		statusText: "",
		url: url.href,
		redirected: false,
		headers: flattenHeaders(headers),
		body: { cancel: () => Promise.resolve() },
		text,
		json: () => text().then(payload => JSON.parse(payload)),
		arrayBuffer: () => Promise.resolve(body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength)),
	} as unknown as Response;
}

/**
 * `fetch`-compatible adapter that resolves hostnames through `resolver`.
 * Requests never fall back to the system resolver: a resolver failure rejects,
 * and the collector degrades that single source to `null`.
 */
export function createDnsFetch(resolver: HostResolver, options: DnsFetchOptions = {}): FetchLike {
	const maxRedirects = options.maxRedirects ?? 20;

	const requestOnce = (url: URL, init: RequestInit, depth: number): Promise<Response> =>
		new Promise<Response>((resolve, reject) => {
			const secure = url.protocol === "https:";
			const transport = secure ? https : http;
			const hostname = url.hostname.replace(/^\[|\]$/g, "");
			const hostIsIp = net.isIP(hostname) !== 0;
			const headers: Record<string, string> = { host: url.host };
			const initHeaders = init.headers;
			if (initHeaders) {
				const entries =
					initHeaders instanceof Headers
						? [...initHeaders.entries()]
						: Array.isArray(initHeaders)
							? initHeaders
							: Object.entries(initHeaders);
				for (const [key, value] of entries) headers[key] = String(value);
			}
			const method = (init.method ?? "GET").toUpperCase();
			const signal = init.signal ?? undefined;
			let settled = false;
			const fail = (error: Error) => {
				if (settled) return;
				settled = true;
				signal?.removeEventListener("abort", onAbort);
				req.destroy();
				reject(error);
			};
			const requestOptions: http.RequestOptions = {
				protocol: url.protocol,
				hostname,
				port: url.port.length > 0 ? Number(url.port) : secure ? 443 : 80,
				path: `${url.pathname}${url.search}`,
				method,
				headers,
			};
			if (!hostIsIp) {
				(requestOptions as { servername?: string }).servername = hostname;
				requestOptions.lookup = ((
					host: string,
					_lookupOptions: unknown,
					callback: (...args: unknown[]) => void,
				) => {
					resolver.resolve(host).then(
						addresses => {
							if (addresses.length === 0) {
								callback(new Error(`no addresses for ${host}`));
								return;
							}
							// Bun's node:http lookup contract accepts an address array.
							callback(
								null,
								addresses.map(address => ({ address: address.address, family: address.family })),
							);
						},
						error => callback(error instanceof Error ? error : new Error(String(error))),
					);
				}) as unknown as http.RequestOptions["lookup"];
			}
			const req = transport.request(requestOptions, res => {
				const chunks: Buffer[] = [];
				res.on("data", chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
				res.on("error", fail);
				res.on("end", () => {
					if (settled) return;
					settled = true;
					signal?.removeEventListener("abort", onAbort);
					const status = res.statusCode ?? 0;
					const location = res.headers.location;
					if (REDIRECT_STATUSES.has(status) && location && init.redirect !== "manual" && depth < maxRedirects) {
						let next: URL;
						try {
							next = new URL(location, url);
						} catch (error) {
							reject(error instanceof Error ? error : new Error(String(error)));
							return;
						}
						const nextInit: RequestInit = status === 303 ? { ...init, method: "GET", body: undefined } : init;
						requestOnce(next, nextInit, depth + 1).then(resolve, reject);
						return;
					}
					resolve(toResponse(url, status, res.headers, Buffer.concat(chunks)));
				});
			});
			const onAbort = () => fail(new Error(`request aborted: ${url.href}`));
			if (signal?.aborted) {
				onAbort();
				return;
			}
			signal?.addEventListener("abort", onAbort, { once: true });
			req.on("error", fail);
			req.end();
		});

	return ((input: string | URL | Request, init?: RequestInit) => {
		let raw: string;
		if (typeof input === "string") raw = input;
		else if (input instanceof URL) raw = input.href;
		else raw = input.url;
		let url: URL;
		try {
			url = new URL(raw);
		} catch (error) {
			return Promise.reject(error instanceof Error ? error : new Error(String(error)));
		}
		if (url.protocol !== "http:" && url.protocol !== "https:") {
			return Promise.reject(new Error(`unsupported protocol: ${url.protocol}`));
		}
		return requestOnce(url, init ?? {}, 0);
	}) as FetchLike;
}
