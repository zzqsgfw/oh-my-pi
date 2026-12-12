/**
 * Loopback reverse proxy for a gateway behind a private CA and/or mTLS.
 *
 * Bun's fetch does not read NODE_EXTRA_CA_CERTS, and OMP's provider transport
 * cannot pass per-provider TLS files. When top-level `tls` config is set this
 * module starts a tiny Bun.serve listener on 127.0.0.1:<ephemeral port> that
 * forwards every request to the configured remote origin with
 * `fetch(url, { tls: { ca, cert, key } })`, streaming the response body back
 * unchanged. The provider then points at the local proxy.
 *
 * `ca` verifies the gateway; `cert`/`key` are the client certificate pair for
 * mTLS; `pinFile` carries the SHA-256 of the gateway's leaf certificate (DER)
 * so a different certificate is rejected even when it chains to the same CA.
 * When the gateway rejects the handshake (for example because the pair is
 * missing), the proxy answers 502, records a coarse reason in its stats and
 * the status command reports it — a TLS downgrade is never silent.
 *
 * The proxy is a process-level singleton keyed by remote base URL + TLS files:
 * every session factory (subagents included) acquires a reference and releases
 * it on shutdown, so one listener serves the whole process.
 */
import * as path from "node:path";
import type { BunFile } from "bun";
import { buildCertPinCheck, normalizeCertPin } from "./cert-pin";

export interface TlsProxyOptions {
	/** Remote http(s) base URL, path prefix included. */
	remoteBaseUrl: string;
	/** Absolute path to the PEM bundle used to verify the remote certificate. */
	caFile?: string;
	/** Absolute path to the PEM client certificate presented for mTLS. */
	certFile?: string;
	/** Absolute path to the PEM private key for `certFile`. */
	keyFile?: string;
	/**
	 * Absolute path to a file holding the SHA-256 hex fingerprint of the
	 * remote leaf certificate (DER). When set, the chain must verify and the
	 * leaf must match byte for byte, so a different certificate issued under
	 * the same CA is rejected.
	 */
	pinFile?: string;
	/**
	 * Opaque identity of the loaded TLS material, normally a digest of the
	 * file contents. It participates in the registry key, so rotated
	 * certificates start a fresh listener (new key) while an older listener
	 * keeps serving in-flight streams until its last reference is released.
	 * Omitted by callers that only care about the paths.
	 */
	keyTag?: string;
}

/** The TLS file subset shared by proxy options and the fetch option builder. */
export interface TlsProxyFiles {
	caFile?: string;
	certFile?: string;
	keyFile?: string;
	pinFile?: string;
}

export interface TlsProxyStats {
	requests: number;
	failures: number;
	/** Coarse description of the most recent upstream failure; never a URL or body. */
	lastFailure?: string;
}

export interface TlsProxyHandle {
	/** Local base URL mirroring the remote base path, e.g. http://127.0.0.1:<port>/v1. */
	readonly baseUrl: string;
	readonly port: number;
	readonly remoteBaseUrl: string;
	readonly caFile?: string;
	readonly certFile?: string;
	readonly keyFile?: string;
	readonly pinFile?: string;
	/** True when the proxy presents a client certificate pair. */
	readonly mtls: boolean;
	stats(): TlsProxyStats;
	close(): void;
}

const HOP_BY_HOP = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

/**
 * Map configured PEM paths to the `tls` object Bun's fetch expects. The client
 * certificate is only attached as a pair, so a half-configured pair never
 * downgrades a request silently.
 */
export function buildTlsFetchOptions(files: TlsProxyFiles): BunFetchRequestInitTLS {
	const tls: BunFetchRequestInitTLS = {};
	if (files.caFile) tls.ca = Bun.file(files.caFile);
	if (files.certFile && files.keyFile) {
		tls.cert = Bun.file(files.certFile);
		tls.key = Bun.file(files.keyFile);
	}
	return tls;
}

/** Start one proxy listener. Throws when the remote URL or a TLS file is unusable. */
export async function startTlsProxy(options: TlsProxyOptions): Promise<TlsProxyHandle> {
	let remote: URL;
	try {
		remote = new URL(options.remoteBaseUrl);
	} catch {
		throw new Error("remoteBaseUrl is not an absolute URL");
	}
	// A proxy only exists because TLS material is configured; dialing a
	// cleartext origin would send the bearer token and mTLS traffic without
	// the configured transport identity. Refuse before binding.
	if (remote.protocol !== "https:") {
		throw new Error("remoteBaseUrl must use https when TLS files are configured");
	}
	if (
		options.caFile === undefined &&
		options.certFile === undefined &&
		options.keyFile === undefined &&
		options.pinFile === undefined
	) {
		throw new Error("tls proxy requires caFile, certFile, keyFile or pinFile");
	}
	if ((options.certFile === undefined) !== (options.keyFile === undefined)) {
		throw new Error("certFile and keyFile must be provided together");
	}
	await requireTlsFile(options.caFile, "caFile");
	await requireTlsFile(options.certFile, "certFile");
	await requireTlsFile(options.keyFile, "keyFile");
	const pin = await readPinFile(options.pinFile);

	const remoteOrigin = remote.origin;
	const remotePath = remote.pathname.replace(/\/+$/, "");
	const tlsOptions = buildTlsFetchOptions(options);
	if (pin !== undefined) tlsOptions.checkServerIdentity = buildCertPinCheck(pin);
	const mtls = options.certFile !== undefined && options.keyFile !== undefined;
	let requests = 0;
	let failures = 0;
	let lastFailure: string | undefined;

	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		// Model streams can legitimately stay silent while the provider thinks;
		// Bun's 10s default would close the SSE response and surface as
		// ECONNRESET to OMP. The upstream gateway/edge own the real timeouts.
		idleTimeout: 0,
		async fetch(request) {
			requests++;
			try {
				const incoming = new URL(request.url);
				// The origin is pinned to the configured gateway; only the path and
				// query come from the local request. A Host header cannot redirect it.
				const target = new URL(remoteOrigin);
				target.pathname = incoming.pathname;
				target.search = incoming.search;

				const headers = new Headers(request.headers);
				for (const name of HOP_BY_HOP) headers.delete(name);
				headers.delete("host");
				// Bun's fetch decompresses response bodies but keeps the encoding
				// headers. Ask for identity and strip them from the reply below.
				headers.delete("accept-encoding");

				const init: BunFetchRequestInit = {
					method: request.method,
					headers,
					redirect: "manual",
					signal: request.signal,
					tls: tlsOptions,
					// Relay traffic carries the edge mTLS identity. OMP's global
					// proxy wrapper (PI_PROXY / gate) must not carry it: the relay
					// is not a gate provider and would fail as "upstream request
					// failed". Connect uses the same explicit direct-connect.
					proxy: "",
				};
				if (request.method !== "GET" && request.method !== "HEAD") init.body = request.body;

				const upstream = await fetch(target.toString(), init);
				const responseHeaders = new Headers(upstream.headers);
				responseHeaders.delete("content-encoding");
				responseHeaders.delete("content-length");
				for (const name of HOP_BY_HOP) responseHeaders.delete(name);

				return new Response(upstream.body, {
					status: upstream.status,
					statusText: upstream.statusText,
					headers: responseHeaders,
				});
			} catch (error) {
				failures++;
				lastFailure = failureSummary(error, mtls);
				return proxyError(lastFailure);
			}
		},
		error() {
			failures++;
			lastFailure = "internal error";
			return proxyError(lastFailure);
		},
	});

	const port = server.port;
	if (port === undefined) {
		void server.stop(true).catch(() => {});
		throw new Error("proxy did not bind a TCP port");
	}

	let closed = false;
	return {
		baseUrl: `http://127.0.0.1:${port}${remotePath}`,
		port,
		remoteBaseUrl: `${remoteOrigin}${remotePath}`,
		caFile: options.caFile,
		certFile: options.certFile,
		keyFile: options.keyFile,
		pinFile: options.pinFile,
		mtls,
		stats: () => {
			const stats: TlsProxyStats = { requests, failures };
			if (lastFailure !== undefined) stats.lastFailure = lastFailure;
			return stats;
		},
		close: () => {
			if (closed) return;
			closed = true;
			try {
				void server.stop(true).catch(() => {});
			} catch {
				// Already stopped.
			}
		},
	};
}

async function requireTlsFile(file: string | undefined, label: string): Promise<BunFile | undefined> {
	if (file === undefined) return undefined;
	if (!path.isAbsolute(file)) throw new Error(`${label} must be an absolute path`);
	const bunFile = Bun.file(file);
	if (!(await bunFile.exists())) throw new Error(`${label} does not exist or is not readable`);
	return bunFile;
}

/**
 * Read and validate the pinned leaf fingerprint. A missing, unreadable or
 * malformed pin file is a startup error: it must never degrade to CA-only
 * verification.
 */
async function readPinFile(file: string | undefined): Promise<string | undefined> {
	const bunFile = await requireTlsFile(file, "pinFile");
	if (bunFile === undefined) return undefined;
	let text: string;
	try {
		text = await bunFile.text();
	} catch {
		throw new Error("pinFile does not exist or is not readable");
	}
	return normalizeCertPin(text, "pinFile");
}

/**
 * Reduce a fetch failure to a status-safe reason. TLS handshake failures name
 * the likely cause (missing mTLS material, rejected client certificate) so a
 * misconfigured connection is visible in `/remote-models status`.
 */
function failureSummary(error: unknown, mtls: boolean): string {
	const code = errorCode(error);
	if (code === "CERT_PIN_MISMATCH") return "remote server certificate does not match tls.pinFile (possible MITM)";
	if (code === "CERT_PIN_MISSING") return "remote server certificate has no DER encoding to pin";
	if (code !== undefined && TLS_ERROR_CODE.test(code)) {
		return mtls
			? `TLS handshake failed (${code}); the gateway may reject the client certificate or CA`
			: `TLS handshake failed (${code}); the gateway may require mTLS (tls.certFile/tls.keyFile unset)`;
	}
	return "upstream request failed";
}

const TLS_ERROR_CODE = /^(EPROTO|ERR_(SSL|TLS|CRYPTO)|CERT_|UNABLE_TO_|SELF_SIGNED_|DEPTH_ZERO_|HOSTNAME_MISMATCH)/;

function errorCode(error: unknown): string | undefined {
	const candidate = error as { code?: unknown; cause?: { code?: unknown } } | undefined;
	const direct = candidate?.code;
	if (typeof direct === "string" && direct.length > 0) return direct;
	const cause = candidate?.cause?.code;
	return typeof cause === "string" && cause.length > 0 ? cause : undefined;
}

function proxyError(message: string): Response {
	return new Response(JSON.stringify({ error: { message: `remote-models TLS proxy: ${message}` } }), {
		status: 502,
		headers: { "content-type": "application/json" },
	});
}

interface ProxyEntry {
	key: string;
	refs: number;
	starting: Promise<TlsProxyHandle>;
	handle?: TlsProxyHandle;
}

/**
 * Process-wide proxy registry with reference counting. The first acquire
 * starts the listener; later acquires share it. The last release stops it.
 */
export class TlsProxyRegistry {
	readonly #entries = new Map<string, ProxyEntry>();

	static key(remoteBaseUrl: string, files: TlsProxyFiles, keyTag?: string): string {
		return `${remoteBaseUrl}\n${files.caFile ?? ""}\n${files.certFile ?? ""}\n${files.keyFile ?? ""}\n${
			files.pinFile ?? ""
		}\n${keyTag ?? ""}`;
	}

	async acquire(options: TlsProxyOptions): Promise<{ handle: TlsProxyHandle; release: () => void }> {
		const key = TlsProxyRegistry.key(options.remoteBaseUrl, options, options.keyTag);
		let entry = this.#entries.get(key);
		if (!entry) {
			const created: ProxyEntry = { key, refs: 0, starting: startTlsProxy(options) };
			created.starting.catch(() => {
				if (this.#entries.get(key) === created) this.#entries.delete(key);
			});
			this.#entries.set(key, created);
			entry = created;
		}

		const handle = await entry.starting;
		entry.refs++;
		entry.handle = handle;
		const target = entry;
		let released = false;
		return {
			handle,
			release: () => {
				if (released) return;
				released = true;
				target.refs = Math.max(0, target.refs - 1);
				if (target.refs > 0) return;
				target.handle?.close();
				if (this.#entries.get(key) === target) this.#entries.delete(key);
			},
		};
	}

	count(): number {
		return this.#entries.size;
	}

	/** Test helper: stop every listener and forget the registry state. */
	closeAll(): void {
		for (const entry of this.#entries.values()) {
			void entry.starting.then(
				handle => handle.close(),
				() => {},
			);
		}
		this.#entries.clear();
	}
}

export const tlsProxies = new TlsProxyRegistry();
