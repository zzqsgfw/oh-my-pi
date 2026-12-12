/**
 * Shared URL and TLS helpers for the remote-models client extension.
 *
 * The client is pi-native only: remotes are stored one file per remote under
 * `<remote-home>/remotes/*.json`, and these helpers validate their `baseUrl`
 * and `tls` fields. No host, token, CA or absolute client path is compiled
 * into this extension; only environment-variable names and placeholders
 * appear in source and docs.
 *
 * TLS: `caFile` verifies the gateway certificate; `certFile` + `keyFile` are
 * the client certificate pair presented for mTLS; `pinFile` holds the SHA-256
 * of the gateway's leaf certificate (DER) for pinning even when the CA chain
 * verifies. All four are optional, but certFile and keyFile must be provided
 * together. When any of them is set the provider is pointed at a loopback TLS
 * proxy that carries them; a gateway that demands mTLS rejects a connection
 * without the client pair, and a pinned certificate that changes is rejected
 * instead of silently trusted through the same CA.
 */

export interface RemoteTlsConfig {
	/** PEM bundle used to verify the gateway certificate. */
	caFile?: string;
	/** PEM client certificate presented for mTLS (requires keyFile). */
	certFile?: string;
	/** PEM private key for `certFile` (requires certFile). */
	keyFile?: string;
	/** SHA-256 hex of the server leaf certificate (DER), one fingerprint per file. */
	pinFile?: string;
}

export class RemoteConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "RemoteConfigError";
	}
}

/** Normalize an http(s) base URL: no credentials, query, fragment or trailing slash. */
export function normalizeBaseUrl(raw: string): string {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new RemoteConfigError("baseUrl is not an absolute URL");
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") {
		throw new RemoteConfigError(`baseUrl must use http or https, not ${url.protocol}`);
	}
	if (url.username || url.password) throw new RemoteConfigError("baseUrl must not embed credentials");
	if (url.search || url.hash) throw new RemoteConfigError("baseUrl must not carry a query or fragment");
	return `${url.origin}${url.pathname.replace(/\/+$/, "")}`;
}

/** True when any TLS file is configured and the loopback proxy is needed. */
export function tlsFilesConfigured(tls: RemoteTlsConfig | undefined): boolean {
	return (
		tls !== undefined &&
		(tls.caFile !== undefined || tls.certFile !== undefined || tls.keyFile !== undefined || tls.pinFile !== undefined)
	);
}

/** Hostnames that may use plain http when no TLS files are configured. */
export function isLoopbackHostname(hostname: string): boolean {
	const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
	return host === "localhost" || host === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Enforce the client transport floor: any TLS file forces https on every
 * host; plain http is only accepted for a loopback host with no TLS files
 * (SSH tunnel / local development). Credentials are never sent over a
 * cleartext non-loopback hop, and a configured CA/client certificate is never
 * silently bypassed.
 */
export function assertBaseUrlTransport(baseUrl: string, tls: RemoteTlsConfig | undefined, label = "baseUrl"): void {
	const url = new URL(baseUrl);
	if (url.protocol === "https:") return;
	if (tlsFilesConfigured(tls)) {
		throw new RemoteConfigError(
			`${label} must use https when tls.caFile/tls.certFile/tls.keyFile/tls.pinFile is configured`,
		);
	}
	if (!isLoopbackHostname(url.hostname)) {
		throw new RemoteConfigError(`${label} must use https for a non-loopback host`);
	}
}
