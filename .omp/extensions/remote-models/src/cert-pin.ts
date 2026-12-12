/**
 * Server leaf-certificate pinning shared by the model TLS proxy and the tools
 * bridge.
 *
 * The pin format is exactly what `connect` writes to `stateDir/server.pin`:
 * one SHA-256 hex fingerprint of the server leaf certificate's DER encoding,
 * surrounding whitespace ignored and normalized to lowercase. Both the model
 * API proxy and the bridge WebSocket compare `cert.raw` against that
 * fingerprint after the normal chain and hostname checks, so a different
 * certificate issued under the same CA is rejected instead of silently
 * trusted. A configured pin never degrades to CA-only verification.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { checkServerIdentity as checkHostIdentity, type PeerCertificate } from "node:tls";

/** One SHA-256 hex fingerprint; surrounding whitespace is ignored. */
const PIN_SHA256 = /^[0-9a-fA-F]{64}$/;

/** Error codes attached to pin failures (never to ordinary chain errors). */
export type CertPinErrorCode = "CERT_PIN_MISMATCH" | "CERT_PIN_MISSING";

/** `node:tls`-compatible server identity callback built by {@link buildCertPinCheck}. */
export type CertPinCheck = (hostname: string, cert: PeerCertificate) => Error | undefined;

function pinError(code: CertPinErrorCode, message: string): Error {
	const error = new Error(message);
	(error as Error & { code?: string }).code = code;
	return error;
}

/**
 * Validate and normalize pin text: trim, require exactly 64 hex characters,
 * and lowercase. `label` names the config field in the error message.
 */
export function normalizeCertPin(text: string, label = "pinFile"): string {
	const pin = text.trim();
	if (!PIN_SHA256.test(pin)) {
		throw new Error(`${label} must contain one SHA-256 hex fingerprint of the server leaf certificate`);
	}
	return pin.toLowerCase();
}

/**
 * Read and validate a pin file synchronously. Used by the bridge before it
 * dials: a missing, unreadable or malformed pin must fail the connection as a
 * configuration error, never fall back to CA-only trust.
 */
export function readPinFileSync(file: string, label = "tls.pinFile"): string {
	if (!path.isAbsolute(file)) throw new Error(`${label} must be an absolute path`);
	let text: string;
	try {
		text = readFileSync(file, "utf8");
	} catch {
		throw new Error(`${label} does not exist or is not readable: ${file}`);
	}
	return normalizeCertPin(text, label);
}

/**
 * Build the `checkServerIdentity` hook for Bun fetch/WebSocket TLS options.
 * Bun runs it after chain verification and it replaces the built-in hostname
 * check, so the hostname check is re-run first; the pin comparison is strict.
 */
export function buildCertPinCheck(pin: string): CertPinCheck {
	const expected = normalizeCertPin(pin, "tls.pinFile");
	return (hostname, cert) => {
		const identityError = checkHostIdentity(hostname, cert);
		if (identityError !== undefined) return identityError;
		const raw = cert.raw;
		if (raw === undefined || raw.length === 0) {
			return pinError(
				"CERT_PIN_MISSING",
				"the server certificate has no DER encoding to compare with tls.pinFile (possible MITM)",
			);
		}
		const actual = createHash("sha256").update(raw).digest("hex");
		if (actual !== expected) {
			return pinError("CERT_PIN_MISMATCH", "the server certificate does not match tls.pinFile (possible MITM)");
		}
		return undefined;
	};
}
