/**
 * Advisory permission checks for user-supplied secret material.
 *
 * Status and connect warn (but never refuse) when a token file or TLS file is
 * a symlink or is readable/writable by group or others. Existing deployments
 * frequently use 0644 public certificates, so compatibility wins; generated
 * files still use 0600 files and 0700 directories.
 */
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { sanitizeRelayText } from "./bridge/sanitize";

function displayName(file: string): string {
	const base = path.basename(file);
	return sanitizeRelayText(base.length > 0 ? base : file, 120);
}

/**
 * Return a warning for an insecure file, or undefined when the file is a
 * regular 0600/0640-free entry or cannot be inspected (missing files are
 * reported by the token/TLS layers instead).
 */
export async function inspectSecretFile(file: string, label: string): Promise<string | undefined> {
	let link;
	try {
		link = await fs.lstat(file);
	} catch {
		return undefined;
	}
	const name = displayName(file);
	if (link.isSymbolicLink()) {
		return `${label} "${name}" is a symlink; prefer a regular file with mode 600`;
	}
	let mode = link.mode & 0o777;
	try {
		mode = (await fs.stat(file)).mode & 0o777;
	} catch {
		return undefined;
	}
	if ((mode & 0o077) !== 0) {
		return `${label} "${name}" has mode ${mode.toString(8).padStart(3, "0")} (should be 600)`;
	}
	return undefined;
}
