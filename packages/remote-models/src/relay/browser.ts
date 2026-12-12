/**
 * Relay-side VNC browser opener for OAuth logins.
 *
 * `omp-auth login` calls `openPath()` (`xdg-open` on Linux). Over a non-login
 * SSH session there is no DISPLAY, and the relay usually runs as root while
 * the VNC desktop belongs to another user. When a VNC X socket is present we
 * prepend a tiny `xdg-open` shim to PATH that re-executes the opener as the
 * desktop user with the right DISPLAY/XAUTHORITY, so the authorization URL
 * appears in the VNC browser. No VNC -> no shim; the URL is still printed.
 */
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface VncTarget {
	user: string;
	display: string;
	home: string;
	xauthority: string;
}

const USER_NAME = /^[a-z_][a-z0-9_-]*$/i;
const DISPLAY_NAME = /^:\d+$/;

/** Pick the first X socket and the user running the VNC server. */
export function parseVncTarget(sockets: readonly string[], psOutput: string): VncTarget | undefined {
	const socket = sockets.find(name => /^X\d+$/.test(name));
	if (socket === undefined) return undefined;
	const display = `:${socket.slice(1)}`;
	let user: string | undefined;
	for (const line of psOutput.split(/\r?\n/)) {
		const match = /^(\S+)\s+(\S+)/.exec(line.trim());
		if (match === null) continue;
		const [, candidate, command] = match;
		if (!candidate || !command) continue;
		if (!/vnc|xvnc|xtigervnc/i.test(command)) continue;
		if (!USER_NAME.test(candidate)) continue;
		user = candidate;
		break;
	}
	if (user === undefined) return undefined;
	const home = user === "root" ? "/root" : `/home/${user}`;
	return { user, display, home, xauthority: join(home, ".Xauthority") };
}

export interface BrowserOpener {
	cleanup(): void;
}

export interface BrowserOpenerOptions {
	socketsDir?: string;
	psOutput?: () => string | undefined;
	fileExists?: (path: string) => boolean;
}

/**
 * Install the shim into the login process environment. Returns a cleanup
 * handle; call it after the child exits. Returns undefined when there is no
 * usable VNC desktop (or on non-Linux hosts).
 */
export function prepareVncBrowserOpener(
	env: Record<string, string | undefined>,
	options: BrowserOpenerOptions = {},
): BrowserOpener | undefined {
	if (process.platform !== "linux") return undefined;
	const socketsDir = options.socketsDir ?? "/tmp/.X11-unix";
	let sockets: string[];
	try {
		sockets = readdirSync(socketsDir);
	} catch {
		return undefined;
	}
	const psOutput =
		options.psOutput?.() ??
		(() => {
			try {
				const result = Bun.spawnSync(["ps", "-eo", "user=,comm="]);
				return result.exitCode === 0 ? result.stdout.toString() : undefined;
			} catch {
				return undefined;
			}
		})();
	if (psOutput === undefined) return undefined;
	const target = parseVncTarget(sockets, psOutput);
	if (target === undefined) return undefined;
	if (!DISPLAY_NAME.test(target.display)) return undefined;
	const opener = "/usr/bin/xdg-open";
	const exists = options.fileExists ?? existsSync;
	if (!exists(opener) || !exists(target.xauthority)) return undefined;

	let dir: string;
	try {
		dir = mkdtempSync(join(tmpdir(), "omp-relay-open-"));
	} catch {
		return undefined;
	}
	const script =
		target.user === "root"
			? `#!/bin/sh\nexec ${opener} "$@"\n`
			: `#!/bin/sh\nexec sudo -n -u ${target.user} env HOME=${target.home} DISPLAY=${target.display} XAUTHORITY=${target.xauthority} ${opener} "$@"\n`;
	try {
		writeFileSync(join(dir, "xdg-open"), script, { mode: 0o700 });
	} catch {
		rmSync(dir, { recursive: true, force: true });
		return undefined;
	}
	env.PATH = `${dir}:${env.PATH ?? ""}`;
	env.DISPLAY = target.display;
	env.XAUTHORITY = target.xauthority;
	return {
		cleanup() {
			try {
				rmSync(dir, { recursive: true, force: true });
			} catch {
				// Best-effort; the login result does not depend on the shim dir.
			}
		},
	};
}
