import { closeSync, openSync, writeSync } from "node:fs";

/**
 * Write a notice to the controlling terminal.
 *
 * stdout/stderr can be redirected to a log (the JSON logger does this), so a
 * resume command printed with process.stderr.write is lost to the user. The
 * TUI draws on /dev/tty; exit notices belong there too, with stderr only as a
 * fallback when there is no controlling terminal (tests, daemon processes).
 */
export function writeExitNotice(text: string): void {
	try {
		const fd = openSync("/dev/tty", "w");
		try {
			writeSync(fd, text);
		} finally {
			closeSync(fd);
		}
	} catch {
		process.stderr.write(text);
	}
}
