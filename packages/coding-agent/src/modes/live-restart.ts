/**
 * Out-of-band in-place restart hook.
 *
 * The interactive TUI owns the `/restart` implementation (teardown, then
 * `--restore` the same session with the original argv). Registering it here
 * lets an external control path (`omp debug restart <pid>`, SIGUSR2 protocol)
 * trigger the same re-exec without typing into the terminal's shell. The
 * process image is replaced on POSIX, so the PID, parent shell, TTY, tab and
 * window stay where they were, whether omp was launched directly or from an
 * interactive shell.
 */
let restartHandler: (() => Promise<void>) | undefined;

export function setLiveRestartHandler(handler: (() => Promise<void>) | undefined): void {
	restartHandler = handler;
}

export function hasLiveRestartHandler(): boolean {
	return restartHandler !== undefined;
}

/** Run the registered restart; false when the process has no interactive TUI. */
export async function requestLiveRestart(): Promise<boolean> {
	const handler = restartHandler;
	if (handler === undefined) return false;
	await handler();
	return true;
}
