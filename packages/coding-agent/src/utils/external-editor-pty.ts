/**
 * PTY isolation for the external editor.
 *
 * Inheriting the pane's PTY handed the editor every asynchronous terminal
 * reply OMP's probes had queued on stdin (OSC color, DA, DSR, mode reports)
 * and their kernel echoes. The editor read those bytes as keystrokes, and a
 * late reply could leak back into OMP's input after it exited.
 *
 * The editor now runs on a child PTY, so `isatty`/`ttyname` still resolve to
 * a real terminal and it renders normally, while this proxy filters terminal
 * replies out of pane input, answers the editor's own terminal queries, and
 * mirrors resizes, signals and mode restoration.
 */
import { normalizePtyDimensions, PtySession } from "@oh-my-pi/pi-natives";
import { TerminalQueryResponder } from "@oh-my-pi/pi-utils/vterm";

const ESC = "\x1b";
const BEL = "\x07";
/** How long a lone ESC or an unfinished escape waits for the rest of a reply. */
const HOLD_MS = 15;
/** Upper bound on bytes held while waiting for an escape sequence to finish. */
const MAX_PENDING = 512;
/** Buffered output drain after the editor exits (Bun.Terminal on Windows). */
const DRAIN_MS = 100;

/** Terminal geometry shared by the pane and the editor PTY. */
interface PtySize {
	cols: number;
	rows: number;
}

/** A PTY-backed editor process with the writes the proxy needs. */
interface EditorPty {
	write(data: string | Uint8Array): void;
	resize(cols: number, rows: number): void;
	kill(signal?: NodeJS.Signals): void;
	readonly done: Promise<number>;
	/** Wait for buffered output, then release the PTY (Bun.Terminal only). */
	close?(): Promise<void>;
}

/**
 * Incremental filter for pane input while an external editor is active.
 *
 * Only ESC/CSI/OSC sequences are classified: complete terminal replies are
 * dropped and escape sequences that are real keys (arrows, function keys,
 * bracketed paste, mouse) pass through. Plain bytes are never rewritten, so
 * a typed `/2a2a` or `>65;6800;1c` reaches the editor literally. Unfinished
 * escapes are held until the next chunk completes them; callers should
 * {@link flush} after a short delay so a lone ESC keypress is not stuck.
 */
export class EditorInputFilter {
	#pending = "";

	/** Feed one input chunk; returns the bytes that should reach the editor. */
	feed(chunk: string): string {
		if (chunk.length === 0) return "";
		this.#pending += chunk;
		return this.#drain(false);
	}

	/** Force out bytes held as a possibly-incomplete sequence (lone ESC, etc.). */
	flush(): string {
		return this.#drain(true);
	}

	get hasPending(): boolean {
		return this.#pending.length > 0;
	}

	#drain(force: boolean): string {
		const scanned = scanEscapes(this.#pending, force, INPUT_ESCAPES);
		this.#pending = scanned.pending;
		return scanned.output;
	}
}

/**
 * Incremental filter for editor output on its way to the pane.
 *
 * The child PTY has no terminal emulator behind it, so the proxy answers the
 * editor's capability probes itself (see {@link TerminalQueryResponder}).
 * Forwarding those queries to the real VTE would draw a second answer into
 * OMP's input, possibly after the editor has exited; suppress them here.
 */
export class EditorOutputFilter {
	#pending = "";

	feed(chunk: string): string {
		if (chunk.length === 0) return "";
		this.#pending += chunk;
		return this.#drain(false);
	}

	flush(): string {
		return this.#drain(true);
	}

	get hasPending(): boolean {
		return this.#pending.length > 0;
	}

	#drain(force: boolean): string {
		const scanned = scanEscapes(this.#pending, force, OUTPUT_ESCAPES);
		this.#pending = scanned.pending;
		return scanned.output;
	}
}

/** How a scanner classifies the sequences it can complete. */
interface EscapePolicy {
	/** True when the completed CSI sequence must not be forwarded. */
	dropCsi(sequence: string): boolean;
	/** True when the completed OSC sequence must not be forwarded. */
	dropOsc(payload: string): boolean;
	/** Force-out bytes for an unfinished escape: "" drops it. */
	incomplete(pending: string): string;
}

interface ScanResult {
	output: string;
	pending: string;
}

/**
 * Walk one buffer of pane/editor bytes, forwarding plain text and non-dropped
 * escapes byte for byte. An unfinished escape at the end stays `pending` for
 * the next chunk. Plain text is never rewritten, so reply-looking literals
 * (`/2a2a`, `>65;6800;1c`) survive verbatim.
 */
function scanEscapes(buffer: string, force: boolean, policy: EscapePolicy): ScanResult {
	let output = "";
	let index = 0;
	while (index < buffer.length) {
		const start = buffer.indexOf(ESC, index);
		if (start === -1) {
			output += buffer.slice(index);
			break;
		}
		if (start > index) output += buffer.slice(index, start);
		const parsed = parseEscape(buffer, start, force, policy);
		if (parsed === null) {
			const pending = buffer.slice(start);
			// A query escape longer than this is ordinary pasted output, not a
			// sequence this scanner can still recognize; release it rather than
			// holding the pane forever.
			if (pending.length > MAX_PENDING) {
				output += pending;
				return { output, pending: "" };
			}
			return { output, pending };
		}
		output += parsed.forward;
		index = parsed.end;
	}
	return { output, pending: "" };
}

interface EscapeResult {
	/** Index just past the consumed bytes. */
	end: number;
	/** Bytes to forward; empty when the sequence was dropped. */
	forward: string;
}

/** Parse one escape sequence at `start`; null when the chunk ends mid-sequence. */
function parseEscape(buffer: string, start: number, force: boolean, policy: EscapePolicy): EscapeResult | null {
	const next = start + 1;
	if (next >= buffer.length) {
		return force ? { end: start + 1, forward: ESC } : null;
	}
	switch (buffer[next]) {
		case "[":
			return parseCsi(buffer, start, force, policy);
		case "]":
			return parseOsc(buffer, start, force, policy);
		case "O":
			// SS3: F1-F4 and keypad keys. Terminals do not answer probes this way.
			if (start + 2 >= buffer.length) {
				return force ? { end: buffer.length, forward: buffer.slice(start) } : null;
			}
			return { end: start + 3, forward: buffer.slice(start, start + 3) };
		case "P":
		case "X":
		case "^":
		case "_":
			return parseControlString(buffer, start, force);
		default: {
			// Alt+key (ESC plus one byte) or two ESC presses in a row.
			const end = Math.min(start + 2, buffer.length);
			return { end, forward: buffer.slice(start, end) };
		}
	}
}

function parseCsi(buffer: string, start: number, force: boolean, policy: EscapePolicy): EscapeResult | null {
	let index = start + 2;
	while (index < buffer.length) {
		const code = buffer.charCodeAt(index);
		if (code >= 0x40 && code <= 0x7e) {
			const sequence = buffer.slice(start, index + 1);
			return { end: index + 1, forward: policy.dropCsi(sequence) ? "" : sequence };
		}
		if (code < 0x20 || code > 0x3f) {
			// Malformed: forward the ESC alone and treat the rest as text.
			return { end: start + 1, forward: ESC };
		}
		index++;
	}
	if (!force) return null;
	return { end: buffer.length, forward: policy.incomplete(buffer.slice(start)) };
}

function parseOsc(buffer: string, start: number, force: boolean, policy: EscapePolicy): EscapeResult | null {
	let index = start + 2;
	while (index < buffer.length) {
		const ch = buffer[index]!;
		if (ch === BEL) return oscResult(buffer, start, index + 1, index, policy);
		if (ch === ESC && index + 1 < buffer.length && buffer[index + 1] === "\\") {
			return oscResult(buffer, start, index + 2, index, policy);
		}
		index++;
	}
	if (!force) return null;
	return { end: buffer.length, forward: policy.incomplete(buffer.slice(start)) };
}

function oscResult(buffer: string, start: number, end: number, payloadEnd: number, policy: EscapePolicy): EscapeResult {
	const payload = buffer.slice(start + 2, payloadEnd);
	// OSC 52 clipboard pastes and title updates are neither replies nor
	// queries; the policies keep them.
	return { end, forward: policy.dropOsc(payload) ? "" : buffer.slice(start, end) };
}

function parseControlString(buffer: string, start: number, force: boolean): EscapeResult | null {
	let index = start + 2;
	while (index < buffer.length) {
		if (buffer[index] === BEL) return { end: index + 1, forward: buffer.slice(start, index + 1) };
		if (buffer[index] === ESC && index + 1 < buffer.length && buffer[index + 1] === "\\") {
			return { end: index + 2, forward: buffer.slice(start, index + 2) };
		}
		index++;
	}
	if (!force) return null;
	return { end: buffer.length, forward: buffer.slice(start) };
}

/** True for DA/DSR/CPR/mode-report/XTVERSION replies, false for key escapes. */
function isTerminalReplyCsi(sequence: string): boolean {
	const final = sequence.charCodeAt(sequence.length - 1);
	const body = sequence.slice(2, -1);
	switch (final) {
		case 0x63: // c: primary, secondary and tertiary device attributes
		case 0x6e: // n: device status and private DSR reports
		case 0x52: // R: cursor position report
			return true;
		case 0x79: // y: DECRPM mode report
			return body.includes("$");
		case 0x75: // u: Kitty keyboard flag report; key events carry no private marker
			return body.startsWith("?") || body.startsWith(">");
		case 0x71: // q: XTVERSION reply
			return body.startsWith(">");
		case 0x74: // t: text-area/window size report
			return /^[468];\d+;\d+$/.test(body);
		default:
			return false;
	}
}

/** True for OSC color replies (OSC 10/11/12 and palette OSC 4). */
function isTerminalReplyOsc(payload: string): boolean {
	return /^(?:1[012]|4(?:;\d{1,3})?);(?:rgba?:|#)[0-9a-f]/i.test(payload.trimStart());
}

/**
 * Bytes that should survive when an unfinished escape times out: a lone ESC
 * and ordinary key prefixes are user input, but a truncated OSC color or
 * private CSI report is a reply that must not reach the editor.
 */
function flushIncomplete(pending: string): string {
	if (pending.startsWith(`${ESC}]`)) {
		return isTerminalReplyOsc(pending.slice(2)) ? "" : pending;
	}
	if (pending.startsWith(`${ESC}[?`) || pending.startsWith(`${ESC}[>`) || pending.startsWith(`${ESC}[=`)) {
		return "";
	}
	// A split CPR/DSR answer: parameters only, no final byte yet.
	if (/^\x1b\[[0-9]+;[0-9;]*$/.test(pending)) return "";
	return pending;
}

/** True for capability probes the proxy itself answers (DA/DSR/DECRQM/XTVERSION). */
function isTerminalQueryCsi(sequence: string): boolean {
	const final = sequence.charCodeAt(sequence.length - 1);
	const body = sequence.slice(2, -1);
	switch (final) {
		case 0x63: // c: device attributes request
		case 0x6e: // n: device status / cursor position request
			return true;
		case 0x75: // u: Kitty keyboard protocol query
			return body.startsWith("?") || body.startsWith(">");
		case 0x71: // q: XTVERSION request
			return body.startsWith(">");
		case 0x70: // p: DECRQM mode query
			return body.includes("$");
		default:
			return false;
	}
}

/** True for OSC color queries (OSC 10/11/12;? and palette OSC 4;n;?). */
function isTerminalQueryOsc(payload: string): boolean {
	return /^(?:1[012]|4(?:;\d{1,3})?);\?[ \t]*$/.test(payload.trimStart());
}

/** Trimmed form for an unfinished output escape that is a query prefix. */
function flushIncompleteQuery(pending: string): string {
	if (pending.startsWith(`${ESC}]`)) {
		return isTerminalQueryOsc(pending.slice(2)) ? "" : pending;
	}
	if (pending.startsWith(`${ESC}[?`) || pending.startsWith(`${ESC}[>`) || pending.startsWith(`${ESC}[=`)) {
		return "";
	}
	return pending;
}

/** Pane input: drop terminal replies; everything else reaches the editor. */
const INPUT_ESCAPES: EscapePolicy = {
	dropCsi: isTerminalReplyCsi,
	dropOsc: isTerminalReplyOsc,
	incomplete: flushIncomplete,
};

/** Editor output: drop probes the proxy answers so the VTE never sees them. */
const OUTPUT_ESCAPES: EscapePolicy = {
	dropCsi: isTerminalQueryCsi,
	dropOsc: isTerminalQueryOsc,
	incomplete: flushIncompleteQuery,
};

/** Current pane geometry, clamped the same way PTY starts and resizes are. */
function paneSize(): PtySize {
	const { cols, rows } = normalizePtyDimensions(process.stdout.columns ?? 80, process.stdout.rows ?? 24);
	return { cols, rows };
}

/**
 * Starts the editor on a native PTY session. The child leads its own session
 * with the PTY as controlling terminal, so `/dev/tty`, job control and
 * ttyname behave as they do under the real pane terminal.
 */
function startNativePty(cmd: string[], size: PtySize, onData: (chunk: string) => void): EditorPty {
	const session = new PtySession();
	let pid = 0;
	const run = session.startArgv(
		{ application: cmd[0]!, args: cmd.slice(1), cols: size.cols, rows: size.rows },
		(error, chunk) => {
			if (!error && chunk) onData(chunk);
		},
		(error, childPid) => {
			if (!error) pid = childPid;
		},
	);
	return {
		write(data) {
			try {
				session.write(typeof data === "string" ? data : Buffer.from(data).toString("utf8"));
			} catch {
				// The editor exited between the keystroke and the write.
			}
		},
		resize(cols, rows) {
			try {
				session.resize(cols, rows);
			} catch {
				// The editor exited between the resize and the ioctl.
			}
		},
		kill(signal) {
			try {
				if (pid > 0 && signal) process.kill(pid, signal);
				else session.kill();
			} catch {
				// Already gone.
			}
		},
		done: run.then(result => result.exitCode ?? (result.cancelled ? 130 : 1)),
	};
}

/**
 * Starts the editor on a Bun.Terminal (ConPTY on Windows). Bun's spawn keeps
 * the command line verbatim, so the cmd.exe /s /c quoting of
 * resolveEditorSpawnCommand still works.
 */
function startBunPty(
	cmd: string[],
	windowsVerbatimArguments: boolean,
	size: PtySize,
	onData: (chunk: Uint8Array) => void,
): EditorPty {
	const ptyClosed = Promise.withResolvers<void>();
	const terminal = new Bun.Terminal({
		cols: size.cols,
		rows: size.rows,
		data(_terminal, data) {
			onData(data);
		},
		exit() {
			ptyClosed.resolve();
		},
	});
	const child = Bun.spawn(cmd, { terminal, windowsVerbatimArguments });
	return {
		write(data) {
			try {
				terminal.write(data);
			} catch {
				// The editor exited between the keystroke and the write.
			}
		},
		resize(cols, rows) {
			try {
				terminal.resize(cols, rows);
			} catch {
				// The editor exited between the resize and the ioctl.
			}
		},
		kill(signal) {
			try {
				child.kill(signal ?? "SIGTERM");
			} catch {
				// Already gone.
			}
		},
		done: child.exited,
		async close() {
			// The PTY can hold output written just before exit; let its reader
			// drain before releasing the master.
			await Promise.race([ptyClosed.promise, Bun.sleep(DRAIN_MS)]);
			try {
				terminal.close();
			} catch {
				// Already closed.
			}
		},
	};
}

/**
 * Runs `cmd` on an isolated PTY and proxies it to the pane's stdin/stdout
 * until it exits, returning its exit code.
 */
export async function runEditorOnPty(
	cmd: string[],
	windowsVerbatimArguments: boolean,
	options: { holdMs?: number } = {},
): Promise<number> {
	const stdin = process.stdin;
	const stdout = process.stdout;
	// Without a pane TTY there is no terminal behind stdin to answer probes, so
	// there are no replies to leak. Keep the old inherited stdio there: editors
	// that expect a piped stdin (and their EOF) must not gain a PTY.
	if (stdin.isTTY !== true) {
		const child = Bun.spawn(cmd, {
			stdin: "inherit",
			stdout: "inherit",
			stderr: "inherit",
			windowsVerbatimArguments,
		});
		return child.exited;
	}
	const holdMs = options.holdMs ?? HOLD_MS;
	const wasRaw = stdin.isRaw === true;
	const filter = new EditorInputFilter();
	const outputFilter = new EditorOutputFilter();
	// ConPTY answers the session-start cursor handshake itself; a second report
	// would reach the editor as keystrokes it never asked for.
	const queryResponder = new TerminalQueryResponder({ hostCursorHandshake: process.platform === "win32" });
	const outputDecoder = new TextDecoder();
	const inputDecoder = new TextDecoder();
	let size = paneSize();
	let pty: EditorPty | undefined;
	/** The editor can print a probe before its PTY handle is assigned below. */
	const earlyReplies: string[] = [];
	let flushTimer: ReturnType<typeof setTimeout> | undefined;
	let detached = false;
	/** A termination signal is forwarded to the editor, then re-raised for OMP. */
	let terminateWith: NodeJS.Signals | undefined;

	const onEditorData = (data: string | Uint8Array): void => {
		const text = typeof data === "string" ? data : outputDecoder.decode(data, { stream: true });
		// Nothing plays terminal behind the child PTY: answer its capability
		// probes here instead of forwarding them to the real VTE. A VTE answer
		// would be filtered out of pane input before the editor could see it,
		// and a late one could leak into OMP after the handoff.
		const reply = queryResponder.feed(text);
		if (reply) {
			if (pty) pty.write(reply);
			else earlyReplies.push(reply);
		}
		const forwarded = outputFilter.feed(text);
		if (!forwarded) return;
		try {
			stdout.write(forwarded);
		} catch {
			// The pane is gone; the editor will see EIO on its own.
		}
	};

	const writeFiltered = (text: string): void => {
		if (text) pty?.write(text);
	};

	const flushPending = (): void => {
		flushTimer = undefined;
		if (!detached) writeFiltered(filter.flush());
	};

	const scheduleFlush = (): void => {
		if (flushTimer !== undefined || !filter.hasPending) return;
		flushTimer = setTimeout(flushPending, holdMs);
		flushTimer.unref?.();
	};

	const onInput = (chunk: Uint8Array | string): void => {
		const text = typeof chunk === "string" ? chunk : inputDecoder.decode(chunk, { stream: true });
		writeFiltered(filter.feed(text));
		scheduleFlush();
	};

	const onInputClosed = (): void => {
		// The pane went away; a terminal editor cannot outlive its input.
		pty?.kill("SIGHUP");
	};

	const onResize = (): void => {
		if (detached || !pty) return;
		size = paneSize();
		pty.resize(size.cols, size.rows);
	};

	const onSigint = (): void => pty?.kill("SIGINT");
	const onSigterm = (): void => {
		terminateWith ??= "SIGTERM";
		pty?.kill("SIGTERM");
	};
	const onSighup = (): void => {
		terminateWith ??= "SIGHUP";
		pty?.kill("SIGHUP");
	};
	const onProcessExit = (): void => {
		// Best-effort: never leave the editor on a PTY nobody reads once OMP dies.
		pty?.kill("SIGHUP");
	};

	const detach = (): void => {
		if (detached) return;
		detached = true;
		if (flushTimer !== undefined) {
			clearTimeout(flushTimer);
			flushTimer = undefined;
		}
		stdin.off("data", onInput);
		stdin.off("end", onInputClosed);
		stdin.off("close", onInputClosed);
		stdin.off("error", onInputClosed);
		stdin.pause();
		try {
			stdin.setRawMode?.(wasRaw);
		} catch {
			// A revoked PTY cannot be restored and needs no restoring.
		}
		stdout.off("resize", onResize);
		if (process.platform !== "win32") process.off("SIGWINCH", onResize);
		process.off("SIGINT", onSigint);
		process.off("SIGTERM", onSigterm);
		process.off("SIGHUP", onSighup);
		process.off("exit", onProcessExit);
	};

	try {
		stdin.setRawMode?.(true);
	} catch {
		// Fall through: without raw mode the editor still runs, minus per-key input.
	}

	try {
		pty =
			process.platform === "win32"
				? startBunPty(cmd, windowsVerbatimArguments, size, onEditorData)
				: startNativePty(cmd, size, onEditorData);
	} catch (error) {
		detach();
		throw error;
	}
	for (const reply of earlyReplies) pty.write(reply);
	earlyReplies.length = 0;

	stdin.on("data", onInput);
	stdin.on("end", onInputClosed);
	stdin.on("close", onInputClosed);
	stdin.on("error", onInputClosed);
	stdin.resume();
	stdout.on("resize", onResize);
	if (process.platform !== "win32") process.on("SIGWINCH", onResize);
	process.on("SIGINT", onSigint);
	process.on("SIGTERM", onSigterm);
	process.on("SIGHUP", onSighup);
	process.on("exit", onProcessExit);

	try {
		return await pty.done;
	} finally {
		try {
			await pty.close?.();
			// Release a final, unfinished output escape (an editor's last write
			// can end mid-sequence on a PTY read boundary).
			const tail = outputFilter.flush();
			if (tail) {
				try {
					stdout.write(tail);
				} catch {
					// The pane is gone.
				}
			}
		} finally {
			detach();
		}
		// Termination is only deferred until the editor is off the pane; with our
		// listeners gone this runs the process's real handler or the default.
		if (terminateWith) process.kill(process.pid, terminateWith);
	}
}
