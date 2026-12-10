/**
 * The input/lifecycle half of the process terminal driver: raw mode, the
 * stdin decoder, terminal modes, startup probes and their typed reply owners,
 * capabilities, resize, title, mouse and cursor queries.
 *
 * Probe batches end in a DA1 query (`CSI c`). Every terminal answers DA1,
 * and answers in order, so each batch's DA1 reply (`CSI ? … c`) is its
 * sentinel: queries of the batch that got no answer by then are unsupported.
 * Sentinels form a FIFO matched to replies in send order; stray DA1 replies
 * are swallowed all the same.
 */
import * as os from "node:os";
import { enableConsoleVtInput, restoreConsoleInputMode, startConsoleInputReader } from "@oh-my-pi/pi-natives";
import { logger } from "@oh-my-pi/pi-utils";
import { isDarkBackground } from "../caps/color";
import { detectTerminal } from "../caps/detect";
import { rawBackspaceIsCtrl, synchronizedOutputOverride } from "../caps/env";
import type { InputEvent, TerminalCapabilities } from "../contract";
import { type Clock, systemClock } from "../input/clock";
import { GLYPH_CONFIRMATION_CODEPOINT, GLYPH_SUPPORT_QUERY, glyphRegistrations, parseGlyphReply } from "../glyphs";
import { InputDecoder, type InputDecoderOptions } from "../input/decoder";
import { TSP_OPENERS } from "../input/tsp";
import type { TerminalReply } from "../input/replies";
import type {
	CursorShape,
	MouseTracking,
	ScreenSwitch,
	TerminalIdentity,
	TerminalInput,
	TerminalPort,
	TerminalStdinListenerMap,
} from "../io";
import { isTernPane, TERMINAL_PROFILES } from "../caps/identity";
import { windowsTerminalCellAspect } from "../caps/windows-terminal";
import {
	type Env,
	hasMultiplexerSession,
	insideMultiplexer,
	isHerdrDesktopTerminal,
	isSsh,
	type MultiplexerId,
	multiplexerOwnsColorScheme,
} from "../mux/detect";
import {
	setTmuxPaneApcTitles,
	spawnTmux,
	type TmuxRunner,
	tmuxClientRendersSixel,
	tmuxSessionSpeaksTsp,
	wrapPassthrough,
} from "../mux/tmux";

/** The stdin surface the input half needs (process.stdin satisfies it). */
export interface TtyInput {
	readonly isTTY?: boolean;
	readonly isRaw?: boolean;
	setRawMode?(mode: boolean): unknown;
	on(event: "data", listener: (chunk: Buffer | string) => void): unknown;
	off(event: "data", listener: (chunk: Buffer | string) => void): unknown;
	/** The terminal went away (pane closed, SSH dropped). */
	on(event: "end" | "close" | "error", listener: () => void): unknown;
	off(event: "end" | "close" | "error", listener: () => void): unknown;
	resume(): unknown;
	pause(): unknown;
}

/** The stdout surface the input half reads geometry from (process.stdout satisfies it). */
export interface TtyOutput {
	readonly columns?: number;
	readonly rows?: number;
	on(event: "resize", listener: () => void): unknown;
	off(event: "resize", listener: () => void): unknown;
}

/** Process-level events: SIGWINCH and exit. */
export interface ProcessEvents {
	on(event: "SIGWINCH" | "exit", listener: () => void): unknown;
	off(event: "SIGWINCH" | "exit", listener: () => void): unknown;
}

export interface ProcessInputOptions {
	readonly stdin?: TtyInput;
	readonly stdout?: TtyOutput;
	readonly events?: ProcessEvents;
	readonly env?: Env;
	readonly platform?: NodeJS.Platform;
	readonly clock?: Clock;
	/** A Windows pseudoconsole sits between us and the terminal (default: Windows or WSL). */
	readonly conpty?: boolean;
	/** We own a native Windows console (default: Windows and not served by sshd). */
	readonly nativeWindowsConsole?: boolean;
	/** Bounded wait of `start()` for the startup probes. */
	readonly probeTimeoutMs?: number;
	/** A probe batch without its DA1 answer expires after this long. */
	readonly replyTimeoutMs?: number;
	/** An encoded TSP `q hello` to send with the startup probes; its `r hello` answer sets `capabilities.tsp`. */
	readonly hello?: string;
	/** Event-loop stall probe for raw multi-line bursts. */
	readonly isLoopStalled?: () => boolean;
	/** Runs tmux for the client identity and passthrough lookups. */
	readonly tmux?: TmuxRunner;
	/** The Windows console input mode switch (native console only). Default: `@oh-my-pi/pi-natives`. */
	readonly consoleMode?: ConsoleMode;
	/** Reads Windows Terminal's displayed cell aspect from its settings (genuine local WT only). */
	readonly windowsTerminalCell?: (env: Env, platform: NodeJS.Platform) => Promise<number | null>;
	readonly decoder?: Omit<InputDecoderOptions, "clock" | "backspaceIsCtrl">;
}

/** Turns on VT input on a native Windows console; returns the previous mode to restore. */
export interface ConsoleMode {
	enable(): number | null;
	restore(mode: number): void;
	/**
	 * Read the console's input in batches on a native thread, in place of `stdin` (libuv takes
	 * ConPTY input about 1 KiB per 10 ms, so a terminal paste of an image crawled). Returns the
	 * stop function; null when the console cannot be read that way, and `stdin` reads it.
	 * `onFail` hears a reader that stopped on its own (a failed console read): no input comes anymore.
	 */
	read?(
		onText: (text: string) => void,
		onResize: (columns: number, rows: number) => void,
		onFail: (reason: string) => void,
	): (() => void) | null;
}

const nativeConsoleMode: ConsoleMode = {
	enable: () => enableConsoleVtInput(),
	restore: mode => {
		restoreConsoleInputMode(mode);
	},
	read: (onText, onResize, onFail) => {
		// Chunks the thread queued before stop still arrive after it: they belong to no session.
		let stopped = false;
		const reader = startConsoleInputReader((error, chunk) => {
			if (stopped) return;
			if (error) {
				logger.warn("console input read failed", { error: String(error) });
				onFail(String(error));
				return;
			}
			if (chunk.columns !== undefined && chunk.rows !== undefined) onResize(chunk.columns, chunk.rows);
			if (chunk.text) onText(chunk.text);
		});
		if (!reader) return null;
		return () => {
			stopped = true;
			reader.stop();
		};
	},
};

const DA1 = "\x1b[c";
/** Bound a shutdown drain even on a silent terminal. After the barrier, wait out one quiet input window. */
const DRAIN_MAX_MS = 1000;
const DRAIN_IDLE_MS = 50;
/**
 * Startup probes go out between these: cursor saved, autowrap off and text
 * concealed, so a reply a terminal echoes instead of answering (or a query it
 * prints) cannot scroll or show, and the cursor comes back where it was.
 */
const PROBE_GUARD_BEGIN = "\x1b7\x1b[?7l\x1b[8m";
const PROBE_GUARD_END = "\x1b[28m\x1b[?7h\x1b8";
/**
 * Normal cursor keys (DECCKM off) and numeric keypad (`rmkx`): a program that
 * left application mode on makes arrows arrive as SS3; reset on entry and on
 * exit so the shell after us does not inherit it either.
 */
const NORMAL_KEYS = "\x1b[?1l\x1b>";

/** Raw-mode restore failures of a revoked pty (terminal closed), which needs no restoring. */
const REVOKED_TTY_ERRNOS = ["EIO", "EBADF", "ENXIO", "ENOTTY"] as const;

/** Whether `error` is a revoked-pty errno, as `.code` or as Bun's codeless "setRawMode failed with errno: <n>". */
function isRevokedTtyError(error: unknown): boolean {
	const code = (error as NodeJS.ErrnoException).code;
	if (code) return (REVOKED_TTY_ERRNOS as readonly string[]).includes(code);
	const errno = error instanceof Error ? /setRawMode failed with errno: (\d+)$/.exec(error.message)?.[1] : undefined;
	return errno !== undefined && REVOKED_TTY_ERRNOS.some(name => os.constants.errno[name] === Number(errno));
}
/** OSC 9;4 progress: indeterminate, and cleared. */
const PROGRESS_ACTIVE = "\x1b]9;4;3\x07";
const PROGRESS_CLEAR = "\x1b]9;4;0;\x07";
const PROGRESS_KEEPALIVE_MS = 1000;
/** tmux answers OSC 11 from a cache; an explicit refresh updates it from the outer terminal first. */
const TMUX_BACKGROUND_CACHE_MS = 100;
/** OSC 99 capability query ids: unique per probe within the process. */
let nextNotifyProbe = 1;
/** DECSCUSR parameters (steady shapes; 0 hands the shape back to the terminal's configuration). */
const CURSOR_SHAPES: Readonly<Record<CursorShape, number>> = { default: 0, block: 2, underline: 4, bar: 6 };
const MOUSE_MODES: Readonly<Record<Exclude<MouseTracking, "off">, number>> = { click: 1000, drag: 1002, any: 1003 };
const ALTERNATE_SCROLL_ON = "\x1b[?1007h";
const ALTERNATE_SCROLL_OFF = "\x1b[?1007l";
/** Mode 2031 notifications coalesce into one OSC 11 re-query. */
const SCHEME_DEBOUNCE_MS = 100;
/** Windows Terminal has no Mode 2031; its background is polled instead. */
const WINDOWS_APPEARANCE_POLL_MS = 30_000;
const CPR_TIMEOUT_MS = 500;
/**
 * WezTerm sizes emoji presentation selectors only from Unicode 14 on: save its
 * version under our label, switch to 14, and pop back to the label on stop.
 */
const WEZTERM_UNICODE_PUSH = "\x1b]1337;UnicodeVersion=push omp\x1b\\\x1b]1337;UnicodeVersion=14\x1b\\";
const WEZTERM_UNICODE_POP = "\x1b]1337;UnicodeVersion=pop omp\x1b\\";
/** A text-default emoji with its presentation selector: two cells by our width table. */
const EMOJI_WIDTH_SAMPLE = "\u2714\uFE0F";
/** Cursor positions the emoji width probe reads (before and after printing the sample). */
const EMOJI_PROBE_REPORTS = 2;
/**
 * How long, in a Herdr desktop terminal, an applied DEC 2048 report that
 * disagrees with the pty size waits for the SIGWINCH that makes them agree.
 */
const HERDR_INBAND_SETTLE_MS = 500;
/**
 * Windows Terminal applies font and cell size settings live, which resizes the
 * grid: its settings are re-read once a burst of resizes settles.
 */
const WT_CELL_REREAD_MS = 250;

interface Sentinel {
	settled: boolean;
	settle(): void;
}

/**
 * A state the response filter holds input in. The filter owns only sequences
 * that a terminal sends; key sequences belong to the decoder.
 */
type ResponseHold =
	/** `ESC [` seen: the next byte decides between a private report and a key. */
	| "csi-head"
	/** A private CSI report (`ESC [ ? …`, `ESC [ > …`) without its final byte. */
	| "csi-report"
	/** An OSC/DCS/APC/PM/SOS string without its BEL/ST. */
	| "string"
	/** A recognized introducer-less color echo without its BEL/ST. */
	| "echo"
	/** A prefix that may become a reply, but is typed input if it does not. */
	| "echo-prefix"
	/** Discarding the tail of a string whose held prefix timed out. */
	| "drop-string"
	/** Discarding the tail of a report whose held prefix timed out. */
	| "drop-csi"
	/** Discarding the tail of an echo whose held prefix timed out. */
	| "drop-echo";

/** A recognized or possible terminal reply inside introducer-less input. */
interface EchoCandidate {
	readonly kind: "escape" | "color" | "csi" | "prefix";
	readonly start: number;
	/** For `color`, the index just past its `rgb:`/`gb:`/`b:` head; for `csi`, past its final byte. */
	readonly end: number;
}

/**
 * CSI final bytes a terminal sends in a report: DA1/DA2 (`c`), DSR (`n`),
 * CPR (`R`), window size (`t`), graphics (`S`), DECRPM (`y`), kitty flags (`u`).
 */
const REPORT_FINALS = "cnRtSuy";
/** A reply longer than this is torn protocol data, not a key. */
const MAX_RESPONSE_BYTES = 4096;
/** Longest introducer-less prefix held while it may still become a reply. */
const MAX_ECHO_PREFIX = 16;
/** How long a report-shaped sequence waits for its terminator before its tail is discarded. */
const RESPONSE_HOLD_MS = 1000;
/** How long a recognized echo waits for BEL/ST before its tail is discarded. */
const ECHO_REPLY_HOLD_MS = 250;
/** How long an ambiguous prefix is held; unresolved, it is emitted as typed input. */
const ECHO_PREFIX_HOLD_MS = 30;
/**
 * Whether a partial OSC/DCS/APC string is a terminal reply ("yes"), may still
 * become one ("maybe"), or is an Alt chord plus typing ("no"). Mirrors the
 * input tokenizer's check so a non-reply string stays typed input.
 */
function stringReplyKind(head: string): "yes" | "maybe" | "no" {
	if (TSP_OPENERS.some(opener => head.startsWith(opener))) return "yes";
	if (TSP_OPENERS.some(opener => opener.startsWith(head))) return "maybe";
	const intro = head[1];
	const body = head.slice(2);
	if (intro === "]") {
		if (/^\d+;/.test(body)) return "yes";
		return /^\d*$/.test(body) ? "maybe" : "no";
	}
	if (intro === "_") {
		if (/^(G[a-z]=|25a1;)/.test(body)) return "yes";
		return /^(G[a-z]?|2|25|25a|25a1)?$/.test(body) ? "maybe" : "no";
	}
	if (intro === "P") {
		if (/^(>\||\d+[$+]r)/.test(body)) return "yes";
		return /^(>|\d+[$+]?)?$/.test(body) ? "maybe" : "no";
	}
	return "no";
}

/** Whether an unparsed OSC carries a color-report selector (palette 4, foreground 10, background 11, cursor 12). */
function isColorReplyOsc(raw: string): boolean {
	if (!raw.startsWith("\x1b]")) return false;
	const body = raw.endsWith("\x07") ? raw.slice(2, -1) : raw.endsWith("\x1b\\") ? raw.slice(2, -2) : raw.slice(2);
	const separator = body.indexOf(";");
	const selector = separator === -1 ? body : body.slice(0, separator);
	return selector === "4" || selector === "10" || selector === "11" || selector === "12";
}

function isDigitCode(code: number): boolean {
	return code >= 0x30 && code <= 0x39;
}

/** CSI parameter bytes (digits and the `; : < = > ?` separators/private markers). */
function isCsiParam(code: number): boolean {
	return code >= 0x30 && code <= 0x3f;
}

/** CSI intermediate bytes (`$`, space, …). */
function isCsiIntermediate(code: number): boolean {
	return code >= 0x20 && code <= 0x2f;
}

/**
 * Bytes a cooked-mode echo of a color reply leaves behind: the rgb payload
 * (hex, `/`), and the OSC/CSI residue around it (`; [ ] ? > = :`).
 */
function isEchoTail(code: number): boolean {
	return (
		isDigitCode(code) ||
		(code >= 0x41 && code <= 0x46) ||
		(code >= 0x61 && code <= 0x66) ||
		code === 0x2f ||
		code === 0x3a ||
		code === 0x3b ||
		code === 0x3d ||
		code === 0x3e ||
		code === 0x3f ||
		code === 0x5b ||
		code === 0x5d
	);
}

/** A reply can start a new token; it cannot begin in the middle of a word. */
function isTokenBoundary(text: string, at: number): boolean {
	if (at === 0) return true;
	const code = text.charCodeAt(at - 1);
	return !(isDigitCode(code) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a));
}

/** Length of the OSC color payload head (`rgb:`, `gb:`, `b:`; a cooked echo can lose leading letters). */
function colorHeadLength(text: string, at: number): number {
	const head = text.slice(at, at + 4).toLowerCase();
	if (head.startsWith("rgb:")) return 4;
	if (head.startsWith("gb:")) return 3;
	if (head.startsWith("b:")) return 2;
	return 0;
}

/** End of a private CSI report starting at `at`, or null when it is not complete in `text`. */
function csiReportEnd(text: string, at: number): number | null {
	let end = at + 1;
	while (end < text.length && isCsiParam(text.charCodeAt(end))) end++;
	while (end < text.length && isCsiIntermediate(text.charCodeAt(end))) end++;
	if (end >= text.length) return null;
	return REPORT_FINALS.includes(text[end]!) ? end + 1 : null;
}

/**
 * Whether `text` is a whole prefix of a reply a cooked pty could have left
 * behind. `atStart` marks the first byte of a read: a bare `r`/`g`/`b` there
 * may be the split head of `rgb:`; in the middle of a word it is a key.
 */
function isEchoPrefix(text: string, atStart: boolean): boolean {
	if (text === "" || text.length > MAX_ECHO_PREFIX) return false;
	let at = 0;
	const first = text.charCodeAt(0);
	if (first === 0x3f || first === 0x3e || first === 0x3d) {
		// A private report: `?`/`>`/`=` and parameter/intermediate bytes only.
		at = 1;
		while (at < text.length && isCsiParam(text.charCodeAt(at))) at++;
		while (at < text.length && isCsiIntermediate(text.charCodeAt(at))) at++;
		return at === text.length;
	}
	while (at < text.length && (text[at] === "[" || text[at] === "]" || text[at] === ";")) at++;
	let digits = 0;
	while (at < text.length && isDigitCode(text.charCodeAt(at)) && digits < 2) {
		at++;
		digits++;
	}
	while (at < text.length && (text[at] === "[" || text[at] === "]" || text[at] === ";")) at++;
	// Residue in front of the head (`11;`, `];`) makes even a bare head letter a
	// reply prefix. A bare letter alone is an ordinary key and must not be held:
	// only the rare `rg`/`rgb`/`gb` tokens are worth the wait.
	const residue = at;
	const rest = text.slice(at).toLowerCase();
	if (rest === "") return residue > 0;
	if (rest === "rg" || rest === "rgb" || rest === "gb") return true;
	return (residue > 0 || atStart) && (rest === "r" || rest === "g" || rest === "b");
}

/** The first reply-shaped byte run in `text`, or a trailing prefix that may become one. */
function findEchoCandidate(text: string): EchoCandidate | null {
	for (let at = 0; at < text.length; at++) {
		if (text.charCodeAt(at) === 0x1b) return { kind: "escape", start: at, end: at };
		if (!isTokenBoundary(text, at)) continue;
		const head = colorHeadLength(text, at);
		if (head > 0) {
			// A split reply leaves the tail of an earlier payload right before the
			// next head (`…/2a2a]11;rgb:…`); it belongs to the reply too.
			let start = at;
			while (start > 0 && isEchoTail(text.charCodeAt(start - 1))) start--;
			return { kind: "color", start, end: at + head };
		}
		const code = text.charCodeAt(at);
		if (code === 0x3f || code === 0x3e || code === 0x3d) {
			const end = csiReportEnd(text, at);
			if (end !== null) return { kind: "csi", start: at, end };
		}
	}
	// A reply split at the end of a read: hold the whole trailing token, but
	// only from a boundary, so a word ending in `r`, `b` or a digit does not
	// lose its head.
	const from = Math.max(0, text.length - MAX_ECHO_PREFIX);
	for (let start = from; start < text.length; start++) {
		if (!isTokenBoundary(text, start)) continue;
		if (isEchoPrefix(text.slice(start), start === 0)) return { kind: "prefix", start, end: start };
	}
	return null;
}

/**
 * Consumes terminal replies before the key/text decoder.
 *
 * The decoder already reassembles escape sequences across reads. This filter
 * covers the other half: a reply whose introducer was consumed by a cooked pty
 * (or by the shell's line editor) arrives as plain text such as
 * `11;rgb:3838/0c0c/2a2a` followed by BEL, and its tail no longer looks like a
 * color payload. The machine:
 *
 * - holds report strings (OSC/DCS/APC/PM/SOS) until BEL/ST and private CSI
 *   reports until their final byte, then hands the whole sequence to the
 *   decoder, whose owners read it;
 * - recognizes introducer-less color and private-CSI echoes, holds them across
 *   reads through arbitrary residue and tails, and drops every held byte;
 * - holds an incomplete sequence across reads and, on timeout, discards all of
 *   it; only an ambiguous prefix that was never recognized as a reply is
 *   emitted as typed input;
 * - never emits a fragment of a recognized reply into the decoder.
 *
 * Bracketed paste bodies bypass the filter: their escapes are text.
 */
class TerminalResponseFilter {
	readonly #clock: Clock;
	readonly #emit: (text: string) => void;
	readonly #echoConsumed: () => void;
	readonly #decoderPending: () => boolean;
	readonly #bytes = new TextDecoder();
	#hold: ResponseHold | null = null;
	#buffer = "";
	/** A held string/echo ends with ESC: the next byte decides whether it is ST. */
	#stEscape = false;
	/** Whether the held string is a reply, may become one, or is an Alt chord. */
	#stringReply: "yes" | "maybe" | "no" = "maybe";
	#cancel: (() => void) | null = null;

	constructor(clock: Clock, emit: (text: string) => void, echoConsumed: () => void, decoderPending: () => boolean) {
		this.#clock = clock;
		this.#emit = emit;
		this.#echoConsumed = echoConsumed;
		this.#decoderPending = decoderPending;
	}

	process(chunk: string | Uint8Array): void {
		let text: string;
		if (typeof chunk === "string") {
			const tail = this.#bytes.decode();
			text = tail + chunk;
		} else {
			text = this.#bytes.decode(chunk, { stream: true });
		}
		if (text === "") return;
		if (this.#hold === null) this.#ground(text);
		else this.#resume(text);
	}

	/** A recognized reply is mid-sequence: its tail must not reach a handoff target as text. */
	get holdsReply(): boolean {
		switch (this.#hold) {
			case "string":
			case "csi-report":
			case "echo":
			case "drop-string":
			case "drop-csi":
			case "drop-echo":
				return true;
			default:
				return false;
		}
	}

	clear(): void {
		this.#reset();
		this.#bytes.decode();
	}

	#arm(ms: number): void {
		this.#cancel?.();
		this.#cancel = this.#clock.schedule(ms, this.#expire);
	}

	#reset(): void {
		this.#cancel?.();
		this.#cancel = null;
		this.#hold = null;
		this.#buffer = "";
		this.#stEscape = false;
		this.#stringReply = "maybe";
	}

	readonly #expire = (): void => {
		this.#cancel = null;
		const hold = this.#hold;
		if (hold === "echo-prefix") {
			// It never became a reply: this is typed input.
			const text = this.#buffer;
			this.#reset();
			if (text) this.#emit(text);
			return;
		}
		if (hold === "echo") {
			// A recognized reply that never terminated: drop it, and keep
			// dropping its tail until a terminator or a byte no reply contains.
			this.#buffer = "";
			this.#stEscape = false;
			this.#hold = "drop-echo";
			this.#echoConsumed();
			this.#arm(RESPONSE_HOLD_MS);
			return;
		}
		if (hold === "csi-head") {
			// `ESC [` is also the head of a key: the decoder owns the ambiguity.
			const text = this.#buffer;
			this.#reset();
			if (text) this.#emit(text);
			return;
		}
		if (hold === "csi-report" || hold === "string") {
			this.#buffer = "";
			this.#stEscape = false;
			this.#hold = hold === "string" ? "drop-string" : "drop-csi";
			this.#arm(RESPONSE_HOLD_MS);
			return;
		}
		// A drop mode with no terminator: resume filtering from a clean slate.
		this.#reset();
	};

	#ground(text: string): void {
		if (text === "") return;
		if (this.#decoderPending()) {
			this.#emit(text);
			return;
		}
		const candidate = findEchoCandidate(text);
		if (candidate === null) {
			this.#emit(text);
			return;
		}
		if (candidate.start > 0) this.#emit(text.slice(0, candidate.start));
		const rest = text.slice(candidate.start);
		if (candidate.kind === "escape") {
			this.#startEscape(text, candidate.start);
			return;
		}
		if (candidate.kind === "color") {
			// Hold the residue and the head; consume the payload and its tails.
			this.#buffer = rest.slice(0, candidate.end - candidate.start);
			this.#hold = "echo";
			this.#stEscape = false;
			this.#echoRest(rest.slice(candidate.end - candidate.start));
			return;
		}
		if (candidate.kind === "csi") {
			// The complete private echo is recognized: drop it whole.
			this.#echoConsumed();
			const tail = rest.slice(candidate.end - candidate.start);
			if (tail) this.#ground(tail);
			return;
		}
		this.#buffer = rest;
		this.#hold = "echo-prefix";
		this.#arm(ECHO_PREFIX_HOLD_MS);
	}

	#startEscape(text: string, at: number): void {
		const next = text[at + 1];
		if (next === undefined) {
			// A lone ESC is the Escape key; the decoder applies its timeout.
			this.#emit(text.slice(at));
			return;
		}
		if (next === "[") {
			const third = text[at + 2];
			if (third === undefined) {
				this.#buffer = "\x1b[";
				this.#hold = "csi-head";
				this.#arm(RESPONSE_HOLD_MS);
				return;
			}
			if (third === "?" || third === ">" || third === "=") {
				this.#buffer = `\x1b[${third}`;
				this.#hold = "csi-report";
				this.#reportRest(text.slice(at + 3));
				return;
			}
			// Keys, mouse, paste markers and application CSIs: the decoder
			// already reassembles these across reads.
			this.#emit(text.slice(at));
			return;
		}
		if (next === "]" || next === "P" || next === "_") {
			this.#buffer = `\x1b${next}`;
			this.#hold = "string";
			this.#stEscape = false;
			this.#stringReply = "maybe";
			this.#stringRest(text.slice(at + 2));
			return;
		}
		// SS3, Alt chords and other two-byte sequences: the decoder knows them.
		this.#emit(text.slice(at));
	}

	#stringRest(text: string): void {
		let at = 0;
		while (at < text.length) {
			if (this.#stEscape) {
				if (text[at] === "\\") {
					const complete = `${this.#buffer}\\`;
					this.#reset();
					this.#emit(complete);
					if (at + 1 < text.length) this.#ground(text.slice(at + 1));
					return;
				}
				// An ESC that is not ST tears the string. Hand the whole head back:
				// the tokenizer drops a reply and keeps an Alt chord as a key.
				const torn = this.#buffer + text.slice(at);
				this.#reset();
				this.#emit(torn);
				return;
			}
			const ch = text[at];
			if (ch === "\x07") {
				const complete = `${this.#buffer}\x07`;
				this.#reset();
				this.#emit(complete);
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (ch === "\x1b") {
				this.#stEscape = true;
				this.#buffer += ch;
				at++;
				continue;
			}
			this.#buffer += ch;
			at++;
			if (this.#buffer.length > MAX_RESPONSE_BYTES) {
				this.#buffer = "";
				this.#hold = "drop-string";
				this.#stEscape = false;
				this.#arm(RESPONSE_HOLD_MS);
				return;
			}
		}
		this.#stringReply = stringReplyKind(this.#buffer);
		if (this.#stringReply !== "yes") {
			// Not a proven reply (`ESC ] x` Alt chord, or a head the tokenizer
			// already knows how to time): the decoder owns that ambiguity.
			const textBuf = this.#buffer;
			this.#reset();
			this.#emit(textBuf);
			return;
		}
		this.#arm(RESPONSE_HOLD_MS);
	}

	#reportRest(text: string): void {
		let at = 0;
		while (at < text.length) {
			const code = text.charCodeAt(at);
			if (code >= 0x40 && code <= 0x7e) {
				const complete = `${this.#buffer}${text[at]}`;
				this.#reset();
				this.#emit(complete);
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (code === 0x1b || code < 0x20) {
				// A control byte tears the report; the byte itself is app input.
				const tail = text.slice(at);
				this.#reset();
				this.#ground(tail);
				return;
			}
			this.#buffer += text[at];
			at++;
			if (this.#buffer.length > MAX_RESPONSE_BYTES) {
				this.#buffer = "";
				this.#hold = "drop-csi";
				this.#arm(RESPONSE_HOLD_MS);
				return;
			}
		}
		this.#arm(RESPONSE_HOLD_MS);
	}

	#echoRest(text: string): void {
		let at = 0;
		while (at < text.length) {
			const code = text.charCodeAt(at);
			if (code === 0x07) {
				this.#completeEcho();
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (code === 0x1b) {
				if (at + 1 >= text.length) {
					// The ST may be split between ESC and `\`.
					this.#buffer += text[at];
					this.#stEscape = true;
					this.#arm(ECHO_REPLY_HOLD_MS);
					return;
				}
				if (text[at + 1] === "\\") {
					this.#completeEcho();
					if (at + 2 < text.length) this.#ground(text.slice(at + 2));
					return;
				}
				// Not ST: the reply ends here; an ESC starts the next sequence.
				this.#completeEcho();
				this.#ground(text.slice(at));
				return;
			}
			if (isEchoTail(code)) {
				this.#buffer += text[at];
				at++;
				continue;
			}
			// A byte no color reply/tail contains ends the echo. The byte is
			// user input or the next sequence; the reply itself is dropped.
			this.#completeEcho();
			this.#ground(text.slice(at));
			return;
		}
		this.#arm(ECHO_REPLY_HOLD_MS);
	}

	#completeEcho(): void {
		const held = this.#buffer;
		this.#reset();
		if (held) this.#echoConsumed();
	}

	#dropString(text: string): void {
		let at = 0;
		while (at < text.length) {
			if (this.#stEscape) {
				if (text[at] === "\\") {
					this.#reset();
					if (at + 1 < text.length) this.#ground(text.slice(at + 1));
					return;
				}
				this.#stEscape = false;
			}
			const ch = text[at];
			if (ch === "\x07") {
				this.#reset();
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (ch === "\x1b") this.#stEscape = true;
			at++;
		}
		this.#arm(RESPONSE_HOLD_MS);
	}

	#dropCsi(text: string): void {
		for (let at = 0; at < text.length; at++) {
			const code = text.charCodeAt(at);
			if (code >= 0x40 && code <= 0x7e) {
				this.#reset();
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (code === 0x1b || code < 0x20) {
				const tail = text.slice(at);
				this.#reset();
				this.#ground(tail);
				return;
			}
		}
		this.#arm(RESPONSE_HOLD_MS);
	}

	#dropEcho(text: string): void {
		let at = 0;
		while (at < text.length) {
			const code = text.charCodeAt(at);
			if (this.#stEscape) {
				if (text[at] === "\\") {
					this.#reset();
					if (at + 1 < text.length) this.#ground(text.slice(at + 1));
					return;
				}
				this.#stEscape = false;
			}
			if (code === 0x07) {
				this.#reset();
				if (at + 1 < text.length) this.#ground(text.slice(at + 1));
				return;
			}
			if (code === 0x1b) {
				this.#stEscape = true;
				at++;
				continue;
			}
			if (isEchoTail(code)) {
				at++;
				continue;
			}
			const tail = text.slice(at);
			this.#reset();
			this.#ground(tail);
			return;
		}
		this.#arm(RESPONSE_HOLD_MS);
	}

	#resume(text: string): void {
		if (this.#hold === "echo" && this.#stEscape) {
			this.#stEscape = false;
			if (text[0] === "\\") {
				this.#completeEcho();
				if (text.length > 1) this.#ground(text.slice(1));
				return;
			}
			// The ESC was the Escape key, not ST: end the reply and hand it back.
			this.#completeEcho();
			this.#ground(`\x1b${text}`);
			return;
		}
		switch (this.#hold) {
			case "echo":
				this.#echoRest(text);
				return;
			case "echo-prefix": {
				// Reconsider the held prefix with the new bytes from the ground.
				const combined = this.#buffer + text;
				this.#reset();
				this.#ground(combined);
				return;
			}
			case "string":
				this.#stringRest(text);
				return;
			case "csi-head":
				this.#csiHeadRest(text);
				return;
			case "csi-report":
				this.#reportRest(text);
				return;
			case "drop-string":
				this.#dropString(text);
				return;
			case "drop-csi":
				this.#dropCsi(text);
				return;
			case "drop-echo":
				this.#dropEcho(text);
				return;
		}
	}

	#csiHeadRest(text: string): void {
		const ch = text[0];
		if (ch === "?" || ch === ">" || ch === "=") {
			this.#buffer += ch;
			this.#hold = "csi-report";
			this.#reportRest(text.slice(1));
			return;
		}
		// `ESC [` followed by anything else is a key or an app CSI; the decoder
		// reassembles the whole sequence (and any text after it).
		const complete = this.#buffer + text;
		this.#reset();
		this.#emit(complete);
	}
}

export class ProcessTerminalInput implements TerminalInput {
	readonly #port: TerminalPort;
	readonly #stdin: TtyInput;
	readonly #stdout: TtyOutput;
	readonly #events: ProcessEvents;
	readonly #env: Env;
	readonly #platform: NodeJS.Platform;
	readonly #clock: Clock;
	readonly #wsl: boolean;
	readonly #conpty: boolean;
	readonly #nativeConsole: boolean;
	readonly #probeTimeoutMs: number;
	readonly #replyTimeoutMs: number;
	readonly #hello: string | undefined;
	readonly #decoder: InputDecoder;
	readonly #multiplexer: MultiplexerId | null;
	readonly #tmux: TmuxRunner;
	readonly #consoleMode: ConsoleMode;
	/** OSC 11 answers describe the terminal (Zellij on macOS breaks the passthrough). */
	readonly #backgroundTrusted: boolean;
	/** VTE replies to startup probes can be echoed into the composer; do not probe it. */
	readonly #noProbes: boolean;
	/** A multiplexer answers CSI ?996n with its own light/dark mode (Zellij); see `multiplexerOwnsColorScheme`. */
	readonly #schemeOwner: boolean;
	/** In-band reports yield to the pty size once they disagree for long (see `#armHerdrSettle`). */
	readonly #ptyOwnsSize: boolean;
	/** A genuine local Windows Terminal: its settings give the displayed cell aspect. */
	readonly #windowsTerminal: boolean;
	readonly #readWindowsTerminalCell: (env: Env, platform: NodeJS.Platform) => Promise<number | null>;
	readonly #baseline: TerminalCapabilities;
	readonly #inputListeners = new Set<(event: InputEvent) => void>();
	readonly #resizeListeners = new Set<(columns: number, rows: number) => void>();
	readonly #capabilityListeners = new Set<(capabilities: TerminalCapabilities) => void>();
	readonly #disconnectListeners = new Set<(reason: string) => void>();
	readonly #helloSettledListeners = new Set<() => void>();

	#identity: TerminalIdentity;
	#capabilities: TerminalCapabilities;
	#started = false;
	#drain: { promise: Promise<void>; activity(): void; da1(): void; finish(): void } | undefined;
	#wasRaw = false;
	/** The `hello` went out with this start's mode probes. */
	#helloSent = false;
	#size: { columns: number; rows: number };
	#sentinels: Sentinel[] = [];
	/** Counts sent queries until the actual reply, even if its probe owner already timed out. */
	#unansweredDa1 = 0;
	#cancels = new Set<() => void>();

	// Keyboard negotiation.
	#kittyFlags: number | null = null;
	#modifyOtherKeys = false;
	#win32Input = false;
	// Modes enabled after DECRQM confirmed them, restored on stop.
	#inBandResize = false;
	#colorSchemeReports = false;
	#restoreModes: number[] = [];
	#mouse: MouseTracking = "off";
	#reportFocus = false;
	#titlePushed = false;
	/** Re-assert bracketed paste before input and output: some hosts reset it (iTerm2's state toggle, tmux panes). */
	#rearmPaste = false;
	/** Glyph Protocol handshake step awaiting a reply. */
	#glyphPhase: "idle" | "support" | "confirm" = "idle";
	/** tmux pane APC titles were turned off for TSP (restored on stop). */
	#tmuxApcTitlesOff = false;
	/** Console input mode to put back (native Windows console). */
	#savedConsoleMode: number | null = null;
	/** Stops the native console reader that replaces `stdin` reads (see {@link ConsoleMode.read}). */
	#stopConsoleReader: (() => void) | null = null;
	#progress = false;
	#cancelProgress: (() => void) | null = null;
	/** The cursor shape last written; undefined until one is set (and after a stop restored the user's). */
	#cursorShape: CursorShape | undefined;
	// Appearance.
	#backgroundQuery: Sentinel | null = null;
	#backgroundQueued = false;
	/** Terminal replies (and cooked-mode echoes of them) are consumed here, never decoded as keys. */
	readonly #responses: TerminalResponseFilter;
	#schemeDebounce: (() => void) | null = null;
	/** Last CSI ?997 report from a multiplexer that owns the color scheme; it outranks OSC 11 luminance. */
	#reportedDark: boolean | null = null;
	// OSC 99 capability query id while it is pending.
	#notifyProbe: string | null = null;
	// Graphics.
	#sixelAdvertised = false;
	#sixelGeometry = false;
	#forcedImages: boolean;
	/** The attached tmux client draws SIXEL (asked once). */
	#tmuxClientSixel: boolean | undefined;
	/** iTerm2 reported its cell with the backing scale; its `CSI 16 t` answer (points) no longer sets the cell. */
	#scaledCell = false;
	// Cursor position.
	#cpr: PromiseWithResolvers<{ row: number; col: number } | null> | null = null;
	/** Herdr only: drops an applied in-band report the pty size has not come to match. */
	#cancelHerdrSettle: (() => void) | null = null;
	/** Bumped per settings read; a read that lands after a newer one began (or after stop) is dropped. */
	#cellAspectRead = 0;
	#cellAspectDebounce: (() => void) | null = null;
	/** Ends `start()`'s wait on its settings read; `#quiesce()` calls it so a stop never waits on the filesystem. */
	#releaseCellAspectWait: (() => void) | null = null;
	// Emoji presentation.
	/**
	 * DEC 1007 (alternate scroll: wheel → arrow keys on the alternate screen) was reported reset, so we own it.
	 * It is set only while the writer has the alternate screen up and cleared on leaving it: some terminals (Kaku)
	 * apply it to the normal screen too, where it would turn the wheel into history navigation instead of scrollback.
	 * iTerm2 resets it on every `OSC 133;A` prompt mark, so it is re-asserted on each alternate-screen entry and
	 * whenever mouse reporting turns off there.
	 */
	#alternateScroll = false;
	/** The writer has the alternate screen up (see {@link switchScreen}). */
	#alternate = false;
	/** DEC 2027 (grapheme clustering) was reset and we set it (cleared on stop). */
	#graphemeClustering = false;
	/** WezTerm's Unicode version was pushed and set to 14 (popped on stop). */
	#unicodeVersionPushed = false;
	/** The DECRPM status for 2027, once reported. */
	#graphemeStatus: number | null = null;
	/** `start()` has not resolved yet: the emoji width probe may still print. */
	#startup = false;
	/** Cursor reports the emoji width probe collected; null when no probe is pending. */
	#emojiProbe: { row: number; col: number }[] | null = null;
	#lastIdempotentRestore = "";
	#lastPopRestore = "";

	constructor(port: TerminalPort, options: ProcessInputOptions = {}) {
		this.#port = port;
		this.#stdin = options.stdin ?? process.stdin;
		this.#stdout = options.stdout ?? process.stdout;
		this.#events = options.events ?? process;
		this.#env = options.env ?? Bun.env;
		this.#platform = options.platform ?? process.platform;
		this.#clock = options.clock ?? systemClock;
		this.#probeTimeoutMs = options.probeTimeoutMs ?? 250;
		this.#replyTimeoutMs = options.replyTimeoutMs ?? 5000;
		this.#hello = options.hello;
		const env = this.#env;
		const detected = detectTerminal(env, { platform: this.#platform, conpty: options.conpty, tmux: options.tmux });
		this.#wsl = detected.wsl;
		this.#conpty = detected.identity.conpty;
		this.#nativeConsole = options.nativeWindowsConsole ?? (this.#platform === "win32" && !isSsh(env));
		this.#multiplexer = detected.identity.multiplexer;
		this.#tmux = options.tmux ?? spawnTmux;
		this.#consoleMode = options.consoleMode ?? nativeConsoleMode;
		this.#windowsTerminal = detected.identity.id === "windowsTerminal";
		this.#readWindowsTerminalCell = options.windowsTerminalCell ?? windowsTerminalCellAspect;
		this.#backgroundTrusted = !(this.#platform === "darwin" && hasMultiplexerSession("zellij", env));
		this.#noProbes = Boolean(env.VTE_VERSION);
		this.#schemeOwner = multiplexerOwnsColorScheme(env);
		// A grid-owning multiplexer inside the Herdr terminal (one known only by TERM
		// included) owns its own pty, so its reports keep their precedence.
		this.#ptyOwnsSize = isHerdrDesktopTerminal(env) && !insideMultiplexer(env);
		this.#identity = detected.identity;
		this.#baseline = detected.capabilities;
		this.#capabilities = this.#baseline;
		this.#forcedImages = env.PI_FORCE_IMAGE_PROTOCOL !== undefined && env.PI_FORCE_IMAGE_PROTOCOL !== "";
		this.#size = this.#osSize();

		this.#decoder = new InputDecoder(
			{ input: event => this.#onInput(event), reply: reply => this.#onReply(reply) },
			{ ...options.decoder, clock: this.#clock, backspaceIsCtrl: rawBackspaceIsCtrl(env) },
		);
		this.#decoder.isStalled = options.isLoopStalled;
		this.#responses = new TerminalResponseFilter(
			this.#clock,
			text => this.#decoder.process(text),
			() => this.#clearEchoedLine(),
			() => this.#decoder.pending !== "",
		);
		this.#syncCprPending();
	}

	get columns(): number {
		return this.#size.columns;
	}

	get rows(): number {
		return this.#size.rows;
	}

	get capabilities(): TerminalCapabilities {
		return this.#capabilities;
	}

	get identity(): TerminalIdentity {
		return this.#identity;
	}

	/** Output should re-assert bracketed paste (`CSI ? 2004 h`) ahead of each write. */
	get rearmsPaste(): boolean {
		return this.#started && this.#rearmPaste;
	}

	onInput(listener: (event: InputEvent) => void): () => void {
		this.#inputListeners.add(listener);
		return () => this.#inputListeners.delete(listener);
	}

	onResize(listener: (columns: number, rows: number) => void): () => void {
		this.#resizeListeners.add(listener);
		return () => this.#resizeListeners.delete(listener);
	}

	onCapabilities(listener: (capabilities: TerminalCapabilities) => void): () => void {
		this.#capabilityListeners.add(listener);
		return () => this.#capabilityListeners.delete(listener);
	}

	onDisconnect(listener: (reason: string) => void): () => void {
		this.#disconnectListeners.add(listener);
		return () => this.#disconnectListeners.delete(listener);
	}

	get tspExpected(): boolean {
		return this.#started && this.#helloSent && isTernPane(this.#env);
	}

	onHelloSettled(listener: () => void): () => void {
		this.#helloSettledListeners.add(listener);
		return () => this.#helloSettledListeners.delete(listener);
	}

	async start(): Promise<void> {
		if (this.#started) return;
		this.#started = true;
		this.#lastIdempotentRestore = "";
		this.#lastPopRestore = "";
		this.#enterRawMode();
		if (this.#nativeConsole) this.#savedConsoleMode = this.#consoleMode.enable();
		// Only a console in VT input mode reports what a terminal sends; any other is read through stdin.
		if (this.#savedConsoleMode !== null) {
			this.#stopConsoleReader =
				this.#consoleMode.read?.(
					this.#onData,
					(columns, rows) => this.#resize({ columns, rows }),
					() => this.#disconnected("stdin failed"),
				) ?? null;
		}
		if (!this.#stopConsoleReader) this.#stdin.on("data", this.#onData);
		this.#stdin.on("end", this.#onEnd);
		this.#stdin.on("close", this.#onClose);
		this.#stdin.on("error", this.#onError);
		if (!this.#stopConsoleReader) this.#stdin.resume();
		this.#stdout.on("resize", this.#onOsResize);
		if (this.#platform !== "win32") this.#events.on("SIGWINCH", this.#onOsResize);
		this.#events.on("exit", this.#onExit);
		this.#size = this.#osSize();
		// Awaited with the probes: the first frame (a resumed transcript's images included) lays images out with it.
		const cellAspect = this.#windowsTerminal ? this.#awaitCellAspect() : undefined;
		// tmux forwards paste markers only while the pane's own 2004 flag is set, and may not answer DECRQM 2004.
		this.#rearmPaste = this.#multiplexer === "tmux";
		this.#startup = true;
		let unicode = "";
		if (this.#identity.id === "wezterm" && !insideMultiplexer(this.#env)) {
			unicode = WEZTERM_UNICODE_PUSH;
			this.#unicodeVersionPushed = true;
		}

		this.#port.write(`\x1b[?2004h${NORMAL_KEYS}${unicode}${PROBE_GUARD_BEGIN}`);
		// Unicode 14 widths advance U+FE0F two cells.
		if (unicode) this.#setVs16Wide(true);
		const keyboard = this.#probe("\x1b[?u", () => {
			if (this.#kittyFlags === null) this.#enableKeyboardFallback();
		});
		const background = this.#queryBackground();
		// A multiplexer that owns the color scheme answers CSI ?996n itself; that
		// CSI ?997 reply then outranks the forwarded OSC 11 background.
		if (this.#schemeOwner && !this.#noProbes) this.#port.write("\x1b[?996n");
		// Build the mode queries only when they can be sent: building marks the
		// hello/glyph/notification probes as outstanding even if nothing is written.
		const modes = this.#noProbes ? Promise.resolve() : this.#probe(this.#modeQueries(), () => this.#modesSettled());
		this.#port.write(PROBE_GUARD_END);

		const { promise: timeout, resolve } = Promise.withResolvers<void>();
		const cancel = this.#schedule(this.#probeTimeoutMs, resolve);
		await Promise.race([Promise.all([keyboard, background, modes, cellAspect]), timeout]);
		cancel();
		this.#startup = false;
		if (this.#env.VTE_VERSION) {
			// VTE can leave old color replies and shell rows in the scrollback.
			// Start every session on an erased screen.
			this.#port.write("\x1b[2J\x1b[3J\x1b[H");
		}
	}

	/**
	 * Leave echo off and keep consuming bytes after the last frame and surface close.
	 * Only TSP has asynchronous frame acks: fence it with DA1, behind all older
	 * probe sentinels. A plain terminal needs no new query (or reply) on exit.
	 */
	drainInput(flush: () => Promise<void>): Promise<void> {
		if (this.#drain) return this.#drain.promise;
		if (!this.#started || !this.#stdin.isTTY) {
			this.stop();
			return flush();
		}
		const fence = !this.#noProbes && (this.#capabilities.tsp || this.tspExpected);
		let pending = fence ? this.#unansweredDa1 + 1 : 0;
		const { promise, resolve, reject } = Promise.withResolvers<void>();
		let flushed = false;
		let finished = false;
		let cancelIdle: (() => void) | undefined;
		const finish = (): void => {
			finished = true;
			cancelIdle?.();
			cancelDeadline();
			resolve();
		};
		const cancelDeadline = this.#clock.schedule(DRAIN_MAX_MS, finish);
		const activity = (): void => {
			if (!flushed || finished || pending > 0) return;
			cancelIdle?.();
			// A terminal reply split across reads is still in flight: its tail
			// belongs here, not to the program that takes over the pty. Poll
			// until it terminates or the drain deadline ends.
			cancelIdle = this.#clock.schedule(DRAIN_IDLE_MS, this.#responses.holdsReply ? activity : finish);
		};
		this.#drain = {
			promise,
			activity,
			da1: () => {
				if (pending > 0 && --pending === 0) activity();
			},
			finish,
		};
		this.#quiesce();
		if (fence) this.#port.write(DA1);
		void flush().then(() => {
			flushed = true;
			activity();
		}, reject);
		return promise;
	}

	#quiesce(): void {
		this.#started = false;
		for (const cancel of this.#cancels) cancel();
		this.#cancels.clear();
		this.#schemeDebounce = null;
		this.#cellAspectDebounce = null;
		this.#releaseCellAspectWait?.();
		this.#reportedDark = null;
		this.#cancelHerdrSettle = null;
		while (this.#sentinels.length) this.#sentinels[0]!.settle();
		this.#unansweredDa1 = 0;
		this.#backgroundQuery = null;
		this.#backgroundQueued = false;
		this.#startup = false;
		this.#emojiProbe = null;
		if (this.#cpr) {
			this.#cpr.resolve(null);
			this.#cpr = null;
		}
		this.#syncCprPending();

		const idempotentRestore = this.#idempotentRestoreSequence();
		const popRestore = this.#popRestoreSequence();
		this.#lastIdempotentRestore = idempotentRestore;
		this.#lastPopRestore = popRestore;
		this.#port.write(`${idempotentRestore}${popRestore}`);
		this.#cursorShape = undefined;
		this.#progress = false;
		this.#cancelProgress = null;
		this.#rearmPaste = false;
	}

	restoreSequence(options?: { readonly idempotentOnly?: boolean }): string {
		const idempotent = this.#started ? this.#idempotentRestoreSequence() : this.#lastIdempotentRestore;
		if (options?.idempotentOnly) return idempotent;
		const pop = this.#started ? this.#popRestoreSequence() : this.#lastPopRestore;
		return `${idempotent}${pop}`;
	}

	stdinListeners(): TerminalStdinListenerMap {
		return { data: this.#onData, end: this.#onEnd, close: this.#onClose, error: this.#onError };
	}

	stop(): void {
		if (!this.#started && !this.#drain) return;
		try {
			if (this.#started) this.#quiesce();
		} finally {
			this.#drain?.finish();
			this.#drain = undefined;
			this.#responses.clear();
			this.#decoder.clear();
			this.#stopConsoleReader?.();
			this.#stopConsoleReader = null;
			this.#stdin.off("data", this.#onData);
			this.#stdin.off("end", this.#onEnd);
			this.#stdin.off("close", this.#onClose);
			this.#stdin.off("error", this.#onError);
			this.#stdin.pause();
			this.#stdout.off("resize", this.#onOsResize);
			if (this.#platform !== "win32") this.#events.off("SIGWINCH", this.#onOsResize);
			this.#events.off("exit", this.#onExit);
			try {
				if (this.#tmuxApcTitlesOff) {
					setTmuxPaneApcTitles(true, this.#env, this.#tmux);
					this.#tmuxApcTitlesOff = false;
				}
				if (this.#savedConsoleMode !== null) {
					this.#consoleMode.restore(this.#savedConsoleMode);
					this.#savedConsoleMode = null;
				}
			} finally {
				this.#leaveRawMode();
			}
		}

		this.#kittyFlags = null;
		this.#modifyOtherKeys = false;
		this.#win32Input = false;
		this.#decoder.kitty = false;
		this.#decoder.win32 = false;
		this.#inBandResize = false;
		this.#colorSchemeReports = false;
		this.#restoreModes = [];
		this.#mouse = "off";
		this.#reportFocus = false;
		this.#titlePushed = false;
		this.#sixelAdvertised = false;
		this.#sixelGeometry = false;
		this.#notifyProbe = null;
		this.#glyphPhase = "idle";
		this.#helloSent = false;
		this.#graphemeClustering = false;
		this.#alternateScroll = false;
		this.#alternate = false;
		this.#unicodeVersionPushed = false;
		this.#graphemeStatus = null;
		this.#identity = { ...this.#identity, richNotifications: false };
		// A later start probes afresh; nothing learned from this session's terminal carries over.
		this.#update(this.#baseline);
	}

	setTitle(title: string): void {
		if (!this.#started) return;
		const clean = title.replace(/[\x00-\x1f\x7f-\x9f]/g, "");
		let out = "";
		if (!this.#titlePushed) {
			// Save the terminal's title on its stack so stop() can put it back.
			out += "\x1b[22;0t";
			this.#titlePushed = true;
		}
		this.#port.write(`${out}\x1b]0;${clean}\x07`);
	}

	setMouse(tracking: MouseTracking, reportFocus = false): void {
		if (!this.#started) return;
		if (this.#reportFocus !== reportFocus) {
			this.#reportFocus = reportFocus;
			this.#port.write(reportFocus ? "\x1b[?1004h" : "\x1b[?1004l");
		}
		if (tracking === this.#mouse) return;
		let out = this.#mouse === "off" ? "" : `\x1b[?${MOUSE_MODES[this.#mouse]}l`;
		if (tracking !== "off") out += `\x1b[?${MOUSE_MODES[tracking]}h\x1b[?1006h`;
		else out += this.#alternateScroll && this.#alternate ? `\x1b[?1006l${ALTERNATE_SCROLL_ON}` : "\x1b[?1006l";
		this.#mouse = tracking;
		this.#port.write(out);
	}

	refreshAppearance(): void {
		// VTE can echo a color reply into the composer; it gets no probe at all.
		if (!this.#started || this.#noProbes) return;
		if (this.#multiplexer === "tmux" && this.#backgroundTrusted) {
			this.#port.write(wrapPassthrough("\x1b]11;?\x07", "tmux"));
			this.#schedule(TMUX_BACKGROUND_CACHE_MS, () => void this.#queryBackground());
			return;
		}
		void this.#queryBackground();
	}

	/** Set the hardware cursor's shape (DECSCUSR); an unchanged shape writes nothing. */
	setCursorShape(shape: CursorShape): void {
		if (!this.#started || shape === this.#cursorShape) return;
		this.#cursorShape = shape;
		this.#port.write(`\x1b[${CURSOR_SHAPES[shape]} q`);
	}

	/**
	 * Show (or clear) the terminal's indeterminate progress indicator (OSC 9;4).
	 * Terminals that expire it without a heartbeat get it re-sent every second.
	 */
	setProgress(active: boolean): void {
		if (!this.#started || active === this.#progress) return;
		this.#progress = active;
		this.#cancelProgress?.();
		this.#cancelProgress = null;
		if (!active) {
			this.#port.write(PROGRESS_CLEAR);
			return;
		}
		this.#port.write(PROGRESS_ACTIVE);
		if (!TERMINAL_PROFILES[this.#identity.id].progressKeepalive) return;
		const beat = (): void => {
			this.#cancelProgress = this.#schedule(PROGRESS_KEEPALIVE_MS, () => {
				this.#port.write(PROGRESS_ACTIVE);
				beat();
			});
		};
		beat();
	}

	queryCursor(): Promise<{ readonly row: number; readonly col: number } | null> {
		if (this.#noProbes) return Promise.resolve(null);
		if (this.#cpr) return this.#cpr.promise;
		const request = Promise.withResolvers<{ row: number; col: number } | null>();
		this.#cpr = request;
		this.#syncCprPending();
		const cancel = this.#schedule(CPR_TIMEOUT_MS, () => this.#settleCursor(null));
		void request.promise.then(cancel);
		this.#port.write("\x1b[6n");
		return request.promise;
	}

	passthrough(sequence: string): string {
		return wrapPassthrough(sequence, this.#multiplexer);
	}

	switchScreen(alternate: boolean): ScreenSwitch {
		this.#alternate = alternate;
		const scroll = this.#alternateScroll ? (alternate ? ALTERNATE_SCROLL_ON : ALTERNATE_SCROLL_OFF) : "";
		if (this.#kittyFlags !== null) {
			// Kitty flags are per screen: push on entry, pop before leaving, and re-assert the main
			// screen's flags after (some Windows Terminal builds drop them on `?1049l`).
			return alternate
				? { before: "", after: `\x1b[>${this.#kittyFlags}u${scroll}` }
				: { before: `\x1b[<u${scroll}`, after: `\x1b[=${this.#kittyFlags};1u` };
		}
		// modifyOtherKeys is one global flag: re-assert on entry, never reset on exit.
		if (alternate) return { before: "", after: `${this.#modifyOtherKeys ? "\x1b[>4;2m" : ""}${scroll}` };
		return { before: scroll, after: "" };
	}

	// ── Lifecycle internals ───────────────────────────────────────────────

	#enterRawMode(): void {
		const stdin = this.#stdin;
		if (!stdin.isTTY || !stdin.setRawMode) return;
		this.#wasRaw = stdin.isRaw ?? false;
		try {
			stdin.setRawMode(true);
		} catch (error) {
			logger.warn("failed to enable raw mode", { error: String(error) });
		}
	}

	#leaveRawMode(): void {
		const stdin = this.#stdin;
		if (!stdin.isTTY || !stdin.setRawMode) return;
		try {
			stdin.setRawMode(this.#wasRaw);
		} catch (error) {
			if (isRevokedTtyError(error)) return;
			throw error;
		}
	}

	#idempotentRestoreSequence(): string {
		let out = this.#progress ? PROGRESS_CLEAR : "";
		if (this.#reportFocus) out += "\x1b[?1004l";
		if (this.#mouse !== "off") out += `\x1b[?${MOUSE_MODES[this.#mouse]}l\x1b[?1006l`;
		if (this.#modifyOtherKeys) out += "\x1b[>4;0m";
		if (this.#win32Input) out += "\x1b[?9001l";
		if (this.#inBandResize) out += "\x1b[?2048l";
		if (this.#colorSchemeReports) out += "\x1b[?2031l";
		for (const mode of this.#restoreModes) out += `\x1b[?${mode}h`;
		// 5522 (enhanced paste) is the app's to turn on; a handoff must never leave it set for the next program.
		out += "\x1b[?2004l\x1b[?5522l";
		// The user's own cursor shape: a Vim Normal-mode block must not outlive the session in their shell.
		if (this.#cursorShape !== undefined && this.#cursorShape !== "default") out += "\x1b[0 q";
		// Mouse reporting off whoever turned it on: a program that shared the terminal may have left it set.
		out += `\x1b[?1006l\x1b[?1003l\x1b[?1000l${NORMAL_KEYS}`;
		if (this.#alternateScroll) out += ALTERNATE_SCROLL_OFF;
		if (this.#graphemeClustering) out += "\x1b[?2027l";
		return out;
	}

	#popRestoreSequence(): string {
		let out = "";
		if (this.#kittyFlags !== null) out += "\x1b[<u";
		if (this.#titlePushed) out += "\x1b[23;0t";
		if (this.#unicodeVersionPushed) out += WEZTERM_UNICODE_POP;
		return out;
	}

	readonly #onExit = (): void => {
		try {
			this.stop();
		} catch (error) {
			logger.warn("failed to restore raw mode on exit", { error: String(error) });
		}
	};

	#disconnected(reason: string): void {
		if (!this.#started) return;
		for (const listener of this.#disconnectListeners) listener(reason);
	}

	readonly #onEnd = (): void => this.#disconnected("stdin ended");
	readonly #onClose = (): void => this.#disconnected("stdin closed");
	readonly #onError = (): void => this.#disconnected("stdin failed");

	readonly #onData = (chunk: Buffer | string): void => {
		// Recover a mode the host reset before the user's next paste (not mid-paste: one write per read).
		if (this.#drain) this.#drain.activity();
		else if (this.#rearmPaste && !this.#decoder.inPaste) this.#port.write("\x1b[?2004h");
		// A paste body is opaque text: its escape-looking bytes are content, not replies.
		if (this.#decoder.inPaste) this.#decoder.process(chunk);
		else this.#responses.process(chunk);
		// The filter may have just completed a reply the drain was waiting for.
		if (this.#drain) this.#drain.activity();
	};

	#clearEchoedLine(): void {
		// The cooked echo is already on the terminal's current line; erase it so
		// the next frame does not leave the raw rgb payload visible.
		this.#port.write("\r\x1b[2K");
	}

	#osSize(): { columns: number; rows: number } {
		const columns = this.#stdout.columns;
		const rows = this.#stdout.rows;
		return { columns: columns && columns > 0 ? columns : 80, rows: rows && rows > 0 ? rows : 24 };
	}

	readonly #onOsResize = (): void => {
		this.#resize(this.#osSize());
	};

	/** The pty size, keeping the current dimension where stdout reports none. */
	#ptySize(): { columns: number; rows: number } {
		const columns = this.#stdout.columns;
		const rows = this.#stdout.rows;
		return {
			columns: columns && columns > 0 ? columns : this.#size.columns,
			rows: rows && rows > 0 ? rows : this.#size.rows,
		};
	}

	/**
	 * In a Herdr desktop terminal, drop an applied in-band report once it has
	 * disagreed with the pty size for {@link HERDR_INBAND_SETTLE_MS}. Herdr
	 * reports the smaller size of a peek but sends no report when the terminal
	 * returns to its pane. Read after that return's SIGWINCH (or with the peek's
	 * SIGWINCH coalesced away while the event loop was busy), the peek report
	 * pinned rows and columns to the peek until the next OS resize. Herdr keeps
	 * the pty size in step with the pane, so the pty wins there; elsewhere
	 * in-band stays authoritative, as it can be more accurate than the ioctl
	 * under multiplexers. The report's cell pixel size is kept.
	 */
	#armHerdrSettle(): void {
		this.#cancelHerdrSettle?.();
		this.#cancelHerdrSettle = null;
		if (!this.#ptyOwnsSize) return;
		const pty = this.#ptySize();
		if (pty.columns === this.#size.columns && pty.rows === this.#size.rows) return;
		this.#cancelHerdrSettle = this.#schedule(HERDR_INBAND_SETTLE_MS, () => {
			this.#cancelHerdrSettle = null;
			this.#resize(this.#ptySize());
		});
	}

	#resize(size: { columns: number; rows: number }): void {
		if (size.columns === this.#size.columns && size.rows === this.#size.rows) return;
		this.#size = size;
		if (this.#windowsTerminal && this.#started) {
			this.#cellAspectDebounce?.();
			this.#cellAspectDebounce = this.#schedule(WT_CELL_REREAD_MS, () => {
				this.#cellAspectDebounce = null;
				void this.#readCellAspect();
			});
		}
		for (const listener of this.#resizeListeners) listener(size.columns, size.rows);
	}

	#readCellAspect(): Promise<void> {
		const read = ++this.#cellAspectRead;
		return this.#readWindowsTerminalCell(this.#env, this.#platform).then(
			cellAspect => {
				if (this.#started && read === this.#cellAspectRead) this.#update({ cellAspect });
			},
			(error: unknown) => {
				logger.debug("pi-tui: Windows Terminal cell aspect read failed", { error: String(error) });
			},
		);
	}

	/** The startup read, as a wait that also ends when `#quiesce()` releases it. */
	#awaitCellAspect(): Promise<void> {
		const { promise, resolve } = Promise.withResolvers<void>();
		const release = (): void => {
			if (this.#releaseCellAspectWait === release) this.#releaseCellAspectWait = null;
			resolve();
		};
		this.#releaseCellAspectWait = release;
		void this.#readCellAspect().finally(release);
		return promise;
	}

	#schedule(ms: number, fn: () => void): () => void {
		const cancel = this.#clock.schedule(ms, () => {
			this.#cancels.delete(cancel);
			fn();
		});
		this.#cancels.add(cancel);
		return () => {
			this.#cancels.delete(cancel);
			cancel();
		};
	}

	#update(patch: Partial<TerminalCapabilities>): void {
		const next = { ...this.#capabilities, ...patch };
		if (Bun.deepEquals(next, this.#capabilities)) return;
		this.#capabilities = next;
		for (const listener of this.#capabilityListeners) listener(next);
	}

	#onInput(event: InputEvent): void {
		if (!this.#started) return;
		if (event.type === "tsp" && event.verb === "r" && !this.#capabilities.tsp) {
			try {
				const reply = JSON.parse(event.body) as { r?: unknown };
				if (reply.r === "hello") this.#update({ tsp: true });
			} catch {
				// Not JSON: not a hello reply.
			}
		}
		for (const listener of this.#inputListeners) listener(event);
	}

	// ── Probes ────────────────────────────────────────────────────────────

	/** Write `queries` followed by a DA1 sentinel; `onSettle` runs once its answer (or the expiry) arrives. */
	#probe(queries: string, onSettle: () => void): Promise<void> {
		if (this.#noProbes) return Promise.resolve();
		const { promise, resolve } = Promise.withResolvers<void>();
		const sentinel: Sentinel = {
			settled: false,
			settle: () => {
				if (sentinel.settled) return;
				sentinel.settled = true;
				cancelExpiry();
				const index = this.#sentinels.indexOf(sentinel);
				if (index >= 0) this.#sentinels.splice(index, 1);
				if (this.#started) onSettle();
				resolve();
			},
		};
		const cancelExpiry = this.#schedule(this.#replyTimeoutMs, () => sentinel.settle());
		this.#sentinels.push(sentinel);
		this.#unansweredDa1++;
		this.#port.write(queries + DA1);
		return promise;
	}

	#modeQueries(): string {
		// DECRQM: synchronized output, in-band resize, color-scheme reports, bracketed paste,
		// xterm scroll-to-bottom on output/keypress, alternate scroll.
		let out = "\x1b[?2026$p\x1b[?2048$p\x1b[?2031$p\x1b[?2004$p\x1b[?1010$p\x1b[?1011$p\x1b[?1007$p";
		// Grapheme clustering (emoji presentation widths); a multiplexer's grid decides those itself.
		if (!insideMultiplexer(this.#env)) out += "\x1b[?2027$p";
		// XTVERSION and the cell size in pixels. iTerm2 answers `CSI 16 t` in points, so it is also asked
		// for the cell and backing scale (no passthrough for OSC 1337 inside a multiplexer).
		out += "\x1b[>0q\x1b[16t";
		if (this.#identity.id === "iterm2" && !insideMultiplexer(this.#env)) out += "\x1b]1337;ReportCellSize\x1b\\";
		// XTSMGRAPHICS (SIXEL geometry), when no protocol is known: the one image upgrade a probe makes.
		if (this.#capabilities.images === null && !this.#forcedImages) out += "\x1b[?2;1;0S";
		// Structured OSC 99 notifications only once the terminal lists `title` among its payload types.
		// Never behind a multiplexer: it forwards the query but cannot route the reply back to the
		// pane, so the reply would leak into the pane as text.
		if (this.#identity.notify === "osc99" && !insideMultiplexer(this.#env)) {
			this.#notifyProbe = `omp-probe-${nextNotifyProbe++}`;
			out += `\x1b]99;i=${this.#notifyProbe}:p=?;\x1b\\`;
		}
		// Glyph Protocol support; never behind a multiplexer (the APC reply cannot route back to the pane).
		if (this.#env.PI_NO_GLYPH_PROTOCOL !== "1" && !insideMultiplexer(this.#env)) {
			this.#glyphPhase = "support";
			out += GLYPH_SUPPORT_QUERY;
		}
		if (this.#hello) {
			const blocker = this.#tspBlocker();
			if (blocker === null) {
				if (this.#multiplexer === "tmux") {
					setTmuxPaneApcTitles(false, this.#env, this.#tmux);
					this.#tmuxApcTitlesOff = true;
				}
				out += this.#hello;
				this.#helloSent = true;
			} else {
				logger.debug("TSP: hello not sent", { reason: blocker });
			}
		}
		return out;
	}

	/** Why a TSP `hello` cannot reach the terminal from here, or null when it can. */
	#tspBlocker(): string | null {
		const env = this.#env;
		const override = env.PI_TUI_NATIVE;
		if (override === "0") return "PI_TUI_NATIVE=0";
		// Tern's own per-run switch, which its SDKs and agent CLI wrappers honor too; `PI_TUI_NATIVE=1` doesn't override it.
		if (env.TERN_TSP === "0") return "TERN_TSP=0";
		// tmux makes APC bodies the pane title unless the hosting terminal asked for TSP through `@tern-tsp`.
		if (env.TMUX) {
			return tmuxSessionSpeaksTsp(env, this.#tmux) ? null : "inside a tmux session without the @tern-tsp option";
		}
		if (override === "1") return null;
		// In a Tern pane only a session marker counts (Tern panes often inherit a multiplexer TERM).
		const tern = isTernPane(env);
		const gridOwner = tern
			? (["herdr", "screen", "zellij", "cmux", "wmux"] as const).find(id => hasMultiplexerSession(id, env))
			: insideMultiplexer(env)
				? this.#multiplexer
				: undefined;
		if (gridOwner) return `inside a ${gridOwner} session, which swallows APC`;
		if (env.DEVENV_RELOAD_FILE) return "inside devenv's reloading shell, which redraws the pane and drops APC";
		return null;
	}

	/** Advance the Glyph Protocol handshake; true when `raw` was one of its replies. */
	#onGlyphReply(raw: string): boolean {
		const reply = parseGlyphReply(raw);
		if (!reply) return false;
		if (reply.verb === "s" && this.#glyphPhase === "support") {
			// Every bundled outline is `fmt=glyf`.
			if (!reply.formats.includes("glyf")) {
				this.#glyphPhase = "idle";
				return true;
			}
			this.#glyphPhase = "confirm";
			void this.#probe(glyphRegistrations(), () => {
				this.#glyphPhase = "idle";
			});
		} else if (reply.verb === "q" && this.#glyphPhase === "confirm" && reply.cp === GLYPH_CONFIRMATION_CODEPOINT) {
			this.#glyphPhase = "idle";
			// A capability, so the app hears it: the confirmation lands after `start()` resolves.
			if (reply.coverage.includes("glossary")) this.#update({ glyphs: true });
			else logger.warn("pi-tui: Glyph Protocol registration not served from the glossary");
		}
		return true;
	}

	#modesSettled(): void {
		// The batch's DA1 arrived first: no OSC 99 report is coming.
		this.#notifyProbe = null;
		if (this.#glyphPhase === "support") this.#glyphPhase = "idle";
		// Tern answers the `hello` ahead of DA1; tmux answers DA1 itself, so its DA1 says nothing.
		if (this.#helloSent && this.#multiplexer !== "tmux")
			for (const listener of this.#helloSettledListeners) listener();
		this.#decideSixel();
		const pollable = this.#platform === "win32" && Boolean(this.#env.WT_SESSION);
		if (pollable && !this.#colorSchemeReports) this.#pollAppearance();
		if (this.#emojiProbeNeeded()) this.#probeEmojiWidth();
	}

	/** Whether to measure the U+FE0F advance: an unknown profile that 2027 did not settle, still in startup. */
	#emojiProbeNeeded(): boolean {
		if (!this.#startup || insideMultiplexer(this.#env)) return false;
		if (TERMINAL_PROFILES[this.#identity.id].emojiVs16 !== "probe") return false;
		return this.#graphemeStatus === null || this.#graphemeStatus === 0;
	}

	/**
	 * Print the sample between two cursor reports, then put the cursor back and
	 * erase the sample's cells. The reports come back ahead of any later CPR
	 * (the viewport anchor's), and `#onReply` routes them here in that order.
	 * Sent only before `start()` resolves, so it never lands inside a frame.
	 */
	#probeEmojiWidth(): void {
		const reports: { row: number; col: number }[] = [];
		this.#emojiProbe = reports;
		this.#syncCprPending();
		const sample = `${PROBE_GUARD_BEGIN}\x1b[6n${EMOJI_WIDTH_SAMPLE}\x1b[6n${PROBE_GUARD_END}\x1b[2X`;
		void this.#probe(sample, () => {
			if (this.#emojiProbe === reports) this.#emojiProbe = null;
			this.#syncCprPending();
			const [before, after] = reports;
			// Autowrap is off while it prints: too close to the right edge the advance is clamped.
			if (!before || !after || before.row !== after.row || before.col + 2 >= this.#size.columns) return;
			const advance = after.col - before.col;
			if (advance === 1 || advance === 2) this.#setVs16Wide(advance === 2);
		});
	}

	#setVs16Wide(wide: boolean): void {
		this.#update({ emoji: { ...this.#capabilities.emoji, vs16Wide: wide } });
	}

	/** CPR replies are only told apart from F3 with modifiers while one is awaited. */
	#syncCprPending(): void {
		const probing = this.#emojiProbe !== null && this.#emojiProbe.length < EMOJI_PROBE_REPORTS;
		// VTE sends no CPR query, so a CPR-shaped report there is a late reply.
		this.#decoder.cprPending = this.#noProbes || this.#cpr !== null || probing;
	}

	#pollAppearance(): void {
		this.#schedule(WINDOWS_APPEARANCE_POLL_MS, () => {
			void this.#queryBackground();
			this.#pollAppearance();
		});
	}

	#queryBackground(): Promise<void> {
		if (!this.#started || !this.#backgroundTrusted) return Promise.resolve();
		// VTE 0.68 (GNOME Terminal) can echo the OSC 11 reply while a cooked
		// child owns the pty; skip the probe and keep the dark default.
		if (this.#noProbes) {
			this.#update({ dark: true });
			return Promise.resolve();
		}
		if (this.#backgroundQuery) {
			this.#backgroundQueued = true;
			return Promise.resolve();
		}
		const done = this.#probe("\x1b]11;?\x07", () => {
			this.#backgroundQuery = null;
			if (this.#backgroundQueued) {
				this.#backgroundQueued = false;
				void this.#queryBackground();
			}
		});
		this.#backgroundQuery = this.#sentinels.at(-1) ?? null;
		return done;
	}

	#enableKitty(reported: number): void {
		if (this.#kittyFlags !== null) return;
		let out = "";
		if (this.#modifyOtherKeys) {
			out += "\x1b[>4;0m";
			this.#modifyOtherKeys = false;
		}
		if (this.#win32Input) {
			out += "\x1b[?9001l";
			this.#win32Input = false;
			this.#decoder.win32 = false;
		}
		// Disambiguate (1) + alternate keys (4); ConPTY gets disambiguation only. Event types (2)
		// stay on only when a parent program already enabled them.
		const flags = (this.#conpty ? 1 : 5) | (reported & 2);
		out += `\x1b[>${flags}u`;
		this.#kittyFlags = flags;
		this.#decoder.kitty = true;
		this.#port.write(out);
		this.#update({ kittyKeyboard: true });
	}

	#enableKeyboardFallback(): void {
		let out = "";
		if (this.#nativeConsole || this.#wsl) {
			out += "\x1b[?9001h";
			this.#win32Input = true;
			this.#decoder.win32 = true;
		}
		// modifyOtherKeys keeps Ctrl+H, Shift+Enter… distinct. An unknown terminal behind SSH may
		// print it; a native console has win32-input-mode instead.
		const unknownRemote = this.#identity.ssh && this.#identity.id === "base";
		if (!this.#nativeConsole && !unknownRemote) {
			out += "\x1b[>4;2m";
			this.#modifyOtherKeys = true;
		}
		if (out) this.#port.write(out);
	}

	#decideSixel(): void {
		if (this.#forcedImages || this.#capabilities.images !== null || !this.#sixelAdvertised) return;
		const env = this.#env;
		// Windows Terminal advertises SIXEL in DA1 and draws it, but answers no XTSMGRAPHICS.
		const windowsTerminal = Boolean(env.WT_SESSION) && !this.#identity.ssh && this.#identity.multiplexer === null;
		if (!this.#sixelGeometry && !windowsTerminal) return;
		// tmux answers DA1 and XTSMGRAPHICS for itself; only its record of the client says SIXEL reaches it.
		if (this.#multiplexer === "tmux") {
			this.#tmuxClientSixel ??= tmuxClientRendersSixel(env, this.#tmux);
			if (!this.#tmuxClientSixel) return;
		}
		this.#update({ images: "sixel" });
	}

	#settleCursor(position: { row: number; col: number } | null): void {
		const request = this.#cpr;
		if (!request) return;
		this.#cpr = null;
		this.#syncCprPending();
		request.resolve(position);
	}

	#onReply(reply: TerminalReply): void {
		if (!this.#started) {
			if (reply.type === "da1") this.#drain?.da1();
			return;
		}
		switch (reply.type) {
			case "da1": {
				if (this.#unansweredDa1 > 0) this.#unansweredDa1--;
				if (reply.attrs.includes(4)) {
					this.#sixelAdvertised = true;
					this.#decideSixel();
				}
				this.#sentinels[0]?.settle();
				return;
			}
			case "kittyKeyboard":
				if (this.#started) this.#enableKitty(reply.flags);
				return;
			case "decrpm":
				if (reply.dec) this.#onModeReport(reply.mode, reply.status);
				return;
			case "color": {
				if (reply.index !== 11 || !reply.rgb || !this.#backgroundTrusted) return;
				// A multiplexer's own CSI ?997 report outranks the host background's luminance.
				this.#update({ background: reply.rgb, dark: this.#reportedDark ?? isDarkBackground(reply.rgb) });
				return;
			}
			case "colorScheme": {
				if (this.#schemeOwner) this.#reportedDark = reply.dark;
				this.#update({ dark: reply.dark });
				this.#schemeDebounce?.();
				this.#schemeDebounce = this.#schedule(SCHEME_DEBOUNCE_MS, () => {
					this.#schemeDebounce = null;
					void this.#queryBackground();
				});
				return;
			}
			case "windowSize": {
				if (reply.unit === "cell" && reply.width > 0 && reply.height > 0 && !this.#scaledCell) {
					this.#update({ cell: { w: reply.width, h: reply.height } });
				}
				return;
			}
			case "itermCellSize": {
				const w = Math.round(reply.width * reply.scale);
				const h = Math.round(reply.height * reply.scale);
				if (w > 0 && h > 0) {
					this.#scaledCell = true;
					this.#update({ cell: { w, h } });
				}
				return;
			}
			case "inBandResize": {
				if (reply.cols > 0 && reply.rows > 0 && reply.widthPx > 0 && reply.heightPx > 0) {
					this.#update({
						cell: { w: Math.round(reply.widthPx / reply.cols), h: Math.round(reply.heightPx / reply.rows) },
					});
				}
				if (reply.cols > 0 && reply.rows > 0) {
					this.#resize({ columns: reply.cols, rows: reply.rows });
					this.#armHerdrSettle();
				}
				return;
			}
			case "version":
				this.#identity = { ...this.#identity, version: reply.version };
				return;
			case "graphicsAttribute": {
				if (reply.item !== 2) return;
				const [width = 0, height = 0] = reply.values;
				this.#sixelGeometry = reply.status === 0 && width > 0 && height > 0;
				this.#decideSixel();
				return;
			}
			case "notification": {
				if (this.#notifyProbe === null || reply.meta.get("i") !== this.#notifyProbe) return;
				if (reply.meta.get("p") !== "?") return;
				this.#notifyProbe = null;
				const payloads = reply.payload.get("p")?.split(",") ?? [];
				this.#identity = { ...this.#identity, richNotifications: payloads.includes("title") };
				return;
			}
			case "cpr": {
				const position = { row: reply.row - 1, col: reply.col - 1 };
				const probe = this.#emojiProbe;
				if (probe && probe.length < EMOJI_PROBE_REPORTS) {
					probe.push(position);
					this.#syncCprPending();
					return;
				}
				this.#settleCursor(position);
				return;
			}
			case "da2":
			case "dsr":
				return;
			case "other":
				if (this.#onGlyphReply(reply.raw)) return;
				// A malformed OSC 4/10/11/12 report is probe noise, not app input.
				if (isColorReplyOsc(reply.raw)) return;
				// An OSC the driver has no use for (enhanced paste packets, app protocols): the app may.
				if (reply.raw.startsWith("\x1b]")) this.#onInput({ type: "osc", raw: reply.raw });
				return;
		}
	}

	#onModeReport(mode: number, status: number): void {
		if (!this.#started) return;
		// DECRPM: 1 set, 2 reset, 3 permanently set; 0 unrecognized, 4 permanently reset.
		const on = status >= 1 && status <= 3;
		switch (mode) {
			case 2026: {
				const override = synchronizedOutputOverride(this.#env);
				// Herdr's pane honors 2026 whatever its DECRQM answer says.
				const honored = hasMultiplexerSession("herdr", this.#env);
				this.#update({ synchronizedOutput: override ?? (on || honored) });
				return;
			}
			case 2048:
				if (on && !this.#inBandResize) {
					this.#inBandResize = true;
					this.#port.write("\x1b[?2048h");
				}
				return;
			case 2031:
				if (on && !this.#colorSchemeReports) {
					this.#colorSchemeReports = true;
					this.#port.write("\x1b[?2031h");
				}
				return;
			case 2004:
				this.#update({ bracketedPaste: on });
				if (on) this.#rearmPaste = true;
				return;
			case 2027:
				if (insideMultiplexer(this.#env)) return;
				this.#graphemeStatus = status;
				// Reset but settable: turn it on for the session.
				if (status === 2 && !this.#graphemeClustering) {
					this.#graphemeClustering = true;
					this.#port.write("\x1b[?2027h");
				}
				if (on || this.#graphemeClustering) this.#setVs16Wide(true);
				else if (status === 4) this.#setVs16Wide(false);
				return;
			case 1007:
				// Pages on the alternate screen without mouse reporting scroll by the wheel's arrow keys.
				// Reset but settable (iTerm2's default): ours to set, on the alternate screen only.
				if (status === 2 && !this.#alternateScroll) {
					this.#alternateScroll = true;
					if (this.#alternate) this.#port.write(ALTERNATE_SCROLL_ON);
				}
				return;
			case 1010:
			case 1011:
				// Scroll-to-bottom on output/keypress fights the viewport; off while we run.
				if (status === 1 && !this.#restoreModes.includes(mode)) {
					this.#restoreModes.push(mode);
					this.#port.write(`\x1b[?${mode}l`);
				}
				return;
		}
	}
}

/** The input half for the current process (or the given streams). */
export function createProcessInput(port: TerminalPort, options?: ProcessInputOptions): TerminalInput {
	return new ProcessTerminalInput(port, options);
}
