/**
 * Remote provider login over the system SSH client.
 *
 * This module never runs the local OAuth flow and never reads or writes the
 * local `AuthStorage`: it opens a system `ssh` session to the relay described
 * by `RemoteEntry.ssh` and runs the login command from the inventory's v7
 * install manifest (`install.login.command`, for example
 * `["/usr/local/bin/omp-relay", "login"]`, with `<provider>` appended).
 * Inventories written before v7 keep the legacy
 * `omp auth-broker login <provider>` fallback; the remote filesystem is never
 * probed for a binary.
 *
 * The login command runs with `--control`: stdout carries newline-delimited
 * JSON control events (progress, auth URL, interactive prompt, result, error)
 * and stdin accepts `{"v":1,"type":"answer","id":...,"value":...}` lines.
 * A caller-supplied {@link LoginPresentation} renders auth/progress/prompt
 * where they belong (the TUI sign-in sheet); stdout is never scanned for
 * human text and stderr never becomes a prompt. Credentials stay on the
 * relay and never cross this channel.
 *
 * SSH is only the admin plane. Model traffic keeps using the mTLS + bearer
 * endpoint from the remote inventory. The target is built exclusively from
 * `ssh.alias/host/user/port`; no host, user or path is hardcoded here.
 */
import type { RemoteEntry } from "./inventory";

/** Remote executable used for the login command; resolved by the relay's shell. */
export const DEFAULT_REMOTE_OMP_PATH = "omp";
/** Local SSH client. */
export const DEFAULT_SSH_PATH = "ssh";

/** How long to wait after SIGTERM before escalating a cancelled login to SIGKILL. */
const KILL_ESCALATION_MS = 2000;
/** Total wall-clock budget for one relay login unless overridden. */
export const DEFAULT_LOGIN_TIMEOUT_MS = 10 * 60_000;

/** Control-protocol version understood by both sides. */
const CONTROL_VERSION = 1;
/** Unexpected output lines kept for the final diagnostic. */
const DIAGNOSTIC_LINE_LIMIT = 3;
/** Longest unexpected output line kept for the final diagnostic. */
const DIAGNOSTIC_LINE_CHARS = 200;

const PROVIDER_ID = /^[A-Za-z0-9._-]+$/;
/** Words that need no shell quoting on the remote side. */
const SHELL_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const ANSI_ESCAPE = /\x1b\[[0-9;]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;

/** Login-specific failure: missing SSH data, bad invocation, ssh error exit. */
export class LoginError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "LoginError";
	}
}

/** The login was cancelled through its {@link AbortSignal}. */
export class LoginCancelledError extends LoginError {
	constructor(message: string) {
		super(message);
		this.name = "LoginCancelledError";
	}
}

/** Signals this module sends to a cancelled SSH child. */
export type LoginKillSignal = "SIGTERM" | "SIGKILL";

/** Writable end of the ssh child's stdin (used to answer relay prompts). */
export interface LoginStdin {
	write(chunk: string): void;
}

/** Minimal child-process surface, also implemented by test fakes. */
export interface LoginChildProcess {
	stdout: ReadableStream<Uint8Array> | null;
	stderr: ReadableStream<Uint8Array> | null;
	exited: Promise<number>;
	kill(signal?: LoginKillSignal): void;
	stdin?: LoginStdin | null;
}

/** Arguments passed to the spawn seam. */
export interface LoginSpawnSpec {
	cmd: string[];
	stdin: "ignore" | "inherit" | "pipe";
	stdout: "pipe";
	stderr: "pipe";
}

export type LoginSpawn = (spec: LoginSpawnSpec) => LoginChildProcess;

/** SSH destination derived from `RemoteEntry.ssh`. */
export interface ResolvedRemoteSshTarget {
	alias?: string;
	host?: string;
	user?: string;
	port?: number;
	/** `alias` (preferred) or `host`, with an explicit `user@` prefix. */
	destination: string;
}

/** Everything needed to produce the SSH invocation. */
export interface LoginCommandOptions {
	remote: RemoteEntry;
	provider: string;
	/**
	 * Remote OMP executable used by the pre-v7 fallback
	 * (`<remoteOmpPath> auth-broker login <provider>`); defaults to `omp`.
	 * Ignored when `install.login.command` or `remoteLoginCommand` is set.
	 */
	remoteOmpPath?: string;
	/**
	 * Explicit login argv prefix, for example `["/opt/omp-relay", "login"]`.
	 * Advanced escape hatch that wins over `remote.install.login.command`;
	 * the provider id and `--control` are appended.
	 */
	remoteLoginCommand?: readonly string[];
	/** Local SSH client; defaults to `ssh`. */
	sshPath?: string;
}

/** The exact command that will be executed. */
export interface LoginInvocation {
	sshPath: string;
	args: string[];
	/** Destination argument handed to ssh (`alias` or `user@host`). */
	target: string;
	/** Command string executed by the relay's shell. */
	remoteCommand: string;
	/** Human-readable rendering for status/confirmation output. */
	displayCommand: string;
}

/** Sign-in URL and instructions from the relay-side flow. */
export interface LoginAuthInfo {
	url: string;
	launchUrl?: string;
	instructions?: string;
}

/** Question the relay-side flow asks the user (mapped onto `OAuthPrompt`). */
export interface LoginPromptInfo {
	message: string;
	placeholder?: string;
	secret?: boolean;
	/** The provider's yes/no login-warning gate; only an answer of "yes" continues. */
	riskAcknowledgement?: boolean;
}

/** A `prompt` control event, including its correlation id. */
export interface LoginPromptEvent extends LoginPromptInfo {
	id: string;
	/** Raw protocol `risk` flag. */
	risk?: boolean;
	/** Ask for a pasted code/redirect URL instead of a plain answer. */
	manualCode?: boolean;
}

/** Account identity the relay's login reported; tokens never appear here. */
export interface LoginIdentity {
	email?: string;
	accountId?: string;
	orgName?: string;
	orgId?: string;
}

/**
 * Local renderer for the relay-side flow. The TUI login sheet satisfies this
 * shape directly; a headless host can omit it (auth/prompt events then fail
 * with a clear error instead of being guessed from human text).
 */
export interface LoginPresentation {
	/** Show the sign-in URL; opening a browser is the caller's choice. */
	auth?(info: LoginAuthInfo): void;
	/** Show a progress/diagnostic line. */
	progress?(message: string): void;
	/** Ask a question; resolve `undefined` to cancel the login. */
	prompt?(prompt: LoginPromptInfo): Promise<string | undefined>;
	/** Ask for a pasted code/redirect URL; resolve `undefined` to cancel. */
	manualCode?(signal?: AbortSignal): Promise<string | undefined>;
}

/** Callbacks used while the relay-side login is running. */
export interface LoginCallbacks {
	/** Renders control events; required for any flow that asks questions. */
	presentation?: LoginPresentation;
	/** Raw stdout chunks (control JSON), for diagnostics only. Never parsed into prompts. */
	onStdout?: (chunk: string) => void;
	/** Raw stderr chunks (diagnostics only). Never parsed into prompts. */
	onStderr?: (chunk: string) => void;
	/**
	 * Called after ssh exits 0 and a `result` control event arrived; await here
	 * to refresh the remote's model catalog/status. Rejections propagate.
	 */
	onSuccess?: (result: LoginResult) => void | Promise<void>;
}

export interface LoginRemoteOptions extends LoginCommandOptions {
	signal?: AbortSignal;
	/**
	 * Total login timeout; the ssh child is cancelled (SIGTERM, then SIGKILL)
	 * when it elapses. Defaults to {@link DEFAULT_LOGIN_TIMEOUT_MS}.
	 */
	timeoutMs?: number;
	/** Test seam; defaults to Bun.spawn with piped stdout/stderr. */
	spawn?: LoginSpawn;
	/**
	 * How ssh gets stdin. Defaults to `pipe`: the control protocol answers
	 * arrive as JSON lines on stdin.
	 */
	stdin?: "ignore" | "inherit" | "pipe";
	/** Called once the ssh child is running; exposes its stdin for tests/embedders. */
	onStdinReady?: (stdin: LoginStdin) => void;
}

/** Successful login result. */
export interface LoginResult {
	remoteId: string;
	provider: string;
	invocation: LoginInvocation;
	exitCode: number;
	/** Account identity reported by the relay; credentials stay there. */
	identity?: LoginIdentity;
}

function assertSshToken(value: string, field: string): string {
	if (value.length === 0) throw new LoginError(`ssh.${field} must not be empty`);
	if (CONTROL_CHARS.test(value) || /\s/.test(value)) {
		throw new LoginError(`ssh.${field} must not contain whitespace or control characters`);
	}
	if (value.startsWith("-")) throw new LoginError(`ssh.${field} must not start with "-"`);
	return value;
}

/**
 * Resolve the SSH destination from the inventory data.
 *
 * `alias` wins over `host` so `~/.ssh/config` (HostName, User, Port,
 * IdentityFile, ProxyJump) keeps working; an explicit `user`/`port` is layered
 * on top. Missing both alias and host is a clear error, not a silent local
 * login.
 */
export function resolveRemoteSshTarget(remote: Pick<RemoteEntry, "id" | "ssh">): ResolvedRemoteSshTarget {
	const ssh = remote.ssh;
	const alias = ssh?.alias === undefined ? undefined : assertSshToken(ssh.alias, "alias");
	const host = ssh?.host === undefined ? undefined : assertSshToken(ssh.host, "host");
	if (alias === undefined && host === undefined) {
		throw new LoginError(
			`remote "${remote.id}" has no ssh information; set ssh.alias or ssh.host in its remotes/<id>.json before logging in`,
		);
	}
	const user = ssh?.user === undefined ? undefined : assertSshToken(ssh.user, "user");
	let port: number | undefined;
	if (ssh?.port !== undefined) {
		if (!Number.isInteger(ssh.port) || ssh.port < 1 || ssh.port > 65535) {
			throw new LoginError("ssh.port must be an integer between 1 and 65535");
		}
		port = ssh.port;
	}

	const base = alias ?? host!;
	const resolved: ResolvedRemoteSshTarget = {
		destination: user === undefined ? base : `${user}@${base}`,
	};
	if (alias !== undefined) resolved.alias = alias;
	if (host !== undefined) resolved.host = host;
	if (user !== undefined) resolved.user = user;
	if (port !== undefined) resolved.port = port;
	return resolved;
}

function normalizeProvider(provider: string): string {
	if (typeof provider !== "string" || provider.length === 0) {
		throw new LoginError("provider id is required for remote login");
	}
	if (!PROVIDER_ID.test(provider) || provider.startsWith("-")) {
		throw new LoginError(
			`invalid provider id ${JSON.stringify(provider)}; expected letters, digits, ".", "_" or "-"`,
		);
	}
	return provider;
}

function normalizeExecutable(value: string | undefined, fallback: string, field: string): string {
	if (value === undefined) return fallback;
	if (value.length === 0) throw new LoginError(`${field} must not be empty`);
	if (CONTROL_CHARS.test(value)) throw new LoginError(`${field} must not contain control characters`);
	return value;
}

/**
 * Validate an explicit login argv prefix (`install.login.command` from the
 * inventory or the `remoteLoginCommand` override). Each word is shell-quoted
 * later, so only empty words and control characters are rejected; inventory
 * parsing applies the same rules, and this second pass covers callers that
 * built a {@link RemoteEntry} without going through the parser.
 */
function normalizeLoginCommand(value: readonly unknown[], field: string): string[] {
	if (!Array.isArray(value) || value.length === 0) {
		throw new LoginError(`${field} must be a non-empty array of strings`);
	}
	const command: string[] = [];
	for (let index = 0; index < value.length; index++) {
		const word: unknown = value[index];
		if (typeof word !== "string" || word.length === 0) {
			throw new LoginError(`${field}[${index}] must be a non-empty string`);
		}
		if (CONTROL_CHARS.test(word)) {
			throw new LoginError(`${field}[${index}] must not contain control characters`);
		}
		command.push(word);
	}
	return command;
}

/** Quote one word for a POSIX remote shell (ssh joins command words itself). */
function quoteShellWord(word: string): string {
	if (SHELL_WORD.test(word)) return word;
	return `'${word.replace(/'/g, `'\\''`)}'`;
}

/**
 * Build the exact invocation without spawning anything. Exported so the
 * command can be shown to the user and asserted in tests. `--control` is
 * always appended: login output is JSON control frames, not human text.
 */
export function buildLoginInvocation(options: LoginCommandOptions): LoginInvocation {
	const target = resolveRemoteSshTarget(options.remote);
	const provider = normalizeProvider(options.provider);
	const sshPath = normalizeExecutable(options.sshPath, DEFAULT_SSH_PATH, "sshPath");

	// v7: login reads the install manifest cached in the inventory and appends
	// the provider to its command; an explicit override wins for emergencies.
	// Inventories written before v7 have no `install` block and keep the legacy
	// `omp auth-broker login` fallback. No remote path is ever probed.
	const installed = options.remote.install?.login?.command;
	let login: string[];
	if (options.remoteLoginCommand !== undefined) {
		login = normalizeLoginCommand(options.remoteLoginCommand, "remoteLoginCommand");
	} else if (installed !== undefined) {
		login = normalizeLoginCommand(installed, "install.login.command");
	} else {
		const remoteOmpPath = normalizeExecutable(options.remoteOmpPath, DEFAULT_REMOTE_OMP_PATH, "remoteOmpPath");
		login = [remoteOmpPath, "auth-broker", "login"];
	}

	// ssh concatenates the command words with spaces and lets the remote shell
	// split them again, so pre-quote each word if it needs it.
	const remoteCommand = [...login, provider, "--control"].map(quoteShellWord).join(" ");

	// Login reuses key authentication (agent / ~/.ssh/config identity); it must
	// never fall back to an interactive password or hang on a dead host.
	const args: string[] = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"];
	if (target.port !== undefined) args.push("-p", String(target.port));
	args.push(target.destination, remoteCommand);

	return {
		sshPath,
		args,
		target: target.destination,
		remoteCommand,
		displayCommand: [sshPath, ...args].map(quoteShellWord).join(" "),
	};
}

function defaultSpawn(spec: LoginSpawnSpec): LoginChildProcess {
	const proc = Bun.spawn({
		cmd: spec.cmd,
		stdin: spec.stdin,
		stdout: "pipe",
		stderr: "pipe",
	});
	const stdin =
		proc.stdin === undefined
			? null
			: {
					write(chunk: string) {
						proc.stdin!.write(chunk);
						proc.stdin!.flush();
					},
				};
	return {
		stdout: proc.stdout as ReadableStream<Uint8Array>,
		stderr: proc.stderr as ReadableStream<Uint8Array>,
		exited: proc.exited,
		kill: signal => {
			proc.kill(signal);
		},
		stdin,
	};
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/** Read the abort state without narrowing `signal` for the rest of the function. */
function isAborted(signal: AbortSignal | undefined): boolean {
	return signal?.aborted === true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(record: Record<string, unknown>, key: string): string | undefined {
	const value = record[key];
	return typeof value === "string" && value.length > 0 ? value : undefined;
}

function parseIdentity(value: unknown): LoginIdentity | undefined {
	if (!isRecord(value)) return undefined;
	const identity: LoginIdentity = {};
	const email = optionalString(value, "email");
	const accountId = optionalString(value, "accountId");
	const orgName = optionalString(value, "orgName");
	const orgId = optionalString(value, "orgId");
	if (email !== undefined) identity.email = email;
	if (accountId !== undefined) identity.accountId = accountId;
	if (orgName !== undefined) identity.orgName = orgName;
	if (orgId !== undefined) identity.orgId = orgId;
	return identity;
}

type ControlEvent =
	| { type: "progress"; message: string }
	| { type: "auth"; info: LoginAuthInfo }
	| { type: "prompt"; prompt: LoginPromptEvent }
	| { type: "result"; identity: LoginIdentity }
	| { type: "error"; message: string };

/**
 * Parse one stdout line. Returns `undefined` for anything that is not a
 * well-formed v1 control event, so human text (an old relay, a stray banner)
 * is ignored as a diagnostic rather than mistaken for a prompt.
 */
function parseControlEvent(line: string): ControlEvent | undefined {
	let raw: unknown;
	try {
		raw = JSON.parse(line);
	} catch {
		return undefined;
	}
	if (!isRecord(raw) || raw.v !== CONTROL_VERSION) return undefined;
	switch (raw.type) {
		case "progress": {
			if (typeof raw.message !== "string" || raw.message.length === 0) return undefined;
			return { type: "progress", message: raw.message };
		}
		case "auth": {
			const url = optionalString(raw, "url");
			if (url === undefined) return undefined;
			const info: LoginAuthInfo = { url };
			const launchUrl = optionalString(raw, "launchUrl");
			const instructions = optionalString(raw, "instructions");
			if (launchUrl !== undefined) info.launchUrl = launchUrl;
			if (instructions !== undefined) info.instructions = instructions;
			return { type: "auth", info };
		}
		case "prompt": {
			const id = optionalString(raw, "id");
			const message = optionalString(raw, "message");
			if (id === undefined || message === undefined) return undefined;
			const prompt: LoginPromptEvent = { id, message };
			const placeholder = optionalString(raw, "placeholder");
			if (placeholder !== undefined) prompt.placeholder = placeholder;
			if (raw.secret === true) prompt.secret = true;
			if (raw.risk === true) prompt.risk = true;
			if (raw.manualCode === true) prompt.manualCode = true;
			return { type: "prompt", prompt };
		}
		case "result": {
			const identity = parseIdentity(raw.identity);
			if (identity === undefined) return undefined;
			return { type: "result", identity };
		}
		case "error": {
			if (typeof raw.message !== "string" || raw.message.length === 0) return undefined;
			return { type: "error", message: raw.message };
		}
		default:
			return undefined;
	}
}

function diagnosticLine(line: string): string {
	const clean = line.replace(ANSI_ESCAPE, "").trim();
	return clean.length > DIAGNOSTIC_LINE_CHARS ? `${clean.slice(0, DIAGNOSTIC_LINE_CHARS - 3)}...` : clean;
}

function answerFrame(id: string, value: string): string {
	return `${JSON.stringify({ v: CONTROL_VERSION, type: "answer", id, value })}\n`;
}

/**
 * Drain one byte stream into lines, awaiting `onLine` so a prompt pauses the
 * reader until it is answered. Decoding stays stream-aware for split UTF-8.
 */
async function readLines(
	stream: ReadableStream<Uint8Array> | null,
	onText: ((text: string) => void) | undefined,
	onLine: (line: string) => void | Promise<void>,
): Promise<void> {
	if (stream === null) return;
	const reader = stream.getReader();
	const decoder = new TextDecoder();
	let buffer = "";
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (value === undefined || value.byteLength === 0) continue;
			const text = decoder.decode(value, { stream: true });
			if (text.length === 0) continue;
			onText?.(text);
			buffer += text;
			for (;;) {
				const index = buffer.indexOf("\n");
				if (index < 0) break;
				let line = buffer.slice(0, index);
				buffer = buffer.slice(index + 1);
				if (line.endsWith("\r")) line = line.slice(0, -1);
				await onLine(line);
			}
		}
		const tail = decoder.decode();
		if (tail.length > 0) {
			onText?.(tail);
			buffer += tail;
		}
		if (buffer.length > 0) {
			if (buffer.endsWith("\r")) buffer = buffer.slice(0, -1);
			await onLine(buffer);
			buffer = "";
		}
	} catch (error) {
		await reader.cancel().catch(() => {});
		throw error;
	} finally {
		reader.releaseLock();
	}
}

/**
 * Run the relay's login command through system ssh with the JSON control
 * protocol (`... <provider> --control`).
 *
 * stdout control events are rendered through `callbacks.presentation`; a
 * `prompt` event awaits the local presentation and writes the JSON answer to
 * ssh stdin. stderr is diagnostics/progress only. The promise resolves after
 * ssh exits 0 with a `result` event; it rejects with
 * {@link LoginCancelledError} on abort/cancel and {@link LoginError} for
 * protocol, prompt or process failures. No local credential store is touched.
 */
export async function loginRemote(options: LoginRemoteOptions, callbacks: LoginCallbacks = {}): Promise<LoginResult> {
	const { remote, signal } = options;
	const invocation = buildLoginInvocation(options);
	if (isAborted(signal)) {
		throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
	}

	const presentation = callbacks.presentation;
	const spawn = options.spawn ?? defaultSpawn;
	let child: LoginChildProcess;
	try {
		child = spawn({
			cmd: [invocation.sshPath, ...invocation.args],
			stdin: options.stdin ?? "pipe",
			stdout: "pipe",
			stderr: "pipe",
		});
	} catch (error) {
		throw new LoginError(`cannot start ssh for remote "${remote.id}": ${errorMessage(error)}`, {
			cause: error,
		});
	}
	const stdin = child.stdin ?? null;
	if (stdin !== null) options.onStdinReady?.(stdin);

	let cancelled = false;
	let timedOut = false;
	let processExited = false;
	let killTimer: ReturnType<typeof setTimeout> | undefined;
	let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

	// Wakes a prompt wait when the child exits or the login is cancelled.
	let stopRequested = false;
	let notifyStop: (() => void) | undefined;
	const stopPromise = new Promise<void>(resolve => {
		notifyStop = resolve;
	});
	const requestStop = (): void => {
		if (stopRequested) return;
		stopRequested = true;
		notifyStop?.();
		notifyStop = undefined;
	};

	const cancelChild = (): void => {
		try {
			child.kill("SIGTERM");
		} catch {
			// The process may have exited between the abort and the kill.
		}
		killTimer = setTimeout(() => {
			try {
				child.kill("SIGKILL");
			} catch {
				// Already gone.
			}
		}, KILL_ESCALATION_MS);
		// Never keep OMP alive just for the escalation timer.
		(killTimer as { unref?: () => void }).unref?.();
	};
	const onAbort = (): void => {
		if (cancelled) return;
		cancelled = true;
		cancelChild();
		requestStop();
	};
	if (signal !== undefined) {
		signal.addEventListener("abort", onAbort, { once: true });
		// Close the race between the initial check and listener registration.
		if (isAborted(signal)) onAbort();
	}
	const timeoutMs = options.timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
	if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
		timeoutTimer = setTimeout(() => {
			if (cancelled || processExited) return;
			timedOut = true;
			onAbort();
		}, timeoutMs);
		(timeoutTimer as { unref?: () => void }).unref?.();
	}
	void child.exited.then(
		() => {
			processExited = true;
			requestStop();
		},
		() => {
			processExited = true;
			requestStop();
		},
	);

	const answered = new Set<string>();
	let resultIdentity: LoginIdentity | undefined;
	let controlError: string | undefined;
	let sawResult = false;
	const stray: string[] = [];
	const noteStray = (line: string): void => {
		const clean = diagnosticLine(line);
		if (clean.length === 0) return;
		if (stray.length < DIAGNOSTIC_LINE_LIMIT) stray.push(clean);
	};

	const cancelAtPrompt = (): LoginCancelledError => {
		onAbort();
		return new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
	};

	const answerPrompt = async (event: LoginPromptEvent): Promise<void> => {
		if (answered.has(event.id)) {
			throw new LoginError(`remote login sent duplicate prompt id ${JSON.stringify(event.id)}`);
		}
		let pending: Promise<string | undefined>;
		try {
			if (event.manualCode === true && presentation?.manualCode !== undefined) {
				pending = presentation.manualCode(signal);
			} else if (presentation?.prompt !== undefined) {
				const prompt: LoginPromptInfo = { message: event.message };
				if (event.placeholder !== undefined) prompt.placeholder = event.placeholder;
				if (event.secret === true) prompt.secret = true;
				if (event.risk === true) prompt.riskAcknowledgement = true;
				pending = presentation.prompt(prompt);
			} else {
				throw new LoginError(
					`remote login needs interactive input${event.risk === true ? " (login-warning)" : ""}, but no local login presentation is available`,
				);
			}
		} catch (error) {
			if (cancelled || isAborted(signal))
				throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
			if (error instanceof LoginError) throw error;
			throw new LoginError(`local login prompt failed: ${errorMessage(error)}`, { cause: error });
		}
		// The flow may stop (remote exit, Esc, timeout) while a dialog is open.
		pending.catch(() => {});
		const raced = await Promise.race([
			pending.then(value => ({ kind: "answer" as const, value })),
			stopPromise.then(() => ({ kind: "stop" as const })),
		]);
		if (raced.kind === "stop") {
			if (cancelled || isAborted(signal)) {
				throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
			}
			throw new LoginError(`ssh exited while waiting for the answer to prompt ${JSON.stringify(event.id)}`);
		}
		const answer = raced.value;
		if (cancelled || isAborted(signal)) {
			throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
		}
		if (answer === undefined) throw cancelAtPrompt();
		if (typeof answer !== "string") {
			throw new LoginError(`local login prompt returned a non-string answer for prompt ${JSON.stringify(event.id)}`);
		}
		if (stdin === null) {
			throw new LoginError(`cannot answer remote login prompt ${JSON.stringify(event.id)}: ssh stdin is not piped`);
		}
		try {
			stdin.write(answerFrame(event.id, answer));
		} catch (error) {
			if (cancelled) throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
			throw new LoginError(`cannot write the answer to prompt ${JSON.stringify(event.id)}: ${errorMessage(error)}`, {
				cause: error,
			});
		}
		answered.add(event.id);
	};

	const handleControlLine = async (line: string): Promise<void> => {
		if (line.trim().length === 0) return;
		const event = parseControlEvent(line);
		if (event === undefined) {
			noteStray(line);
			return;
		}
		switch (event.type) {
			case "progress":
				presentation?.progress?.(event.message);
				break;
			case "auth":
				presentation?.auth?.(event.info);
				break;
			case "prompt":
				await answerPrompt(event.prompt);
				break;
			case "result":
				resultIdentity = event.identity;
				sawResult = true;
				break;
			case "error":
				controlError = event.message;
				break;
		}
	};

	const handleStderrLine = (line: string): void => {
		const clean = diagnosticLine(line);
		if (clean.length === 0) return;
		// Diagnostics only: never treated as a prompt or answer.
		presentation?.progress?.(`stderr: ${clean}`);
	};

	let exitCode: number;
	try {
		[exitCode] = await Promise.all([
			child.exited,
			readLines(child.stdout, callbacks.onStdout, handleControlLine),
			readLines(child.stderr, callbacks.onStderr, handleStderrLine),
		]);
	} catch (error) {
		if (!cancelled && !processExited) {
			try {
				child.kill("SIGTERM");
			} catch {
				// Already gone.
			}
		}
		throw error;
	} finally {
		if (killTimer !== undefined) clearTimeout(killTimer);
		if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
		signal?.removeEventListener("abort", onAbort);
	}

	if (timedOut) {
		throw new LoginError(`login for remote "${remote.id}" timed out after ${timeoutMs} ms`);
	}
	if (cancelled || isAborted(signal)) {
		throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
	}
	if (controlError !== undefined) {
		throw new LoginError(controlError);
	}
	const unexpected =
		stray.length === 0 ? "" : ` (unexpected output: ${stray.map(line => JSON.stringify(line)).join(", ")})`;
	if (!sawResult) {
		if (exitCode !== 0) {
			throw new LoginError(`ssh exited with code ${exitCode} for remote "${remote.id}"${unexpected}`);
		}
		throw new LoginError(
			`remote login for "${remote.id}" ended without a control result; is the relay's omp-relay up to date?${unexpected}`,
		);
	}
	if (exitCode !== 0) {
		throw new LoginError(`ssh exited with code ${exitCode} for remote "${remote.id}"`);
	}

	const result: LoginResult = {
		remoteId: remote.id,
		provider: options.provider,
		invocation,
		exitCode,
	};
	if (resultIdentity !== undefined) result.identity = resultIdentity;
	await callbacks.onSuccess?.(result);
	return result;
}
