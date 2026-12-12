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
 * probed for a binary. Relay-side output (verification URL,
 * device code, prompts) is streamed to the caller so the user can finish the
 * login where the browser is; the resulting credentials stay on the relay and
 * never cross this channel.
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

const PROVIDER_ID = /^[A-Za-z0-9._-]+$/;
/** Words that need no shell quoting on the remote side. */
const SHELL_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;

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
	 * the provider id is appended.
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

/** Callbacks used while the relay-side login is running. */
export interface LoginCallbacks {
	/** Decoded stdout chunks, streamed as they arrive. */
	onStdout?: (chunk: string) => void;
	/** Decoded stderr chunks, streamed as they arrive. */
	onStderr?: (chunk: string) => void;
	/**
	 * Called after ssh exits 0; await here to refresh the remote's model
	 * catalog/status. Rejections propagate to the caller.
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
	 * How ssh gets stdin. Defaults to `ignore`. Interactive TUI logins use
	 * `pipe` so the extension can answer relay prompts (API key / manual code);
	 * `inherit` shares the caller's terminal, which the TUI already owns.
	 */
	stdin?: "ignore" | "inherit" | "pipe";
	/** Called once the ssh child is running; use it to answer relay prompts. */
	onStdinReady?: (stdin: LoginStdin) => void;
}

/** Successful login result. */
export interface LoginResult {
	remoteId: string;
	provider: string;
	invocation: LoginInvocation;
	exitCode: number;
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
 * command can be shown to the user and asserted in tests.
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
	const remoteCommand = [...login, provider].map(quoteShellWord).join(" ");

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

/**
 * Drain one pipe and forward decoded text. Draining always happens, even
 * without a callback, so a chatty relay login can never block on a full pipe.
 */
async function forwardStream(
	stream: ReadableStream<Uint8Array> | null,
	callback: ((chunk: string) => void) | undefined,
): Promise<void> {
	if (stream === null) return;
	const reader = stream.getReader();
	const decoder = new TextDecoder();
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (value === undefined || value.byteLength === 0) continue;
			const text = decoder.decode(value, { stream: true });
			if (text.length > 0) callback?.(text);
		}
		const tail = decoder.decode();
		if (tail.length > 0) callback?.(tail);
	} finally {
		reader.releaseLock();
	}
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/** Read the abort state without narrowing `signal` for the rest of the function. */
function isAborted(signal: AbortSignal | undefined): boolean {
	return signal?.aborted === true;
}

/**
 * Run the relay's login command (`install.login.command <provider>`, or the
 * legacy `omp auth-broker login <provider>` fallback) through system ssh.
 *
 * stdout/stderr are decoded and forwarded as they arrive. The promise resolves
 * after ssh exits 0 and `onSuccess` (if any) finished; it rejects with
 * {@link LoginCancelledError} when `signal` aborts and with {@link LoginError}
 * for missing SSH data, spawn failures or a non-zero exit. No local credential
 * store is touched.
 */
export async function loginRemote(options: LoginRemoteOptions, callbacks: LoginCallbacks = {}): Promise<LoginResult> {
	const { remote, signal } = options;
	const invocation = buildLoginInvocation(options);
	if (isAborted(signal)) {
		throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
	}

	const spawn = options.spawn ?? defaultSpawn;
	let child: LoginChildProcess;
	try {
		child = spawn({
			cmd: [invocation.sshPath, ...invocation.args],
			stdin: options.stdin ?? "ignore",
			stdout: "pipe",
			stderr: "pipe",
		});
	} catch (error) {
		throw new LoginError(`cannot start ssh for remote "${remote.id}": ${errorMessage(error)}`, {
			cause: error,
		});
	}
	if (child.stdin !== undefined && child.stdin !== null) options.onStdinReady?.(child.stdin);

	let cancelled = false;
	let exited = false;
	let timedOut = false;
	let killTimer: ReturnType<typeof setTimeout> | undefined;
	let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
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
	};
	if (signal !== undefined) {
		signal.addEventListener("abort", onAbort, { once: true });
		// Close the race between the initial check and listener registration.
		if (isAborted(signal)) onAbort();
	}
	const timeoutMs = options.timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
	if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
		timeoutTimer = setTimeout(() => {
			if (cancelled || exited) return;
			timedOut = true;
			onAbort();
		}, timeoutMs);
		(timeoutTimer as { unref?: () => void }).unref?.();
	}

	try {
		const [exitCode] = await Promise.all([
			child.exited,
			forwardStream(child.stdout, callbacks.onStdout),
			forwardStream(child.stderr, callbacks.onStderr),
		]);
		exited = true;

		if (timedOut) {
			throw new LoginError(`login for remote "${remote.id}" timed out after ${timeoutMs} ms`);
		}
		if (cancelled || isAborted(signal)) {
			throw new LoginCancelledError(`login for remote "${remote.id}" was cancelled`);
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
		await callbacks.onSuccess?.(result);
		return result;
	} catch (error) {
		if (!exited && !cancelled) {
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
}
