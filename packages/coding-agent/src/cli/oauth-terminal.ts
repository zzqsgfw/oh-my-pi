/**
 * OAuth login primitives shared by `omp login`, `omp auth-broker login`, and
 * `omp-auth login`: a cancellable line prompt, a numbered provider picker, and
 * the OAuth flow itself over a pluggable {@link OAuthLoginPresentation}.
 *
 * Callers own ONE `readline.Interface` for the whole command and pass it to
 * every step: readline buffers whole input chunks, so a second interface on
 * piped stdin never sees lines the first one already consumed.
 */
import * as readline from "node:readline";
import {
	type AuthStorage,
	type OAuthLoginIdentity,
	type OAuthPrompt,
	type OAuthProviderId,
	type OAuthProviderInfo,
	PASTE_CODE_LOGIN_PROVIDERS,
} from "@oh-my-pi/pi-ai";
import { providerLoginNotice, providerManageUrl } from "@oh-my-pi/pi-catalog/compat/auth";
import { APP_NAME } from "@oh-my-pi/pi-utils";
import { connectedProviderName } from "../modes/view-model/chrome/format";
import { openPath } from "../utils/open";

/**
 * Interactive `readline` prompt that cleanly tears down on Ctrl-C / Escape so
 * cancelling a half-finished login flow doesn't leave the terminal in raw mode.
 *
 * Rejects with "Login cancelled" on Ctrl-C / Escape or when stdin closes
 * before an answer, or with the signal's reason when `signal` aborts.
 */
export function promptLine(rl: readline.Interface, question: string, signal?: AbortSignal): Promise<string> {
	const { promise, resolve, reject } = Promise.withResolvers<string>();
	const input = process.stdin as NodeJS.ReadStream;
	const supportsRawMode = input.isTTY && typeof input.setRawMode === "function";
	const wasRaw = supportsRawMode ? input.isRaw : false;
	let settled = false;

	const cleanup = () => {
		rl.off("SIGINT", onSigint);
		rl.off("close", cancel);
		signal?.removeEventListener("abort", onAbort);
		if (supportsRawMode) {
			input.off("keypress", onKeypress);
			input.setRawMode?.(wasRaw);
		}
	};

	const finish = (result: () => void) => {
		if (settled) return;
		settled = true;
		cleanup();
		result();
	};

	const cancel = () => {
		finish(() => reject(new Error("Login cancelled")));
	};

	const onSigint = () => {
		cancel();
	};

	const onAbort = () => {
		finish(() => reject(signal?.reason instanceof Error ? signal.reason : new Error("Login input cancelled")));
	};

	const onKeypress = (_str: string, key: readline.Key) => {
		if (key.name === "escape" || (key.ctrl && key.name === "c")) {
			cancel();
			rl.close();
		}
	};

	if (supportsRawMode) {
		readline.emitKeypressEvents(input, rl);
		input.setRawMode(true);
		input.on("keypress", onKeypress);
	}

	rl.once("SIGINT", onSigint);
	rl.once("close", cancel);
	try {
		if (signal?.aborted) {
			onAbort();
		} else if (signal) {
			signal.addEventListener("abort", onAbort, { once: true });
			rl.question(question, { signal }, answer => {
				finish(() => resolve(answer));
			});
		} else {
			rl.question(question, answer => {
				finish(() => resolve(answer));
			});
		}
	} catch {
		// `rl.question` throws ERR_USE_AFTER_CLOSE once piped stdin hit EOF.
		finish(() => reject(new Error("Login cancelled: stdin closed")));
	}
	return promise;
}

/**
 * Numbered stdin picker over `labels`; resolves with the chosen index.
 *
 * @throws when the answer is not a listed number, or the prompt is cancelled.
 */
export async function pickIndex(rl: readline.Interface, title: string, labels: readonly string[]): Promise<number> {
	process.stdout.write(`${title}\n\n`);
	for (let i = 0; i < labels.length; i++) {
		process.stdout.write(`  ${i + 1}. ${labels[i]}\n`);
	}
	process.stdout.write("\n");
	const choice = await promptLine(rl, `Enter number (1-${labels.length}): `);
	const index = Number.parseInt(choice, 10) - 1;
	if (Number.isNaN(index) || index < 0 || index >= labels.length) {
		throw new Error(`Invalid selection: ${choice}`);
	}
	return index;
}

/**
 * Numbered picker over OAuth providers; resolves with the chosen provider id.
 *
 * @throws when `providers` is empty or the selection is invalid/cancelled.
 */
export async function pickOAuthProvider(
	rl: readline.Interface,
	providers: readonly OAuthProviderInfo[],
): Promise<string> {
	if (providers.length === 0) {
		throw new Error("No OAuth providers registered");
	}
	const index = await pickIndex(
		rl,
		"Select a provider:",
		providers.map(p => p.name),
	);
	return providers[index].id;
}

/**
 * Host-side callbacks driving one OAuth flow. The CLI implements this with
 * readline; control clients exchange JSON lines over stdin/stdout.
 */
export interface OAuthLoginPresentation {
	/** Show the authorization URL (and optional launch shortcut/instructions). */
	auth(info: { url: string; launchUrl?: string; instructions?: string }): void;
	/** Report provider progress text. */
	progress(message: string): void;
	/** Ask a provider question; resolves with the user's answer. */
	prompt(prompt: OAuthPrompt): Promise<string>;
	/**
	 * Ask for a pasted code/redirect URL when the provider flow requests manual
	 * input; `signal` aborts the visible prompt. The terminal offers this only
	 * for paste-code providers, control hosts may offer it to every provider.
	 */
	manualCode?(signal?: AbortSignal): Promise<string>;
}

/** Options shared by every presentation-driven login. */
export interface OAuthLoginOptions {
	/** Also open the auth URL in the local default browser (best-effort). */
	openBrowser?: boolean;
	/** Cancels the provider flow (and any presentation prompt awaiting input). */
	signal?: AbortSignal;
}

/**
 * Run `provider`'s OAuth flow against `storage`, reporting the auth URL,
 * progress, and prompts to `presentation`. Resolves with the stored identity
 * (`undefined` when the flow stored nothing).
 *
 * `openBrowser` additionally opens the auth URL in the local default browser
 * (best-effort) — off for broker-host logins, which usually run headless.
 *
 * @throws when the provider flow fails or the user cancels a prompt.
 */
export async function runOAuthLoginWithPresentation(
	storage: AuthStorage,
	provider: OAuthProviderId,
	presentation: OAuthLoginPresentation,
	options: OAuthLoginOptions = {},
): Promise<OAuthLoginIdentity | undefined> {
	// An explicit `onManualCodeInput` is honored for ANY provider (the storage
	// escape hatch); the provider flow only calls it when it actually needs a
	// pasted code. The presentation owns the policy: the terminal offers it only
	// for paste-code providers (fixed non-loopback redirect, e.g. GitLab Duo
	// Agent's vscode:// URI) because an eager readline prompt adds noise to flows
	// that normally complete through HTTP, while control hosts offer it to every
	// provider so pasted-code flows stay marked as `manualCode`.
	const manualCode = presentation.manualCode?.bind(presentation);
	return storage.oauth.login(provider, {
		onAuth(info) {
			presentation.auth(info);
			if (options.openBrowser) openPath(info.url);
		},
		onProgress(message) {
			presentation.progress(message);
		},
		onPrompt(prompt) {
			return presentation.prompt(prompt);
		},
		...(manualCode ? { onManualCodeInput: manualCode } : undefined),
		...(options.signal ? { signal: options.signal } : undefined),
	});
}

/** The readline/stdout presentation behind {@link runTerminalOAuthLogin}. */
function terminalPresentation(rl: readline.Interface, options: { manualCode?: boolean } = {}): OAuthLoginPresentation {
	const ask = (msg: string, signal?: AbortSignal) => promptLine(rl, `${msg} `, signal);
	return {
		auth({ url, launchUrl, instructions }) {
			process.stdout.write("\nOpen this URL in your browser:\n");
			// Full URL first so the CLI works from any machine, including SSH
			// sessions where a `launchUrl` (loopback `/launch` on the OMP
			// host) would resolve against the caller's browser and fail.
			// Headless capture is unaffected: it reads the first URL line.
			process.stdout.write(`${url}\n`);
			if (launchUrl && launchUrl !== url) {
				// Local shortcut for the machine running OMP. Terminals or
				// screen-scrapers narrower than the full URL still get an
				// unbroken copy target here.
				process.stdout.write(`Local shortcut (this machine only): ${launchUrl}\n`);
			}
			if (instructions) process.stdout.write(`${instructions}\n`);
			process.stdout.write("\n");
		},
		progress(message) {
			process.stdout.write(`${message}\n`);
		},
		prompt(p) {
			return ask(`${p.message}${p.placeholder ? ` (${p.placeholder})` : ""}:`);
		},
		...(options.manualCode
			? {
					manualCode(signal?: AbortSignal) {
						return ask("Paste the address from your browser (or the code it shows):", signal);
					},
				}
			: undefined),
	};
}

/**
 * Run `provider`'s OAuth flow over the terminal: the auth URL and progress go
 * to stdout and prompts are read from `rl`. Resolves with the stored identity
 * (`undefined` when the flow stored nothing).
 *
 * @throws when the provider flow fails or the user cancels a prompt.
 */
export async function runTerminalOAuthLogin(
	rl: readline.Interface,
	storage: AuthStorage,
	provider: OAuthProviderId,
	options: { openBrowser?: boolean } = {},
): Promise<OAuthLoginIdentity | undefined> {
	return runOAuthLoginWithPresentation(
		storage,
		provider,
		terminalPresentation(rl, { manualCode: PASTE_CODE_LOGIN_PROVIDERS.has(provider) }),
		options,
	);
}

/** One line-delimited JSON frame written to a control client's stdout. */
type ControlFrame =
	| { v: 1; type: "progress"; message: string }
	| { v: 1; type: "auth"; url: string; launchUrl?: string; instructions?: string }
	| {
			v: 1;
			type: "prompt";
			id: string;
			message: string;
			placeholder?: string;
			secret?: boolean;
			risk?: boolean;
			manualCode?: boolean;
	  }
	| {
			v: 1;
			type: "result";
			identity: { email?: string; accountId?: string; orgName?: string; orgId?: string };
	  }
	| { v: 1; type: "error"; message: string };

interface PendingPrompt {
	resolve(value: string): void;
	reject(error: Error): void;
	cleanup(): void;
}

/** Options for {@link ControlPresentation}. */
export interface ControlPresentationOptions {
	/** Answer stream (`{"v":1,"type":"answer","id":"p1","value":"…"}` per line). Defaults to stdin. */
	input?: NodeJS.ReadableStream;
	/** Frame stream. Defaults to stdout; only JSON lines are ever written. */
	output?: NodeJS.WritableStream;
	/** Abort an unanswered prompt after this long. Unset waits indefinitely. */
	timeoutMs?: number;
	/** External cancellation, linked into {@link ControlPresentation.signal}. */
	signal?: AbortSignal;
}

/**
 * JSON-lines login presentation for a remote/control client (SSH, relay, RPC).
 *
 * stdout carries one JSON object per line and nothing else — no banners, no
 * prompts, no color. Answers arrive on stdin as `answer` frames keyed by the
 * prompt `id`. Closing stdin cancels the presentation: pending prompts reject
 * and {@link signal} aborts, so `runOAuthLoginWithPresentation` sees the
 * cancellation instead of hanging. Failures are reported through the owner's
 * `error` frame; malformed input is ignored with a stderr-only diagnostic.
 *
 * Paste-code providers ask for a pasted code through `manualCode`, which
 * surfaces as a `prompt` frame with `manualCode:true`. Call {@link dispose}
 * once the login settles to release stdin.
 */
export class ControlPresentation implements OAuthLoginPresentation {
	readonly #input: NodeJS.ReadableStream;
	readonly #output: NodeJS.WritableStream;
	readonly #timeoutMs: number | undefined;
	readonly #abort = new AbortController();
	readonly #pending = new Map<string, PendingPrompt>();
	#reader: readline.Interface | undefined;
	#counter = 0;
	#disposed = false;

	/** Cancellation for the provider flow; aborted by stdin EOF, dispose, or the caller's abort. */
	readonly signal: AbortSignal;

	constructor(options: ControlPresentationOptions = {}) {
		this.#input = options.input ?? process.stdin;
		this.#output = options.output ?? process.stdout;
		this.#timeoutMs = options.timeoutMs;
		this.signal = this.#abort.signal;
		this.signal.addEventListener("abort", () => this.#rejectAll(this.#abortError()), { once: true });
		const external = options.signal;
		if (external) {
			if (external.aborted) {
				this.#abort.abort(abortReason(external, "Login cancelled"));
			} else {
				external.addEventListener("abort", () => this.#abort.abort(abortReason(external, "Login cancelled")), {
					once: true,
				});
			}
		}
		if (!this.signal.aborted) this.#startInput();
	}

	auth(info: { url: string; launchUrl?: string; instructions?: string }): void {
		this.#emit({
			v: 1,
			type: "auth",
			url: info.url,
			...(info.launchUrl !== undefined ? { launchUrl: info.launchUrl } : {}),
			...(info.instructions !== undefined ? { instructions: info.instructions } : {}),
		});
	}

	progress(message: string): void {
		this.#emit({ v: 1, type: "progress", message });
	}

	prompt(request: OAuthPrompt): Promise<string> {
		return this.#ask({
			message: request.message,
			...(request.placeholder !== undefined ? { placeholder: request.placeholder } : {}),
			...(request.secret !== undefined ? { secret: request.secret } : {}),
			...(request.riskAcknowledgement !== undefined ? { risk: request.riskAcknowledgement } : {}),
		});
	}

	manualCode(signal?: AbortSignal): Promise<string> {
		return this.#ask(
			{ message: "Paste the address from your browser (or the code it shows):", manualCode: true },
			signal,
		);
	}

	/** Success frame carrying only the non-secret identity slices. */
	result(identity: OAuthLoginIdentity | undefined): void {
		const payload: { email?: string; accountId?: string; orgName?: string; orgId?: string } = {};
		if (identity?.email !== undefined) payload.email = identity.email;
		if (identity?.accountId !== undefined) payload.accountId = identity.accountId;
		if (identity?.orgName !== undefined) payload.orgName = identity.orgName;
		if (identity?.orgId !== undefined) payload.orgId = identity.orgId;
		this.#emit({ v: 1, type: "result", identity: payload });
	}

	/** Failure frame; the caller owns the process exit code. */
	error(cause: unknown): void {
		this.#emit({ v: 1, type: "error", message: cause instanceof Error ? cause.message : String(cause) });
	}

	/** Release stdin/listeners. Rejects any prompt still pending. */
	dispose(): void {
		if (this.#disposed) return;
		this.#disposed = true;
		this.#reader?.close();
		this.#reader = undefined;
		const error = new Error("Login presentation disposed");
		if (this.#pending.size > 0) this.#abort.abort(error);
		this.#rejectAll(error);
		this.#input.pause?.();
	}

	#startInput(): void {
		const reader = readline.createInterface({ input: this.#input, terminal: false, crlfDelay: Infinity });
		this.#reader = reader;
		reader.on("line", line => this.#onLine(line));
		reader.on("close", () => {
			if (!this.#disposed) this.#abort.abort(new Error("Login cancelled: stdin closed"));
		});
	}

	#onLine(line: string): void {
		const trimmed = line.trim();
		if (trimmed === "") return;
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			this.#diagnose("ignoring non-JSON stdin line");
			return;
		}
		if (typeof parsed !== "object" || parsed === null) {
			this.#diagnose("ignoring stdin frame that is not an object");
			return;
		}
		const frame = parsed as Record<string, unknown>;
		if (frame.v !== 1 || frame.type !== "answer" || typeof frame.id !== "string" || typeof frame.value !== "string") {
			this.#diagnose("ignoring malformed answer frame");
			return;
		}
		const pending = this.#pending.get(frame.id);
		if (!pending) {
			this.#diagnose(`ignoring answer for unknown prompt '${frame.id}'`);
			return;
		}
		this.#pending.delete(frame.id);
		pending.cleanup();
		pending.resolve(frame.value);
	}

	#ask(
		request: {
			message: string;
			placeholder?: string;
			secret?: boolean;
			risk?: boolean;
			manualCode?: boolean;
		},
		signal?: AbortSignal,
	): Promise<string> {
		if (this.signal.aborted) return Promise.reject(this.#abortError());
		if (signal?.aborted) return Promise.reject(abortReason(signal, "Login input cancelled"));
		const id = `p${++this.#counter}`;
		const { promise, resolve, reject } = Promise.withResolvers<string>();
		const abortSignal = signal;
		const onAbort = abortSignal
			? () => this.#rejectPrompt(id, abortReason(abortSignal, "Login input cancelled"))
			: undefined;
		let timer: Timer | undefined;
		this.#pending.set(id, {
			resolve,
			reject,
			cleanup: () => {
				if (timer !== undefined) clearTimeout(timer);
				if (abortSignal && onAbort) abortSignal.removeEventListener("abort", onAbort);
			},
		});
		if (this.#timeoutMs !== undefined) {
			timer = setTimeout(
				() => this.#rejectPrompt(id, new Error(`Timed out waiting for answer to ${id}`)),
				this.#timeoutMs,
			);
		}
		if (abortSignal && onAbort) abortSignal.addEventListener("abort", onAbort, { once: true });
		this.#emit({ v: 1, type: "prompt", id, ...request });
		return promise;
	}

	#rejectPrompt(id: string, error: Error): void {
		const pending = this.#pending.get(id);
		if (!pending) return;
		this.#pending.delete(id);
		pending.cleanup();
		pending.reject(error);
	}

	#rejectAll(error: Error): void {
		for (const id of this.#pending.keys()) this.#rejectPrompt(id, error);
	}

	#abortError(): Error {
		return abortReason(this.signal, "Login cancelled");
	}

	#emit(frame: ControlFrame): void {
		try {
			this.#output.write(`${JSON.stringify(frame)}\n`);
		} catch {
			// The client is gone; cancelling the login is the only useful response.
			this.#abort.abort(new Error("Control client disconnected"));
		}
	}

	#diagnose(message: string): void {
		// Human diagnostics must never reach stdout: control clients parse it.
		process.stderr.write(`control login: ${message}\n`);
	}
}

function abortReason(signal: AbortSignal | undefined, fallback: string): Error {
	return signal?.reason instanceof Error ? signal.reason : new Error(fallback);
}

/**
 * Human label for the account a login stored — `email (org)`, `email`, or
 * `org` — so a login landing on an unintended account/subscription is visible.
 * `undefined` for API-key logins and identity-less credentials.
 */
export function formatLoginIdentity(identity: OAuthLoginIdentity | undefined): string | undefined {
	if (identity?.type !== "oauth") return undefined;
	const base = identity.email ?? identity.accountId;
	const org = identity.orgName ?? identity.orgId;
	if (base) return org ? `${base} (${org})` : base;
	return org;
}

/**
 * Lines `/login` and `omp login` print under their success line: why the
 * provider is off when the sign-in did not grant its `required-scope`, else
 * its `login-notice`; then its `manage-url`. `loginCommand` is how the caller's
 * surface signs in again (`/login acme`).
 */
export function loginFollowUps(
	providerId: string,
	identity: OAuthLoginIdentity,
	loginCommand: string,
): { tone: "dim" | "warning"; text: string }[] {
	const lines: { tone: "dim" | "warning"; text: string }[] = [];
	const notice = providerLoginNotice(providerId);
	if (identity.accessOff) {
		lines.push({
			tone: "warning",
			text: `${connectedProviderName(providerId)} is off: the sign-in did not grant it. Run ${loginCommand} to turn it on.`,
		});
	} else if (notice) {
		// The terms a sign-in agrees to: shown once, so it must not read as boilerplate.
		lines.push({ tone: "warning", text: notice });
	}
	const manageUrl = providerManageUrl(providerId);
	if (manageUrl) lines.push({ tone: "dim", text: `Manage ${APP_NAME}'s access: ${manageUrl}` });
	return lines;
}
