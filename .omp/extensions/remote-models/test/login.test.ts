import { describe, expect, test } from "bun:test";
import { parseRemoteEntry, type RemoteEntry } from "../src/inventory";
import {
	buildLoginInvocation,
	loginRemote,
	LoginCancelledError,
	LoginError,
	type LoginAuthInfo,
	type LoginChildProcess,
	type LoginIdentity,
	type LoginKillSignal,
	type LoginPresentation,
	type LoginPromptInfo,
	type LoginResult,
	type LoginSpawn,
	type LoginSpawnSpec,
	type LoginStdin,
} from "../src/login";

const encoder = new TextEncoder();

/** A remote entry with the given ssh block, built through the real parser. */
function remote(ssh?: RemoteEntry["ssh"]): RemoteEntry {
	return parseRemoteEntry({
		id: "uk",
		provider: "uk",
		baseUrl: "https://relay.example",
		...(ssh === undefined ? {} : { ssh }),
	});
}

/** A remote entry carrying a v7 install manifest, built through the real parser. */
function remoteWithInstall(install: RemoteEntry["install"], ssh?: RemoteEntry["ssh"]): RemoteEntry {
	return parseRemoteEntry({
		id: "uk",
		provider: "uk",
		baseUrl: "https://relay.example",
		ssh: ssh ?? { host: "relay.example" },
		install,
	});
}

function streamOf(chunks: readonly (string | Uint8Array)[]): ReadableStream<Uint8Array> {
	return new ReadableStream<Uint8Array>({
		start(controller) {
			for (const chunk of chunks) {
				controller.enqueue(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
			}
			controller.close();
		},
	});
}

/** One control-protocol stdout line. */
function frame(event: Record<string, unknown>): string {
	return `${JSON.stringify({ v: 1, ...event })}\n`;
}

interface FakePlan {
	stdout?: readonly (string | Uint8Array)[];
	stderr?: readonly (string | Uint8Array)[];
	exitCode?: number;
	/** Resolve `exited` only after kill() is called. */
	exitOnKill?: boolean;
	/** Resolve `exited` after this many stdin writes (keeps prompts deterministic). */
	exitAfterWrites?: number;
	spawnError?: Error;
}

/** Spawn seam that records calls and never touches a real SSH server. */
function fakeSpawn(plan: FakePlan = {}) {
	const calls: LoginSpawnSpec[] = [];
	const kills: Array<LoginKillSignal | undefined> = [];
	const writes: string[] = [];
	let settled = false;
	let resolveExit!: (code: number) => void;
	const exited = new Promise<number>(resolve => {
		resolveExit = resolve;
	});
	const finish = (code: number): void => {
		if (settled) return;
		settled = true;
		resolveExit(code);
	};

	const spawn: LoginSpawn = spec => {
		calls.push(spec);
		if (plan.spawnError !== undefined) throw plan.spawnError;
		const stdin: LoginStdin | null =
			spec.stdin === "pipe"
				? {
						write(chunk: string) {
							writes.push(chunk);
							if (plan.exitAfterWrites !== undefined && writes.length >= plan.exitAfterWrites) {
								finish(plan.exitCode ?? 0);
							}
						},
					}
				: null;
		const child: LoginChildProcess = {
			stdout: streamOf(plan.stdout ?? []),
			stderr: streamOf(plan.stderr ?? []),
			exited,
			kill(signal) {
				kills.push(signal);
				if (plan.exitOnKill === true) finish(143);
			},
			stdin,
		};
		return child;
	};

	if (plan.spawnError === undefined && plan.exitOnKill !== true && plan.exitAfterWrites === undefined) {
		// Exit after the caller had a chance to register everything.
		queueMicrotask(() => finish(plan.exitCode ?? 0));
	}
	return { spawn, calls, kills, writes };
}

describe("buildLoginInvocation", () => {
	test("uses the ssh alias with explicit user and port, and never the stored host", () => {
		const invocation = buildLoginInvocation({
			remote: remote({ alias: "relay-uk", host: "unused.example", user: "deploy", port: 2200 }),
			provider: "openai-codex",
		});
		expect(invocation.sshPath).toBe("ssh");
		expect(invocation.target).toBe("deploy@relay-uk");
		expect(invocation.args).toEqual([
			"-o",
			"BatchMode=yes",
			"-o",
			"ConnectTimeout=15",
			"-p",
			"2200",
			"deploy@relay-uk",
			"omp auth-broker login openai-codex --control",
		]);
		expect(invocation.remoteCommand).toBe("omp auth-broker login openai-codex --control");
		expect(invocation.displayCommand).toBe(
			"ssh -o BatchMode=yes -o ConnectTimeout=15 -p 2200 deploy@relay-uk 'omp auth-broker login openai-codex --control'",
		);
	});

	test("falls back to host and honours configurable local and remote executables", () => {
		const invocation = buildLoginInvocation({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			remoteOmpPath: "/opt/omp/bin/omp",
			sshPath: "/usr/bin/ssh",
		});
		expect(invocation.args).toEqual([
			"-o",
			"BatchMode=yes",
			"-o",
			"ConnectTimeout=15",
			"relay.example",
			"/opt/omp/bin/omp auth-broker login openai-codex --control",
		]);
		expect(invocation.displayCommand).toBe(
			"/usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=15 relay.example '/opt/omp/bin/omp auth-broker login openai-codex --control'",
		);
	});

	test("quotes a remote OMP path that needs shell quoting", () => {
		const invocation = buildLoginInvocation({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			remoteOmpPath: "/opt/omp nightly/omp",
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp' auth-broker login openai-codex --control");
		expect(invocation.args.at(-1)).toBe("'/opt/omp nightly/omp' auth-broker login openai-codex --control");
	});

	test("uses install.login.command from the inventory cache and ends with --control", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({
				schema: 1,
				login: { command: ["/usr/local/bin/omp-relay", "login"] },
				service: { user: "root", home: "/var/lib/omp-relay" },
			}),
			provider: "openai-codex",
		});
		expect(invocation.remoteCommand).toBe("/usr/local/bin/omp-relay login openai-codex --control");
		expect(invocation.args.at(-1)).toBe("/usr/local/bin/omp-relay login openai-codex --control");
		expect(invocation.displayCommand).toBe(
			"ssh -o BatchMode=yes -o ConnectTimeout=15 relay.example '/usr/local/bin/omp-relay login openai-codex --control'",
		);
	});

	test("a custom service home does not change the login command", () => {
		const custom = buildLoginInvocation({
			remote: remoteWithInstall({
				login: { command: ["/usr/local/bin/omp-relay", "login"] },
				service: { user: "relay", home: "/srv/omp-custom" },
			}),
			provider: "openai-codex",
		});
		const defaults = buildLoginInvocation({
			remote: remoteWithInstall({ login: { command: ["/usr/local/bin/omp-relay", "login"] } }),
			provider: "openai-codex",
		});
		expect(custom.remoteCommand).toBe("/usr/local/bin/omp-relay login openai-codex --control");
		expect(custom.remoteCommand).toBe(defaults.remoteCommand);
	});

	test("quotes install.login.command words that need shell quoting", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({ login: { command: ["/opt/omp nightly/omp-relay", "login"] } }),
			provider: "openai-codex",
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp-relay' login openai-codex --control");
	});

	test("an explicit remoteLoginCommand wins over the inventory install command", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({ login: { command: ["/usr/local/bin/omp-relay", "login"] } }),
			provider: "openai-codex",
			remoteLoginCommand: ["/opt/omp nightly/omp-relay", "login"],
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp-relay' login openai-codex --control");
	});

	test("keeps the legacy auth-broker fallback when no install block exists", () => {
		const invocation = buildLoginInvocation({ remote: remote({ host: "relay.example" }), provider: "openai-codex" });
		expect(invocation.remoteCommand).toBe("omp auth-broker login openai-codex --control");
	});

	test("rejects an invalid install.login.command even if inventory validation was bypassed", () => {
		const base = {
			id: "uk",
			provider: "uk",
			baseUrl: "https://relay.example",
			bridge: { enabled: true },
			ssh: { host: "relay.example" },
		};
		const commands: readonly unknown[][] = [[], [""], ["omp", "log\nin"], ["omp", 7]];
		for (const command of commands) {
			const unsafe = { ...base, install: { login: { command } } } as unknown as RemoteEntry;
			expect(() => buildLoginInvocation({ remote: unsafe, provider: "openai-codex" })).toThrow(
				/install\.login\.command/,
			);
		}
		expect(() =>
			buildLoginInvocation({
				remote: remote({ host: "relay.example" }),
				provider: "openai-codex",
				remoteLoginCommand: [],
			}),
		).toThrow(/remoteLoginCommand/);
	});

	test("rejects missing ssh data with a clear error", () => {
		expect(() => buildLoginInvocation({ remote: remote(), provider: "openai-codex" })).toThrow(/no ssh information/);
	});

	test("rejects provider ids that could break the remote command", () => {
		for (const provider of ["", "-oProxyCommand=evil", "openai codex", "openai;reboot", "openai/codex"]) {
			expect(() => buildLoginInvocation({ remote: remote({ host: "relay.example" }), provider })).toThrow(
				/provider/,
			);
		}
	});
});

describe("loginRemote control protocol", () => {
	test("runs ssh with --control and renders progress/auth/result identity", async () => {
		const identity: LoginIdentity = { email: "a@example.com", accountId: "acct-1", orgName: "Org", orgId: "org-1" };
		const fake = fakeSpawn({
			stdout: [
				frame({ type: "progress", message: "Preparing login" }),
				frame({
					type: "auth",
					url: "https://login.example/device",
					launchUrl: "http://127.0.0.1:1455/auth",
					instructions: "Approve the sign-in",
				}),
				// No trailing newline: EOF flush must still process it.
				JSON.stringify({ v: 1, type: "result", identity }),
			],
			exitCode: 0,
		});
		const progress: string[] = [];
		const auth: LoginAuthInfo[] = [];
		const successes: LoginResult[] = [];
		let refreshed = false;
		const presentation: LoginPresentation = {
			progress: message => progress.push(message),
			auth: info => auth.push(info),
		};

		const result = await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn },
			{
				presentation,
				onSuccess: async value => {
					await Promise.resolve();
					refreshed = true;
					successes.push(value);
				},
			},
		);

		expect(fake.calls).toHaveLength(1);
		expect(fake.calls[0]).toEqual({
			cmd: [
				"ssh",
				"-o",
				"BatchMode=yes",
				"-o",
				"ConnectTimeout=15",
				"relay.example",
				"omp auth-broker login openai-codex --control",
			],
			stdin: "pipe",
			stdout: "pipe",
			stderr: "pipe",
		});
		expect(progress).toEqual(["Preparing login"]);
		expect(auth).toEqual([
			{
				url: "https://login.example/device",
				launchUrl: "http://127.0.0.1:1455/auth",
				instructions: "Approve the sign-in",
			},
		]);
		expect(result).toMatchObject({ remoteId: "uk", provider: "openai-codex", exitCode: 0, identity });
		expect(refreshed).toBe(true);
		expect(successes).toEqual([result]);
	});

	test("answers a prompt by id with one JSON line and maps secret/risk/placeholder", async () => {
		const fake = fakeSpawn({
			stdout: [
				frame({
					type: "prompt",
					id: "p1",
					message: "Sign in with this account?",
					placeholder: "yes",
					risk: true,
					secret: true,
				}),
				frame({
					type: "prompt",
					id: "p2",
					message: "API key",
					manualCode: false,
				}),
				frame({ type: "result", identity: {} }),
			],
			exitAfterWrites: 2,
		});
		const prompts: LoginPromptInfo[] = [];
		const answers = ["yes", "sk-test"];
		const presentation: LoginPresentation = {
			prompt: async prompt => {
				prompts.push(prompt);
				return answers.shift();
			},
		};

		const result = await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{ presentation },
		);

		expect(prompts).toEqual([
			{ message: "Sign in with this account?", placeholder: "yes", riskAcknowledgement: true, secret: true },
			{ message: "API key" },
		]);
		expect(fake.writes).toEqual([
			'{"v":1,"type":"answer","id":"p1","value":"yes"}\n',
			'{"v":1,"type":"answer","id":"p2","value":"sk-test"}\n',
		]);
		expect(result.identity).toEqual({});
	});

	test("routes manualCode prompts to the sheet's paste-code input", async () => {
		const fake = fakeSpawn({
			stdout: [
				frame({ type: "prompt", id: "code", message: "Paste code", manualCode: true }),
				frame({ type: "result", identity: {} }),
			],
			exitAfterWrites: 1,
		});
		const calls: string[] = [];
		const presentation: LoginPresentation = {
			prompt: async () => {
				calls.push("prompt");
				return "wrong";
			},
			manualCode: async signal => {
				calls.push(signal === undefined ? "manualCode(no-signal)" : "manualCode(signal)");
				return "http://localhost:1455/auth/callback?code=1";
			},
		};
		const controller = new AbortController();
		await loginRemote(
			{
				remote: remote({ host: "relay.example" }),
				provider: "google",
				spawn: fake.spawn,
				signal: controller.signal,
			},
			{ presentation },
		);
		expect(calls).toEqual(["manualCode(signal)"]);
		expect(fake.writes).toEqual([
			'{"v":1,"type":"answer","id":"code","value":"http://localhost:1455/auth/callback?code=1"}\n',
		]);
	});

	test("forwards stderr as diagnostics, never as a prompt", async () => {
		const fake = fakeSpawn({
			stdout: [frame({ type: "result", identity: { email: "a@example.com" } })],
			stderr: ["Warning: Permanently added 'relay.example'\n", "Paste your Gemini API key:\n"],
			exitCode: 0,
		});
		const progress: string[] = [];
		let prompted = false;
		const presentation: LoginPresentation = {
			progress: message => progress.push(message),
			prompt: async () => {
				prompted = true;
				return "leak";
			},
		};
		await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{ presentation },
		);
		expect(prompted).toBe(false);
		expect(progress).toEqual([
			"stderr: Warning: Permanently added 'relay.example'",
			"stderr: Paste your Gemini API key:",
		]);
		expect(fake.writes).toEqual([]);
	});

	test("ignores human text on stdout instead of parsing it as a prompt", async () => {
		const fake = fakeSpawn({
			stdout: [
				"Paste your Gemini API key (AIza...):\n",
				"https://login.example/device\n",
				frame({ type: "result", identity: {} }),
			],
			exitCode: 0,
		});
		let prompted = false;
		const result = await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{
				presentation: {
					prompt: async () => {
						prompted = true;
						return "human-text";
					},
				},
			},
		);
		expect(prompted).toBe(false);
		expect(fake.writes).toEqual([]);
		expect(result.identity).toEqual({});
	});

	test("rejects with the remote error event message", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "error", message: "unsupported provider" })], exitCode: 0 });
		const promise = loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "bogus",
			spawn: fake.spawn,
		});
		await expect(promise).rejects.toBeInstanceOf(LoginError);
		await expect(promise).rejects.toThrow("unsupported provider");
	});

	test("rejects a non-zero exit without a result and names the code", async () => {
		const fake = fakeSpawn({ stderr: ["omp-relay: no such provider\n"], exitCode: 3 });
		const promise = loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			spawn: fake.spawn,
		});
		await expect(promise).rejects.toThrow(/ssh exited with code 3 for remote "uk"/);
	});

	test("rejects a clean exit that never sent a result (EOF)", async () => {
		const fake = fakeSpawn({ stdout: ["not json at all\n"], exitCode: 0 });
		const promise = loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			spawn: fake.spawn,
		});
		await expect(promise).rejects.toThrow(/ended without a control result/);
		await expect(promise).rejects.toThrow(/not json at all/);
	});

	test("rejects duplicate prompt ids without writing a second answer", async () => {
		const fake = fakeSpawn({
			stdout: [
				frame({ type: "prompt", id: "p1", message: "first" }),
				frame({ type: "prompt", id: "p1", message: "again" }),
			],
			exitOnKill: true,
		});
		const promise = loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{ presentation: { prompt: async () => "once" } },
		);
		await expect(promise).rejects.toThrow(/duplicate prompt id/);
		expect(fake.writes).toEqual(['{"v":1,"type":"answer","id":"p1","value":"once"}\n']);
	});

	test("fails clearly when a prompt arrives without a presentation", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "prompt", id: "p1", message: "API key" })], exitOnKill: true });
		const promise = loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "google",
			spawn: fake.spawn,
		});
		await expect(promise).rejects.toThrow(/no local login presentation/);
	});

	test("cancels the login when the local prompt is dismissed", async () => {
		const fake = fakeSpawn({
			stdout: [frame({ type: "prompt", id: "p1", message: "API key" })],
			exitOnKill: true,
		});
		const promise = loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{ presentation: { prompt: async () => undefined } },
		);
		await expect(promise).rejects.toBeInstanceOf(LoginCancelledError);
		expect(fake.kills).toEqual(["SIGTERM"]);
		expect(fake.writes).toEqual([]);
	});

	test("aborting while a prompt is open kills ssh and rejects as cancelled", async () => {
		const fake = fakeSpawn({
			stdout: [frame({ type: "prompt", id: "p1", message: "API key" })],
			exitOnKill: true,
		});
		const controller = new AbortController();
		let promptStarted!: () => void;
		const started = new Promise<void>(resolve => {
			promptStarted = resolve;
		});
		const promise = loginRemote(
			{
				remote: remote({ host: "relay.example" }),
				provider: "google",
				spawn: fake.spawn,
				signal: controller.signal,
			},
			{
				presentation: {
					prompt: () => {
						promptStarted();
						return new Promise<string>(() => {});
					},
				},
			},
		);
		await started;
		controller.abort();
		await expect(promise).rejects.toBeInstanceOf(LoginCancelledError);
		expect(fake.kills).toEqual(["SIGTERM"]);
		expect(fake.writes).toEqual([]);
	});

	test("stops waiting when ssh exits while a prompt is open", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "prompt", id: "p1", message: "API key" })], exitCode: 9 });
		const promise = loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "google", spawn: fake.spawn },
			{ presentation: { prompt: () => new Promise<string>(() => {}) } },
		);
		await expect(promise).rejects.toThrow(/ssh exited while waiting for the answer/);
		expect(fake.writes).toEqual([]);
	});

	test("rejects without spawning when the signal is already aborted", async () => {
		const fake = fakeSpawn();
		const controller = new AbortController();
		controller.abort();
		await expect(
			loginRemote(
				{
					remote: remote({ host: "relay.example" }),
					provider: "openai-codex",
					spawn: fake.spawn,
					signal: controller.signal,
				},
				{},
			),
		).rejects.toBeInstanceOf(LoginCancelledError);
		expect(fake.calls).toHaveLength(0);
	});

	test("times out, kills the ssh child and skips the refresh callback", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "progress", message: "waiting..." })], exitOnKill: true });
		const successes: LoginResult[] = [];
		const promise = loginRemote(
			{
				remote: remote({ host: "relay.example" }),
				provider: "openai-codex",
				spawn: fake.spawn,
				timeoutMs: 20,
			},
			{ onSuccess: value => void successes.push(value) },
		);

		await expect(promise).rejects.toBeInstanceOf(LoginError);
		await expect(promise).rejects.toThrow(/timed out after 20 ms/);
		expect(fake.kills).toEqual(["SIGTERM"]);
		expect(successes).toHaveLength(0);
	});

	test("decodes multi-byte progress split across chunks", async () => {
		const bytes = encoder.encode(frame({ type: "progress", message: "设备码" }));
		const fake = fakeSpawn({
			stdout: [bytes.slice(0, 5), bytes.slice(5), frame({ type: "result", identity: {} })],
			exitCode: 0,
		});
		const progress: string[] = [];
		await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn },
			{ presentation: { progress: message => progress.push(message) } },
		);
		expect(progress).toEqual(["设备码"]);
	});

	test("exposes a writable stdin for diagnostics via onStdinReady", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "result", identity: {} })], exitCode: 0 });
		let writer: LoginStdin | undefined;
		await loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			spawn: fake.spawn,
			onStdinReady: stdin => {
				writer = stdin;
			},
		});
		expect(fake.calls[0]?.stdin).toBe("pipe");
		writer!.write("ignored\n");
		expect(fake.writes).toEqual(["ignored\n"]);
	});

	test("honours an explicit stdin mode without inheriting anything else", async () => {
		const fake = fakeSpawn({ stdout: [frame({ type: "result", identity: {} })], exitCode: 0 });
		await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn, stdin: "inherit" },
			{ presentation: {} },
		);
		expect(fake.calls[0]?.stdin).toBe("inherit");
	});

	test("rejects a remote without ssh data before spawning", async () => {
		const fake = fakeSpawn();
		await expect(loginRemote({ remote: remote(), provider: "openai-codex", spawn: fake.spawn })).rejects.toThrow(
			/no ssh information/,
		);
		expect(fake.calls).toHaveLength(0);
	});

	test("rejects unsafe ssh fields even if inventory validation was bypassed", async () => {
		const fake = fakeSpawn();
		const unsafe = {
			id: "uk",
			provider: "uk",
			baseUrl: "https://relay.example",
			bridge: { enabled: true },
			ssh: { host: "-oProxyCommand=evil" },
		} as unknown as RemoteEntry;
		await expect(loginRemote({ remote: unsafe, provider: "openai-codex", spawn: fake.spawn })).rejects.toThrow(
			/must not start with "-"/,
		);
		expect(fake.calls).toHaveLength(0);
	});

	test("wraps spawn failures in a LoginError naming the remote", async () => {
		const fake = fakeSpawn({ spawnError: new Error("ENOENT: ssh not found") });
		await expect(
			loginRemote({ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn }),
		).rejects.toThrow(/cannot start ssh for remote "uk": ENOENT: ssh not found/);
	});

	test("rejects an unusable provider before spawning", async () => {
		const fake = fakeSpawn();
		await expect(
			loginRemote({ remote: remote({ host: "relay.example" }), provider: "--help", spawn: fake.spawn }),
		).rejects.toThrow(/invalid provider id/);
		expect(fake.calls).toHaveLength(0);
	});
});
