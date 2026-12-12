import { describe, expect, test } from "bun:test";
import { parseRemoteEntry, type RemoteEntry } from "../src/inventory";
import {
	buildLoginInvocation,
	loginRemote,
	LoginCancelledError,
	LoginError,
	type LoginChildProcess,
	type LoginKillSignal,
	type LoginResult,
	type LoginSpawn,
	type LoginSpawnSpec,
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

interface FakePlan {
	stdout?: readonly (string | Uint8Array)[];
	stderr?: readonly (string | Uint8Array)[];
	exitCode?: number;
	/** Resolve `exited` only after kill() is called. */
	exitOnKill?: boolean;
	spawnError?: Error;
}

/** Spawn seam that records calls and never touches a real SSH server. */
function fakeSpawn(plan: FakePlan = {}) {
	const calls: LoginSpawnSpec[] = [];
	const kills: Array<LoginKillSignal | undefined> = [];
	let resolveExit!: (code: number) => void;
	const exited = new Promise<number>(resolve => {
		resolveExit = resolve;
	});

	const spawn: LoginSpawn = spec => {
		calls.push(spec);
		if (plan.spawnError !== undefined) throw plan.spawnError;
		const child: LoginChildProcess = {
			stdout: streamOf(plan.stdout ?? []),
			stderr: streamOf(plan.stderr ?? []),
			exited,
			kill(signal) {
				kills.push(signal);
				if (plan.exitOnKill === true) resolveExit(143);
			},
		};
		return child;
	};

	if (plan.spawnError === undefined && plan.exitOnKill !== true) {
		// Exit after the caller had a chance to register everything.
		queueMicrotask(() => resolveExit(plan.exitCode ?? 0));
	}
	return { spawn, calls, kills };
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
			"omp auth-broker login openai-codex",
		]);
		expect(invocation.remoteCommand).toBe("omp auth-broker login openai-codex");
		expect(invocation.displayCommand).toBe(
			"ssh -o BatchMode=yes -o ConnectTimeout=15 -p 2200 deploy@relay-uk 'omp auth-broker login openai-codex'",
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
			"/opt/omp/bin/omp auth-broker login openai-codex",
		]);
		expect(invocation.displayCommand).toBe(
			"/usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=15 relay.example '/opt/omp/bin/omp auth-broker login openai-codex'",
		);
	});

	test("quotes a remote OMP path that needs shell quoting", () => {
		const invocation = buildLoginInvocation({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			remoteOmpPath: "/opt/omp nightly/omp",
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp' auth-broker login openai-codex");
		expect(invocation.args.at(-1)).toBe("'/opt/omp nightly/omp' auth-broker login openai-codex");
	});

	test("uses install.login.command from the inventory cache and appends the provider", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({
				schema: 1,
				login: { command: ["/usr/local/bin/omp-relay", "login"] },
				service: { user: "root", home: "/var/lib/omp-relay" },
			}),
			provider: "openai-codex",
		});
		expect(invocation.remoteCommand).toBe("/usr/local/bin/omp-relay login openai-codex");
		expect(invocation.args.at(-1)).toBe("/usr/local/bin/omp-relay login openai-codex");
		expect(invocation.displayCommand).toBe(
			"ssh -o BatchMode=yes -o ConnectTimeout=15 relay.example '/usr/local/bin/omp-relay login openai-codex'",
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
		expect(custom.remoteCommand).toBe("/usr/local/bin/omp-relay login openai-codex");
		expect(custom.remoteCommand).toBe(defaults.remoteCommand);
	});

	test("quotes install.login.command words that need shell quoting", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({ login: { command: ["/opt/omp nightly/omp-relay", "login"] } }),
			provider: "openai-codex",
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp-relay' login openai-codex");
	});

	test("an explicit remoteLoginCommand wins over the inventory install command", () => {
		const invocation = buildLoginInvocation({
			remote: remoteWithInstall({ login: { command: ["/usr/local/bin/omp-relay", "login"] } }),
			provider: "openai-codex",
			remoteLoginCommand: ["/opt/omp nightly/omp-relay", "login"],
		});
		expect(invocation.remoteCommand).toBe("'/opt/omp nightly/omp-relay' login openai-codex");
	});

	test("keeps the legacy auth-broker fallback when no install block exists", () => {
		const invocation = buildLoginInvocation({ remote: remote({ host: "relay.example" }), provider: "openai-codex" });
		expect(invocation.remoteCommand).toBe("omp auth-broker login openai-codex");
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

describe("loginRemote", () => {
	test("runs the system ssh command and streams stdout/stderr to the callbacks", async () => {
		const fake = fakeSpawn({
			stdout: ["Open https://login.example/device\n", "enter code ABCD-1234\n"],
			stderr: ["waiting for approval\n"],
			exitCode: 0,
		});
		const stdout: string[] = [];
		const stderr: string[] = [];
		const successes: LoginResult[] = [];
		let refreshed = false;

		const result = await loginRemote(
			{
				remote: remote({ host: "relay.example" }),
				provider: "openai-codex",
				spawn: fake.spawn,
			},
			{
				onStdout: chunk => stdout.push(chunk),
				onStderr: chunk => stderr.push(chunk),
				onSuccess: async value => {
					// Awaited by loginRemote: the flag must be set before it resolves.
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
				"omp auth-broker login openai-codex",
			],
			stdin: "ignore",
			stdout: "pipe",
			stderr: "pipe",
		});
		// No env, token or local OAuth material rides along in the spawn spec.
		expect(Object.keys(fake.calls[0]).sort()).toEqual(["cmd", "stderr", "stdin", "stdout"]);
		expect(stdout.join("")).toBe("Open https://login.example/device\nenter code ABCD-1234\n");
		expect(stderr.join("")).toBe("waiting for approval\n");
		expect(refreshed).toBe(true);
		expect(successes).toEqual([result]);
		expect(result).toMatchObject({ remoteId: "uk", provider: "openai-codex", exitCode: 0 });
	});

	test("forwards output while ssh is still running", async () => {
		let resolveExit!: (code: number) => void;
		const exited = new Promise<number>(resolve => {
			resolveExit = resolve;
		});
		const spawn: LoginSpawn = () => ({
			stdout: streamOf(["device code: LIVE-1\n"]),
			stderr: null,
			exited,
			kill: () => {},
		});
		const chunks: string[] = [];
		const promise = loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn },
			{ onStdout: chunk => chunks.push(chunk) },
		);

		await new Promise(resolve => setTimeout(resolve, 0));
		// The process has not exited yet, but the user already has the code.
		expect(chunks.join("")).toBe("device code: LIVE-1\n");

		resolveExit(0);
		await expect(promise).resolves.toMatchObject({ exitCode: 0 });
	});

	test("decodes multi-byte output split across chunks", async () => {
		const bytes = encoder.encode("设备码");
		const fake = fakeSpawn({ stdout: [bytes.slice(0, 2), bytes.slice(2)], exitCode: 0 });
		const chunks: string[] = [];
		await loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn },
			{ onStdout: chunk => chunks.push(chunk) },
		);
		expect(chunks.join("")).toBe("设备码");
	});

	test("exposes a writable stdin for relay prompts", async () => {
		const writes: string[] = [];
		const exited = new Promise<number>(resolve => queueMicrotask(() => resolve(0)));
		const spawn: LoginSpawn = spec => {
			expect(spec.stdin).toBe("pipe");
			return {
				stdout: streamOf([]),
				stderr: streamOf([]),
				exited,
				kill: () => {},
				stdin: { write: chunk => writes.push(chunk) },
			};
		};
		let writer: { write(chunk: string): void } | undefined;
		await loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			spawn,
			stdin: "pipe",
			onStdinReady: stdin => {
				writer = stdin;
			},
		});
		writer!.write("secret\n");
		expect(writes).toEqual(["secret\n"]);
	});

	test("honours the stdin option without inheriting anything else", async () => {
		const fake = fakeSpawn({ exitCode: 0 });
		await loginRemote({
			remote: remote({ host: "relay.example" }),
			provider: "openai-codex",
			spawn: fake.spawn,
			stdin: "inherit",
		});
		expect(fake.calls[0]?.stdin).toBe("inherit");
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

	test("kills ssh, rejects with a cancellation and skips the refresh callback", async () => {
		const fake = fakeSpawn({ stdout: ["waiting...\n"], exitOnKill: true });
		const controller = new AbortController();
		const successes: LoginResult[] = [];
		const promise = loginRemote(
			{
				remote: remote({ host: "relay.example" }),
				provider: "openai-codex",
				spawn: fake.spawn,
				signal: controller.signal,
			},
			{ onSuccess: value => void successes.push(value) },
		);

		controller.abort();

		await expect(promise).rejects.toBeInstanceOf(LoginCancelledError);
		await expect(promise).rejects.toThrow(/cancelled/);
		expect(fake.kills).toEqual(["SIGTERM"]);
		expect(successes).toHaveLength(0);
	});

	test("times out, kills the ssh child and skips the refresh callback", async () => {
		const fake = fakeSpawn({ stdout: ["waiting...\n"], exitOnKill: true });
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

	test("forwards stderr and fails on a non-zero exit without refreshing", async () => {
		const fake = fakeSpawn({ stderr: ["auth-broker: unknown provider\n"], exitCode: 3 });
		const stderr: string[] = [];
		let success = false;
		const promise = loginRemote(
			{ remote: remote({ host: "relay.example" }), provider: "openai-codex", spawn: fake.spawn },
			{ onStderr: chunk => stderr.push(chunk), onSuccess: () => void (success = true) },
		);
		await expect(promise).rejects.toBeInstanceOf(LoginError);
		await expect(promise).rejects.toThrow(/ssh exited with code 3 for remote "uk"/);
		expect(stderr.join("")).toBe("auth-broker: unknown provider\n");
		expect(success).toBe(false);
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
