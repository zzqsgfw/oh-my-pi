import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionCommandContext, ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import remoteModelsExtension, { type ConnectRemoteFn, type LoginRemoteFn } from "../index";
import { ConnectError, type ConnectCallbacks, type ConnectOptions, type ConnectProgress, type ConnectResult } from "../src/connect";
import { writeRemoteEntryAtomic, type RemoteEntry } from "../src/inventory";
import { LoginError, buildLoginInvocation, type LoginRemoteOptions, type LoginResult } from "../src/login";

// ---------------------------------------------------------------------------
// Harness: fake pi host and command context (no ssh, network or real home)
// ---------------------------------------------------------------------------

type CommandHandler = (args: string, ctx: ExtensionCommandContext) => Promise<void> | void;

interface Capture {
	registered: string[];
	unregistered: string[];
	providers: Map<string, ProviderConfig>;
	messages: Array<{ message: Record<string, unknown>; options?: Record<string, unknown> }>;
	notifications: Array<{ text: string; type?: string }>;
	statuses: Array<[string, string | undefined]>;
	widgets: Array<[string, unknown, Record<string, unknown> | undefined]>;
	terminalInputs: Array<(data: string) => unknown>;
	selects: Array<{ title: string; options: Array<{ label: string; description?: string }> }>;
	inputs: Array<{ title: string; placeholder?: string }>;
	oauthLogins: Array<{
		provider: { id: string; name: string };
		options?: { openBrowser?: boolean };
	}>;
	oauthAuths: Array<{ url: string; launchUrl?: string; instructions?: string }>;
	oauthProgress: string[];
	registryRefreshes: string[];
	commands: Map<string, CommandHandler>;
	events: Map<string, (...args: unknown[]) => unknown>;
}

function makeCapture(): Capture {
	return {
		registered: [],
		unregistered: [],
		providers: new Map(),
		messages: [],
		notifications: [],
		statuses: [],
		widgets: [],
		terminalInputs: [],
		selects: [],
		inputs: [],
		oauthLogins: [],
		oauthAuths: [],
		oauthProgress: [],
		registryRefreshes: [],
		commands: new Map(),
		events: new Map(),
	};
}

function fakePi(capture: Capture): ExtensionAPI {
	return {
		registerProvider: (name: string, config: ProviderConfig) => {
			capture.registered.push(name);
			capture.providers.set(name, config);
		},
		unregisterProvider: (name: string) => {
			capture.unregistered.push(name);
			capture.providers.delete(name);
		},
		registerCommand: (name: string, definition: { handler: CommandHandler }) => {
			capture.commands.set(name, definition.handler);
		},
		on: (event: string, handler: (...args: unknown[]) => unknown) => {
			capture.events.set(event, handler);
		},
		sendMessage: (message: unknown, options?: unknown) => {
			capture.messages.push({
				message: message as Record<string, unknown>,
				options: options as Record<string, unknown> | undefined,
			});
		},
		logger: { info: () => {}, error: () => {} },
	} as unknown as ExtensionAPI;
}

function fakeContext(capture: Capture, hasUI: boolean, withLoginSheet = true): ExtensionCommandContext {
	return {
		hasUI,
		modelRegistry: {
			refreshProvider: async (provider: string, strategy: string) => {
				capture.registryRefreshes.push(`${strategy}:${provider}`);
			},
			refreshRuntimeProviders: async (strategy: string) => {
				capture.registryRefreshes.push(strategy);
			},
		},
		...(hasUI
			? {
					ui: {
						notify: (text: string, type?: string) => capture.notifications.push({ text, type }),
						setStatus: (key: string, text: string | undefined) => capture.statuses.push([key, text]),
						setWidget: (key: string, content: unknown, options?: Record<string, unknown>) =>
							capture.widgets.push([key, content, options]),
						onTerminalInput: (handler: (data: string) => unknown) => {
							capture.terminalInputs.push(handler);
							return () => {
								const index = capture.terminalInputs.indexOf(handler);
								if (index >= 0) capture.terminalInputs.splice(index, 1);
							};
						},
						select: async (
							title: string,
							options: Array<{ label: string; description?: string }>,
						): Promise<string | undefined> => {
							capture.selects.push({ title, options });
							return options[0]?.label;
						},
						input: async (title: string, placeholder?: string): Promise<string | undefined> => {
							capture.inputs.push({ title, placeholder });
							return "test-key";
						},
						...(withLoginSheet
							? {
									oauthLogin: async (
										provider: { id: string; name: string },
										run: (
											presentation: {
												auth: (info: { url: string; launchUrl?: string; instructions?: string }) => void;
												progress: (message: string) => void;
												prompt: (prompt: {
													message: string;
													placeholder?: string;
													secret?: boolean;
												}) => Promise<string>;
												manualCode: (signal?: AbortSignal) => Promise<string>;
											},
											signal: AbortSignal,
										) => Promise<void>,
										options?: { openBrowser?: boolean },
									): Promise<boolean> => {
										capture.oauthLogins.push({ provider, options });
										const controller = new AbortController();
										try {
											await run(
												{
													auth: info => capture.oauthAuths.push(info),
													progress: message => capture.oauthProgress.push(message),
													prompt: async prompt => {
														capture.inputs.push({
															title: prompt.message,
															placeholder: prompt.placeholder,
														});
														return "test-key";
													},
													manualCode: async () => "manual-code",
												},
												controller.signal,
											);
											return true;
										} catch {
											return false;
										}
									},
								}
							: {}),
					},
				}
			: {}),
	} as unknown as ExtensionCommandContext;
}

function transcript(capture: Capture): string {
	return capture.messages.map(entry => String(entry.message.content ?? "")).join("\n");
}

function lastMessage(capture: Capture): string {
	const last = capture.messages.at(-1);
	return last === undefined ? "" : String(last.message.content ?? "");
}

function mockModels(ids: readonly string[] = ["demo-model"]): string[] {
	const calls: string[] = [];
	globalThis.fetch = (async (input: string | URL | Request) => {
		calls.push(String(input));
		return Response.json({ models: ids.map(id => ({ id })) });
	}) as unknown as typeof fetch;
	return calls;
}

const homes: string[] = [];
const originalEnv = {
	home: process.env.OMP_REMOTE_HOME,
	status: process.env.OMP_REMOTE_STATUS,
	loginToken: process.env.OMP_TEST_LOGIN_TOKEN,
	statusToken: process.env.OMP_TEST_STATUS_TOKEN,
	bridgeToken: process.env.OMP_TEST_BRIDGE_TOKEN,
};
const originalFetch = globalThis.fetch;

let home: string;
let capture: Capture;

beforeEach(() => {
	home = mkdtempSync(join(tmpdir(), "remote-models-commands-"));
	homes.push(home);
	mkdirSync(join(home, "remotes"), { recursive: true, mode: 0o700 });
	process.env.OMP_REMOTE_HOME = home;
	delete process.env.OMP_REMOTE_STATUS;
	capture = makeCapture();
});

afterEach(() => {
	for (const dir of homes.splice(0)) rmSync(dir, { recursive: true, force: true });
	globalThis.fetch = originalFetch;
	const restore = (key: keyof typeof originalEnv, name: string): void => {
		const value = originalEnv[key];
		if (value === undefined) delete process.env[name];
		else process.env[name] = value;
	};
	restore("home", "OMP_REMOTE_HOME");
	restore("status", "OMP_REMOTE_STATUS");
	restore("loginToken", "OMP_TEST_LOGIN_TOKEN");
	restore("statusToken", "OMP_TEST_STATUS_TOKEN");
	restore("bridgeToken", "OMP_TEST_BRIDGE_TOKEN");
});

function remote(id: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		id,
		provider: id,
		baseUrl: "http://127.0.0.1:1",
		bridge: { enabled: false },
		...overrides,
	};
}

async function writeRemote(entry: Record<string, unknown>): Promise<string> {
	return writeRemoteEntryAtomic(entry as unknown as RemoteEntry, { env: process.env });
}

async function install(options: Parameters<typeof remoteModelsExtension>[1] = {}): Promise<CommandHandler> {
	await remoteModelsExtension(fakePi(capture), options);
	const handler = capture.commands.get("remote-models");
	if (handler === undefined) throw new Error("command was not registered");
	return handler;
}

// ---------------------------------------------------------------------------
// connect
// ---------------------------------------------------------------------------

describe("/remote-models connect", () => {
	test("calls connectRemote with the parsed target/provider, streams progress and applies the entry", async () => {
		const calls: Array<{ options: ConnectOptions; callbacks?: ConnectCallbacks }> = [];
		const fakeConnect: ConnectRemoteFn = async (options, callbacks) => {
			calls.push({ options, callbacks });
			const stages: ConnectProgress[] = [
				{ stage: "ssh", status: "start", message: "checking target", label: "resolve target" },
				{ stage: "ssh", status: "done", message: "host reachable" },
				{ stage: "upload", status: "start", message: "uploading precompiled omp-relay, omp-auth and the native addon (no remote build)" },
				{ stage: "upload", status: "start", message: "uploading omp-relay (105 MB)" },
				{ stage: "upload", status: "start", message: "omp-relay: verified" },
				{ stage: "upload", status: "start", message: "uploading omp-auth (142 MB)" },
				{ stage: "upload", status: "start", message: "omp-auth: verified" },
				{ stage: "upload", status: "done", message: "uploads are checksum-verified" },
				{ stage: "health", status: "done", message: "healthz ok" },
				{ stage: "local", status: "done", message: "remote configured" },
			];
			for (const event of stages) {
				callbacks?.onProgress?.(event);
				if (event.stage === "upload" && event.status === "start" && event.message.startsWith("uploading omp-auth")) {
					callbacks?.onTransfer?.({
						stage: "upload",
						label: "omp-auth",
						transferred: 50_000_000,
						total: 100_000_000,
					});
				}
			}
			// The real module writes the inventory only after health passed.
			const file = await writeRemote(remote("uk", { ssh: { host: "relay.example" } }));
			const result: ConnectResult = {
				ok: true,
				mode: "install",
				remoteId: "uk",
				provider: "uk",
				baseUrl: "http://127.0.0.1:1",
				remoteFile: file,
				stages,
				health: { healthz: true, ready: true, models: 1 },
				warnings: [],
			};
			return result;
		};
		mockModels(["demo-model"]);
		const handler = await install({ connect: fakeConnect });

		await handler("connect relay.example --provider uk", fakeContext(capture, true));

		expect(calls).toHaveLength(1);
		expect(calls[0]!.options.target).toBe("relay.example");
		expect(calls[0]!.options.provider).toBe("uk");
		expect(calls[0]!.options.env?.OMP_REMOTE_HOME).toBe(home);
		// OMP never collects an ssh password in its input box.
		expect(calls[0]!.callbacks?.requestPassword).toBeUndefined();

		// The written entry was applied immediately, not on the next session.
		expect(capture.providers.has("uk")).toBe(true);
		const text = transcript(capture);
		expect(text).toContain("remote-models connect: OK (install)");
		expect(text).toContain("remote: uk (provider uk)");
		expect(text).toContain("tasks:");
		expect(text).toContain("ssh     ✓");
		expect(text).toContain("4/4 host reachable");
		expect(text).toContain("upload  ✓");
		expect(text).toContain("2/2 2 artifacts");
		expect(text).toContain("│  └─ ✓ resolve target");
		expect(text).toContain("│  ├─ ✓ omp-relay");
		expect(text).toContain("│  └─ ✓ omp-auth");
		expect(text).toContain("└─ local");
		expect(text).toContain("remote configured");
		expect(text).toContain("models: 1 available");
		expect(text).not.toContain("█");
		// Connect intentionally has no footer progress row; the live tree is the
		// only progress surface. The final clear still runs.
		expect(
			capture.statuses.every(([key, value]) => key !== "remote-models" || value === undefined),
		).toBe(true);
		expect(capture.statuses.at(-1)).toEqual(["remote-models", undefined]);
		const connectWidgets = capture.widgets
			.filter(([key]) => key === "remote-models-connect")
			.map(([, value]) => (Array.isArray(value) ? value.map(line => String(line)) : []))
			.filter(lines => lines.length > 0);
		expect(connectWidgets.some(lines => lines.some(line => line.includes("connect")))).toBe(true);
		expect(connectWidgets.some(lines => lines.some(line => line.includes("checking target")))).toBe(true);
		expect(connectWidgets.some(lines => lines.some(line => line.includes("█")))).toBe(true);
		expect(connectWidgets.some(lines => lines.some(line => line.includes("50.0 MB/100.0 MB")))).toBe(true);
		expect(connectWidgets.some(lines => lines.some(line => line.includes("\x1b[")))).toBe(true);
		expect(capture.widgets.at(-1)?.[1]).toBeUndefined();
		// Progress lives in the task-tree widget/footer; per-event transcript messages caused huge
		// separator blocks in the TUI and are intentionally not emitted.
		expect(
			capture.messages.some(({ message }) => message.customType === "remote-models-connect-progress"),
		).toBe(false);
	});

	test("Ctrl+C aborts an in-flight connect and reports CANCELLED", async () => {
		let observedSignal: AbortSignal | undefined;
		const fakeConnect: ConnectRemoteFn = async options => {
			observedSignal = options.signal;
			return await new Promise<ConnectResult>((_resolve, reject) => {
				options.signal?.addEventListener(
					"abort",
					() => reject(new ConnectError("connect was cancelled", "cancelled")),
					{ once: true },
				);
			});
		};
		const handler = await install({ connect: fakeConnect });
		const running = handler("connect relay.example", fakeContext(capture, true));
		await Bun.sleep(1);
		const onInput = capture.terminalInputs[0];
		expect(onInput).toBeDefined();
		expect(onInput!("\x03")).toEqual({ consume: true });
		await running;
		expect(observedSignal?.aborted).toBe(true);
		expect(transcript(capture)).toContain("remote-models connect: CANCELLED");
		expect(capture.statuses.at(-1)).toEqual(["remote-models", undefined]);
	});

	test("a failed connect reports the failure and never reloads or writes anything", async () => {
		const fakeConnect: ConnectRemoteFn = async () => ({
			ok: false,
			mode: "install",
			remoteId: "uk",
			provider: "uk",
			baseUrl: "",
			stages: [{ stage: "health", status: "error", message: "healthz answered 500" }],
			rolledBack: false,
			warnings: ["remote rollback did not complete; kept the staging directory for recovery"],
			error: "relay /healthz answered 500",
			errorCode: "health",
		});
		const handler = await install({ connect: fakeConnect });

		await handler("connect relay.example", fakeContext(capture, false));

		const text = transcript(capture);
		expect(text).toContain("remote-models connect: FAILED (health)");
		expect(text).toContain("relay /healthz answered 500");
		expect(text).toContain("✗");
		expect(text).toContain("healthz answered 500");
		expect(text).toContain("WARNING: rollback incomplete");
		expect(text).toContain("remote rollback did not complete");
		expect(capture.providers.size).toBe(0);
		expect(existsSync(join(home, "remotes", "uk.json"))).toBe(false);
	});

	test("a throwing seam is reported without escaping the handler", async () => {
		const fakeConnect: ConnectRemoteFn = async () => {
			throw new Error("runner exploded");
		};
		const handler = await install({ connect: fakeConnect });
		await handler("connect relay.example", fakeContext(capture, false));
		expect(lastMessage(capture)).toContain("remote-models connect: FAILED");
		expect(lastMessage(capture)).toContain("runner exploded");
	});

	test("passes attach and install flags through to connectRemote", async () => {
		const calls: ConnectOptions[] = [];
		const fakeConnect: ConnectRemoteFn = async options => {
			calls.push(options);
			return {
				ok: false,
				mode: "attach",
				remoteId: "uk",
				provider: "uk",
				baseUrl: "https://relay.example",
				stages: [],
				warnings: [],
				error: "stop after capture",
				errorCode: "health",
			};
		};
		const handler = await install({ connect: fakeConnect });
		const token = join(home, "fake-token");
		const ca = join(home, "fake-ca.pem");
		const cert = join(home, "fake-cert.pem");
		const key = join(home, "fake-key.pem");

		await handler(
			`connect https://relay.example --provider=uk --token-file ${token} --ca ${ca} --cert ${cert} --key ${key} --keep-legacy-omp --force-provider --egress monitor`,
			fakeContext(capture, false),
		);

		expect(calls).toHaveLength(1);
		expect(calls[0]!.target).toBe("https://relay.example");
		expect(calls[0]!.provider).toBe("uk");
		expect(calls[0]!.tokenFile).toBe(token);
		expect(calls[0]!.certFiles).toEqual({ caFile: ca, certFile: cert, keyFile: key });
		expect(calls[0]!.keepLegacyOmp).toBe(true);
		expect(calls[0]!.forceProvider).toBe(true);
		expect(calls[0]!.egress).toBe("monitor");
		expect(calls[0]!.dryRun).toBeUndefined();
	});

	test("parses --egress pin and --dry-run, then reports the plan without applying it", async () => {
		const calls: ConnectOptions[] = [];
		const fakeConnect: ConnectRemoteFn = async options => {
			calls.push(options);
			return {
				ok: true,
				mode: "install",
				remoteId: "relay.example",
				provider: "relay.example",
				baseUrl: "https://relay.example",
				stages: [{ stage: "ssh", status: "done", message: "plan ready" }],
				dryRun: true,
				plan: [
					"mode: first install (dry-run: nothing is uploaded, installed, started, or written)",
					"config: would generate /etc/omp-remote/config.yaml (managed forward/pi-native; egress enforce + failClosed)",
				],
				warnings: [],
			};
		};
		const handler = await install({ connect: fakeConnect });

		await handler("connect --dry-run relay.example --egress pin", fakeContext(capture, false));

		expect(calls).toHaveLength(1);
		expect(calls[0]!.target).toBe("relay.example");
		expect(calls[0]!.egress).toBe("pin");
		expect(calls[0]!.dryRun).toBe(true);
		const text = transcript(capture);
		expect(text).toContain("remote-models connect: DRY RUN (install)");
		expect(text).toContain("config: would generate /etc/omp-remote/config.yaml");
		expect(text).toContain("egress enforce + failClosed");
		expect(text).not.toContain("APPLIED");
		expect(text).not.toContain("models:");
		// No inventory file was written, so nothing was registered.
		expect(capture.providers.size).toBe(0);
		expect(existsSync(join(home, "remotes", "relay.example.json"))).toBe(false);
	});

	test("validates options and usage without calling the seam", async () => {
		const calls: ConnectOptions[] = [];
		const fakeConnect: ConnectRemoteFn = async options => {
			calls.push(options);
			return {
				ok: false,
				mode: "install",
				remoteId: "",
				provider: "",
				baseUrl: "",
				stages: [],
				warnings: [],
				error: "not called",
			};
		};
		const handler = await install({ connect: fakeConnect });

		await handler("connect", fakeContext(capture, false));
		await handler("connect relay.example --provider", fakeContext(capture, false));
		await handler("connect relay.example --bogus x", fakeContext(capture, false));
		await handler("connect relay.example --egress strict", fakeContext(capture, false));
		await handler("connect relay.example --dry-run=true", fakeContext(capture, false));
		expect(calls).toHaveLength(0);
		const text = transcript(capture);
		expect(text).toContain("Usage: /remote-models connect");
		expect(text).toContain("--provider needs a value");
		expect(text).toContain("unknown option --bogus");
		expect(text).toContain("--egress must be pin or monitor");
		expect(text).toContain("--dry-run does not take a value");
	});
});

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

describe("/remote-models login", () => {
	test("runs the relay login through the shared sign-in sheet, refreshes models and never prints the token", async () => {
		process.env.OMP_TEST_LOGIN_TOKEN = "secret-token-value";
		await writeRemote(
			remote("uk", { ssh: { host: "relay.example", user: "deploy" }, tokenEnv: "OMP_TEST_LOGIN_TOKEN" }),
		);
		mockModels(["fresh-model"]);
		const calls: LoginRemoteOptions[] = [];
		const fakeLogin: LoginRemoteFn = async (options, callbacks) => {
			calls.push(options);
			callbacks?.presentation?.progress?.("waiting for approval");
			callbacks?.presentation?.auth?.({
				url: "https://login.example/device",
				instructions: "enter code ABCD-1234",
			});
			const result: LoginResult = {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
				identity: { email: "a@example.com", accountId: "acct-1" },
			};
			await callbacks?.onSuccess?.(result);
			return result;
		};
		const handler = await install({ login: fakeLogin });

		await handler("login uk openai-codex", fakeContext(capture, true));

		expect(calls).toHaveLength(1);
		expect(calls[0]!.remote.id).toBe("uk");
		expect(calls[0]!.provider).toBe("openai-codex");
		expect(calls[0]!.stdin).toBe("pipe");
		// The shared sheet gets the provider, keeps the browser on the relay
		// (openBrowser false) and renders auth/progress itself.
		expect(capture.oauthLogins).toHaveLength(1);
		expect(capture.oauthLogins[0]!.provider.id).toBe("openai-codex");
		expect(capture.oauthLogins[0]!.provider.name.length).toBeGreaterThan(0);
		expect(capture.oauthLogins[0]!.options).toEqual({ openBrowser: false });
		expect(capture.oauthAuths).toEqual([
			{ url: "https://login.example/device", instructions: "enter code ABCD-1234" },
		]);
		expect(capture.oauthProgress).toContain("waiting for approval");

		const text = transcript(capture);
		expect(text).toContain('remote-models login: OK (remote "uk", provider "openai-codex")');
		expect(text).toContain("identity: a@example.com / acct-1");
		// The command refreshes this remote's provider in OMP's registry.
		expect(text).toContain("models: 1 available");
		expect(capture.registryRefreshes).toContain("online:uk");
		expect(text).not.toContain("█");
		expect(text).not.toContain("secret-token-value");
		// The local provider registration is untouched by a relay login.
		expect(capture.providers.has("uk")).toBe(true);
	});

	test("opens a remote/Provider picker when no provider is given", async () => {
		await writeRemote(remote("uk", { ssh: { host: "relay.example" }, provider: "uk-namespace" }));
		const calls: LoginRemoteOptions[] = [];
		const fakeLogin: LoginRemoteFn = async (options, callbacks) => {
			calls.push(options);
			const result: LoginResult = {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
			await callbacks?.onSuccess?.(result);
			return result;
		};
		mockModels([]);
		const handler = await install({ login: fakeLogin });

		await handler("login", fakeContext(capture, true));

		expect(capture.selects).toHaveLength(1);
		const select = capture.selects[0]!;
		expect(select.title).toBe("Select provider to login");
		expect(select.options.length).toBeGreaterThan(0);
		expect(select.options.every(option => option.label.startsWith("uk/"))).toBe(true);
		expect(calls).toHaveLength(1);
		expect(calls[0]!.remote.id).toBe("uk");
		expect(calls[0]!.provider).not.toBe("uk-namespace");
		const chosenProviderId = select.options[0]!.description;
		expect(chosenProviderId).toBeDefined();
		expect(calls[0]!.provider).toBe(chosenProviderId!);
		expect(capture.oauthLogins[0]!.provider.id).toBe(chosenProviderId!);
	});

	test("forwards control prompts to the shared sign-in sheet", async () => {
		await writeRemote(remote("uk", { ssh: { host: "relay.example" } }));
		const answers: Array<string | undefined> = [];
		const fakeLogin: LoginRemoteFn = async (options, callbacks) => {
			answers.push(
				await callbacks?.presentation?.prompt?.({
					message: "Paste your Google API key",
					placeholder: "AIza...",
					secret: true,
				}),
			);
			return {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
		};
		mockModels([]);
		const handler = await install({ login: fakeLogin });

		await handler("login uk google", fakeContext(capture, true));

		expect(answers).toEqual(["test-key"]);
		expect(capture.inputs).toHaveLength(1);
		expect(capture.inputs[0]!.title).toBe("Paste your Google API key");
		expect(capture.inputs[0]!.placeholder).toBe("AIza...");
	});

	test("falls back to plain local dialogs when the host has no shared sheet", async () => {
		await writeRemote(remote("uk", { ssh: { host: "relay.example" } }));
		const answers: Array<string | undefined> = [];
		const fakeLogin: LoginRemoteFn = async (options, callbacks) => {
			answers.push(await callbacks?.presentation?.prompt?.({ message: "Paste your Google API key" }));
			return {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
		};
		mockModels([]);
		const handler = await install({ login: fakeLogin });

		await handler("login uk google", fakeContext(capture, true, false));

		expect(capture.oauthLogins).toHaveLength(0);
		expect(capture.inputs).toHaveLength(1);
		expect(capture.inputs[0]!.title).toBe("Paste your Google API key");
		expect(answers).toEqual(["test-key"]);
		expect(transcript(capture)).toContain("shared login sheet unavailable");
	});

	test("requires the interactive TUI sign-in sheet when no UI is available", async () => {
		await writeRemote(remote("uk", { ssh: { host: "relay.example" } }));
		let called = false;
		const fakeLogin: LoginRemoteFn = async options => {
			called = true;
			return {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
		};
		const handler = await install({ login: fakeLogin });

		await handler("login uk openai-codex", fakeContext(capture, false));

		expect(called).toBe(false);
		expect(transcript(capture)).toContain("needs the interactive TUI sign-in sheet");
	});

	test("--remote-login overrides the installed login command", async () => {
		await writeRemote(
			remote("uk", {
				ssh: { host: "relay.example" },
				install: { login: { command: ["/usr/local/bin/omp-relay", "login"] } },
			}),
		);
		const calls: LoginRemoteOptions[] = [];
		const fakeLogin: LoginRemoteFn = async (options, callbacks) => {
			calls.push(options);
			const result: LoginResult = {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
			await callbacks?.onSuccess?.(result);
			return result;
		};
		mockModels([]);
		const handler = await install({ login: fakeLogin });

		await handler("login uk openai-codex --remote-login /opt/omp-relay", fakeContext(capture, true));

		expect(calls).toHaveLength(1);
		expect(calls[0]!.remoteLoginCommand).toEqual(["/opt/omp-relay", "login"]);
		expect(buildLoginInvocation(calls[0]!).remoteCommand).toBe("/opt/omp-relay login openai-codex --control");
		// Without the flag the inventory manifest command is used.
		calls.length = 0;
		await handler("login uk openai-codex", fakeContext(capture, true));
		expect(calls[0]!.remoteLoginCommand).toBeUndefined();
		expect(buildLoginInvocation(calls[0]!).remoteCommand).toBe(
			"/usr/local/bin/omp-relay login openai-codex --control",
		);
	});

	test("a failed relay login is reported and does not abort the handler", async () => {
		await writeRemote(remote("uk", { ssh: { host: "relay.example" } }));
		const fakeLogin: LoginRemoteFn = async () => {
			throw new LoginError('ssh exited with code 255 for remote "uk"');
		};
		const handler = await install({ login: fakeLogin });

		await handler("login uk openai-codex", fakeContext(capture, true));

		const text = transcript(capture);
		expect(text).toContain('remote-models login: FAILED (remote "uk")');
		expect(text).toContain("ssh exited with code 255");
	});

	test("requires a provider target when several remotes exist and none is named", async () => {
		await writeRemote(remote("alpha", { ssh: { host: "alpha.example" } }));
		await writeRemote(remote("beta", { ssh: { host: "beta.example" } }));
		let called = false;
		const fakeLogin: LoginRemoteFn = async options => {
			called = true;
			return {
				remoteId: options.remote.id,
				provider: options.provider,
				invocation: buildLoginInvocation(options),
				exitCode: 0,
			};
		};
		const handler = await install({ login: fakeLogin });

		await handler("login", fakeContext(capture, false));
		await handler("login missing openai-codex", fakeContext(capture, false));

		expect(called).toBe(false);
		const text = transcript(capture);
		expect(text).toContain("multiple remotes configured");
		expect(text).toContain('remote "missing" does not exist');
	});
});

// ---------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------

describe("/remote-models remove", () => {
	test("deletes the inventory file and unregisters the providers immediately", async () => {
		const file = await writeRemote(remote("uk"));
		const handler = await install();
		expect(capture.providers.has("uk")).toBe(true);
		expect(existsSync(file)).toBe(true);

		await handler("remove uk", fakeContext(capture, false));

		expect(existsSync(file)).toBe(false);
		expect(capture.unregistered).toContain("uk");
		expect(capture.providers.has("uk")).toBe(false);
		expect(transcript(capture)).toContain('removed "uk"');
	});

	test("reports a missing remote id without failing", async () => {
		const handler = await install();
		await handler("remove", fakeContext(capture, false));
		await handler("remove nope", fakeContext(capture, false));
		const text = transcript(capture);
		expect(text).toContain("Usage: /remote-models remove <remote>");
		expect(text).toContain('remote "nope" does not exist');
	});
});

// ---------------------------------------------------------------------------
// bridge pause/resume/status
// ---------------------------------------------------------------------------

describe("/remote-models bridge", () => {
	test("pauses and resumes the shared bridge for one remote", async () => {
		process.env.OMP_TEST_BRIDGE_TOKEN = "bridge-token-value";
		await writeRemote(
			remote("uk", {
				bridge: { url: "wss://edge.example/v1/tools/bridge", tokenEnv: "OMP_TEST_BRIDGE_TOKEN" },
			}),
		);
		const handler = await install();
		const ctx = fakeContext(capture, false);

		await handler("bridge pause uk", ctx);
		expect(lastMessage(capture)).toContain("bridge paused");

		await handler("bridge status uk", ctx);
		expect(lastMessage(capture)).toContain("bridge stopped (paused)");

		await handler("bridge resume uk", ctx);
		expect(lastMessage(capture)).toContain("will connect on the next session start");

		await handler("bridge status uk", ctx);
		expect(lastMessage(capture)).toContain("bridge stopped");
		expect(lastMessage(capture)).not.toContain("(paused)");
	});

	test("reports an unknown remote and a bad action", async () => {
		const handler = await install();
		const ctx = fakeContext(capture, false);
		await handler("bridge status nope", ctx);
		expect(transcript(capture)).toContain('remote "nope" does not exist');
		await handler("bridge flail", ctx);
		expect(lastMessage(capture)).toContain("Usage: /remote-models bridge");
	});
});

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

describe("/remote-models status", () => {
	test("summarizes multiple remotes, refreshes model counts and redacts tokens", async () => {
		process.env.OMP_TEST_STATUS_TOKEN = "status-secret-value";
		await writeRemote(remote("alpha", { tokenEnv: "OMP_TEST_STATUS_TOKEN" }));
		await writeRemote(remote("beta"));
		mockModels(["demo-model"]);
		const handler = await install();

		await handler("status", fakeContext(capture, false));

		const text = transcript(capture);
		expect(text).toContain("2 remote(s)");
		expect(text).toContain("alpha: provider alpha");
		expect(text).toContain("beta: provider beta");
		expect(text).toContain("OMP_TEST_STATUS_TOKEN set");
		expect(text).toContain("1 model(s)");
		expect(text).not.toContain("status-secret-value");
	});

	test("expands one remote in detail and reports an unknown id", async () => {
		await writeRemote(remote("alpha"));
		mockModels(["demo-model"]);
		const handler = await install();
		const ctx = fakeContext(capture, false);

		await handler("status alpha", ctx);
		const detail = lastMessage(capture);
		expect(detail).toContain("remote: alpha");
		expect(detail).toContain("token: not configured");
		expect(detail).toContain("bridge:");

		await handler("status ghost", ctx);
		expect(lastMessage(capture)).toContain('remote "ghost" does not exist');
	});

	test("forced discovery also refreshes OMP's model registry", async () => {
		await writeRemote(remote("alpha"));
		mockModels(["demo-model"]);
		const handler = await install();
		await handler("discovery alpha", fakeContext(capture, false));
		expect(capture.registryRefreshes).toContain("online:alpha");
		expect(lastMessage(capture)).toContain("1 cached");
	});

	test("has no reload command; unknown subcommands print the usage", async () => {
		const handler = await install();
		await handler("frobnicate", fakeContext(capture, false));
		expect(lastMessage(capture)).toContain("Usage: /remote-models");
		// Inventory/token/certificate changes belong to the watcher, never a command.
		await handler("reload", fakeContext(capture, false));
		expect(lastMessage(capture)).toContain("Usage: /remote-models");
		expect(lastMessage(capture)).not.toContain("remote-models reload");
	});
});
