import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import remoteModelsExtension from "../index";

interface RegisteredProvider {
	name: string;
	config: ProviderConfig;
}

interface Capture {
	messages: Array<{ message: Record<string, unknown>; options?: Record<string, unknown> }>;
	commands: Map<string, (args: string, ctx: unknown) => Promise<void> | void>;
}

function fakePi(providers: RegisteredProvider[], capture?: Capture): ExtensionAPI {
	return {
		registerProvider: (name: string, config: ProviderConfig) => {
			providers.push({ name, config });
		},
		registerCommand: (name: string, definition: { handler: (args: string, ctx: unknown) => Promise<void> | void }) => {
			capture?.commands.set(name, definition.handler);
		},
		on: () => {},
		sendMessage: (message: unknown, options?: unknown) => {
			capture?.messages.push({
				message: message as Record<string, unknown>,
				options: options as Record<string, unknown> | undefined,
			});
		},
		logger: { info: () => {}, error: () => {} },
	} as unknown as ExtensionAPI;
}

describe("remote-models extension registration", () => {
	const dirs: string[] = [];
	const originalConfig = process.env.OMP_REMOTE_CONFIG;
	const originalHome = process.env.OMP_REMOTE_HOME;
	const originalStatus = process.env.OMP_REMOTE_STATUS;
	const originalGeminiToken = process.env.GEMINI_TEST_TOKEN;
	const originalFetch = globalThis.fetch;

	afterEach(() => {
		if (originalConfig === undefined) delete process.env.OMP_REMOTE_CONFIG;
		else process.env.OMP_REMOTE_CONFIG = originalConfig;
		if (originalHome === undefined) delete process.env.OMP_REMOTE_HOME;
		else process.env.OMP_REMOTE_HOME = originalHome;
		if (originalStatus === undefined) delete process.env.OMP_REMOTE_STATUS;
		else process.env.OMP_REMOTE_STATUS = originalStatus;
		if (originalGeminiToken === undefined) delete process.env.GEMINI_TEST_TOKEN;
		else process.env.GEMINI_TEST_TOKEN = originalGeminiToken;
		globalThis.fetch = originalFetch;
		for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	});

	function writeConfig(value: unknown): string {
		const dir = mkdtempSync(join(tmpdir(), "remote-models-index-"));
		dirs.push(dir);
		const configPath = join(dir, "config.json");
		writeFileSync(configPath, JSON.stringify(value));
		process.env.OMP_REMOTE_CONFIG = configPath;
		const home = join(dir, "remote-home");
		mkdirSync(home, { recursive: true, mode: 0o700 });
		process.env.OMP_REMOTE_HOME = home;
		delete process.env.OMP_REMOTE_STATUS;
		return configPath;
	}

	test("registers the OpenAI and native Gemini providers from one config", async () => {
		writeConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "OPENAI_TEST_TOKEN",
			gemini: {
				enabled: true,
				baseUrl: "https://gateway.example/v1beta",
				tokenEnv: "GEMINI_TEST_TOKEN",
				models: [{ id: "gemini-static" }],
			},
		});
		process.env.GEMINI_TEST_TOKEN = "test-gemini-secret";

		const providers: RegisteredProvider[] = [];
		await remoteModelsExtension(fakePi(providers));

		expect(providers.map(provider => provider.name)).toEqual(["remote-models", "remote-gemini"]);

		const openai = providers[0]!.config;
		expect(openai.api).toBe("openai-completions");
		expect(openai.authHeader).toBe(true);
		expect(openai.baseUrl).toBe("https://gateway.example/v1");
		expect(openai.apiKey).toBe("OPENAI_TEST_TOKEN");

		const gemini = providers[1]!.config;
		expect(gemini.api).toBe("google-generative-ai");
		expect(gemini.authHeader).toBe(false);
		expect(gemini.apiKey).toBe("GEMINI_TEST_TOKEN");
		expect(gemini.baseUrl).toBe("https://gateway.example/v1beta");
		expect(gemini.models?.map(model => model.id)).toEqual(["gemini-static"]);
		expect(typeof gemini.fetchDynamicModels).toBe("function");

		// Discovery failure falls back to the static roster and never rejects.
		globalThis.fetch = (async () => {
			throw new TypeError("fetch failed");
		}) as unknown as typeof fetch;
		const fallback = await gemini.fetchDynamicModels!("GEMINI_TEST_TOKEN");
		expect(fallback.map(model => model.id)).toEqual(["gemini-static"]);

		// A later successful probe returns the live Gemini roster (native
		// `{ models: [...] }` shape; no OpenAI translation involved).
		globalThis.fetch = (async () =>
			Response.json({
				models: [{ name: "models/gemini-live", supportedGenerationMethods: ["generateContent"] }],
			})) as unknown as typeof fetch;
		const live = await gemini.fetchDynamicModels!("GEMINI_TEST_TOKEN");
		expect(live.map(model => model.id)).toEqual(["gemini-live"]);
	});

	test("status reports stay out of the model context", async () => {
		writeConfig({ baseUrl: "https://gateway.example/v1", tokenEnv: "OPENAI_TEST_TOKEN" });
		globalThis.fetch = (async () => new Response("ok")) as unknown as typeof fetch;

		const capture: Capture = { messages: [], commands: new Map() };
		await remoteModelsExtension(fakePi([], capture));
		const handler = capture.commands.get("remote-models");
		expect(handler).toBeDefined();
		await handler!("status", { hasUI: false });

		expect(capture.messages).toHaveLength(1);
		const sent = capture.messages[0]!;
		expect(sent.message.customType).toBe("remote-models-status");
		expect(sent.message.display).toBe(true);
		expect(sent.message.excludeFromContext).toBe(true);
		expect(sent.options).toEqual({ triggerTurn: false });
	});

	test("does not register providers when configured TLS files cannot start the proxy", async () => {
		const dir = mkdtempSync(join(tmpdir(), "remote-models-index-tls-"));
		dirs.push(dir);
		writeConfig({
			baseUrl: "https://gateway.example/v1",
			tokenEnv: "OPENAI_TEST_TOKEN",
			tls: { caFile: join(dir, "absent-ca.pem") },
			gemini: {
				enabled: true,
				baseUrl: "https://gateway.example/v1beta",
				tokenEnv: "GEMINI_TEST_TOKEN",
			},
		});

		const providers: RegisteredProvider[] = [];
		await remoteModelsExtension(fakePi(providers));
		expect(providers).toEqual([]);
	});
});
