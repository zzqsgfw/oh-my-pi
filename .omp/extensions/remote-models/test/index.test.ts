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
	const originalHome = process.env.OMP_REMOTE_HOME;
	const originalStatus = process.env.OMP_REMOTE_STATUS;
	const originalFetch = globalThis.fetch;

	afterEach(() => {
		if (originalHome === undefined) delete process.env.OMP_REMOTE_HOME;
		else process.env.OMP_REMOTE_HOME = originalHome;
		if (originalStatus === undefined) delete process.env.OMP_REMOTE_STATUS;
		else process.env.OMP_REMOTE_STATUS = originalStatus;
		globalThis.fetch = originalFetch;
		for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	});

	function writeRemotes(entries: Record<string, unknown>[]): string {
		const dir = mkdtempSync(join(tmpdir(), "remote-models-index-"));
		dirs.push(dir);
		const home = join(dir, "remote-home");
		mkdirSync(join(home, "remotes"), { recursive: true, mode: 0o700 });
		for (const entry of entries) {
			const id = entry.id as string;
			writeFileSync(join(home, "remotes", `${id}.json`), JSON.stringify(entry));
		}
		process.env.OMP_REMOTE_HOME = home;
		delete process.env.OMP_REMOTE_STATUS;
		return home;
	}

	test("registers one pi-native provider from the inventory", async () => {
		writeRemotes([
			{
				id: "remote-models",
				baseUrl: "https://gateway.example",
				tokenEnv: "OPENAI_TEST_TOKEN",
			},
		]);

		globalThis.fetch = (async (input: string | URL | Request) => {
			const url = String(input);
			if (url.endsWith("/v1/pi/models")) {
				return Response.json({ models: [{ id: "gpt-6", provider: "openai-codex" }] });
			}
			return Response.json({ error: "unexpected" }, { status: 404 });
		}) as unknown as typeof fetch;

		const providers: RegisteredProvider[] = [];
		await remoteModelsExtension(fakePi(providers));

		expect(providers.map(provider => provider.name)).toEqual(["remote-models"]);
		const provider = providers[0]!.config;
		expect(provider.api).toBe("remote-models-pi-native");
		expect(provider.authHeader).toBe(true);
		expect(provider.baseUrl).toBe("https://gateway.example");
		expect(provider.apiKey).toBe("OPENAI_TEST_TOKEN");
		expect(typeof provider.streamSimple).toBe("function");
		expect(typeof provider.fetchDynamicModels).toBe("function");

		const models = await provider.fetchDynamicModels!("OPENAI_TEST_TOKEN");
		expect(models.map(model => model.id)).toEqual(["openai-codex/gpt-6"]);
	});

	test("status reports stay out of the model context", async () => {
		writeRemotes([{ id: "uk", baseUrl: "https://gateway.example", tokenEnv: "OPENAI_TEST_TOKEN" }]);
		globalThis.fetch = (async () => new Response("ok")) as unknown as typeof fetch;

		const capture: Capture = { messages: [], commands: new Map() };
		await remoteModelsExtension(fakePi([], capture));
		const handler = capture.commands.get("remote-models");
		expect(handler).toBeDefined();
		await handler!("status", { hasUI: false });

		expect(capture.messages.length).toBeGreaterThanOrEqual(1);
		const sent = capture.messages.at(-1)!;
		expect(sent.message.customType).toBe("remote-models-status");
		expect(sent.message.display).toBe(true);
		expect(sent.message.excludeFromContext).toBe(true);
		expect(sent.options).toEqual({ triggerTurn: false });
	});

	test("does not register providers when configured TLS files cannot start the proxy", async () => {
		const missingCa = join(tmpdir(), `remote-models-absent-${process.pid}-${Date.now()}.pem`);
		writeRemotes([
			{
				id: "uk",
				baseUrl: "https://gateway.example",
				tokenEnv: "OPENAI_TEST_TOKEN",
				tls: { caFile: missingCa },
			},
		]);

		const providers: RegisteredProvider[] = [];
		await remoteModelsExtension(fakePi(providers));
		expect(providers).toEqual([]);
	});

	test("rejects a legacy /v1 remote instead of registering an OpenAI provider", async () => {
		writeRemotes([{ id: "legacy", baseUrl: "https://gateway.example/v1", tokenEnv: "OPENAI_TEST_TOKEN" }]);

		const capture: Capture = { messages: [], commands: new Map() };
		const providers: RegisteredProvider[] = [];
		await remoteModelsExtension(fakePi(providers, capture));
		expect(providers).toEqual([]);

		const handler = capture.commands.get("remote-models")!;
		await handler("status", { hasUI: false });
		const text = String(capture.messages.at(-1)?.message.content ?? "");
		expect(text).toContain("legacy OpenAI");
		expect(text).toContain("FAIL inventory");
	});
});
