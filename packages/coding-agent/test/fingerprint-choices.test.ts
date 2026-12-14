import { describe, expect, test } from "bun:test";
import type { AuthAccountPolicy } from "@oh-my-pi/pi-ai";
import { registerCustomApi } from "@oh-my-pi/pi-ai";
import {
	collectFingerprintChoices,
	parseFingerprintLogin,
	remoteFingerprintProviders,
} from "../src/stats/fingerprint-probe";

const policies: AuthAccountPolicy[] = [
	{ provider: "openai-codex", account: { email: "a@example.com" }, priority: 99 },
	{ provider: "deepseek", account: { accountId: "ds-1" }, priority: 7 },
];

describe("fingerprint login choices", () => {
	test("lists every stored login and does not consult a default model", () => {
		const choices = collectFingerprintChoices({
			rows: [
				{ id: 1, provider: "openai-codex", kind: "oauth", email: "a@example.com", plan: "pro" },
				{ id: 2, provider: "openai-codex", kind: "oauth", email: "b@example.com" },
				{ id: 4, provider: "deepseek", kind: "api_key" },
				{ id: 9, provider: "other", kind: "oauth", accountId: "plain" },
			],
			models: [
				{ provider: "openai-codex", id: "gpt-6.2-sol" },
				{ provider: "deepseek", id: "deepseek-v4-flash" },
				{ provider: "unlogged", id: "hidden" },
			],
			policies,
			activeProviders: [{ provider: "anthropic", label: "env ANTHROPIC_API_KEY" }],
		});

		expect(choices.logins.map(login => login.id)).toEqual([
			"active:anthropic",
			"api_key:deepseek:4",
			"oauth:openai-codex:1",
			"oauth:openai-codex:2",
			"oauth:other:9",
		]);
		expect(choices.logins.find(login => login.id === "oauth:openai-codex:1")?.priority).toBe(99);
		expect(choices.logins.find(login => login.id === "oauth:openai-codex:2")?.priority).toBe(0);
		expect(choices.logins.find(login => login.id === "api_key:deepseek:4")?.label).toBe("API key");
		expect(choices.models.map(model => `${model.provider}/${model.id}`)).toEqual([
			"deepseek/deepseek-v4-flash",
			"openai-codex/gpt-6.2-sol",
		]);
	});

	test("keeps an env login when that provider has no stored row", () => {
		const choices = collectFingerprintChoices({
			rows: [],
			models: [{ provider: "deepseek", id: "deepseek-v4-flash" }],
			policies,
			activeProviders: [{ provider: "deepseek", label: "env DEEPSEEK_API_KEY" }],
		});
		expect(choices.logins).toEqual([
			{
				id: "active:deepseek",
				provider: "deepseek",
				label: "env DEEPSEEK_API_KEY",
				plan: null,
				priority: 0,
				managed: true,
			},
		]);
		expect(parseFingerprintLogin("active:deepseek")).toEqual({ kind: "active", provider: "deepseek" });
		expect(parseFingerprintLogin("api_key:deepseek:4")).toEqual({
			kind: "api_key",
			provider: "deepseek",
			credentialId: 4,
		});
	});

	test("marks only relay-backed providers as remote", () => {
		registerCustomApi("fingerprint-test-remote", (() => undefined) as never, "fingerprint-test");
		const models = [
			{ provider: "host-uk", api: "fingerprint-test-remote", inFlightKey: "host-uk/antigravity-cli" },
			{ provider: "host-de", api: "fingerprint-test-remote", inFlightKey: "host-uk/antigravity-cli" },
			{ provider: "anthropic", api: "anthropic-messages", inFlightKey: "host-uk/antigravity-cli" },
			{ provider: "local", api: "fingerprint-test-remote" },
		];
		expect([...remoteFingerprintProviders(models as never)]).toEqual(["host-uk"]);
	});
});
