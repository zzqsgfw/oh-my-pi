import { describe, expect, it, vi } from "bun:test";
import type { GateTuningPlan } from "@oh-my-pi/omp-gate/host/commands";
import { createDefaultGateConfig, emptyGateState } from "@oh-my-pi/omp-gate";
import type { ConfigStore, HostClient } from "@oh-my-pi/omp-gate";
import { hashGateConfig } from "@oh-my-pi/omp-gate/host/config";
import {
	BUILTIN_SLASH_COMMAND_RESERVED_NAMES,
	executeBuiltinSlashCommand,
	lookupBuiltinSlashCommand,
} from "@oh-my-pi/pi-coding-agent/slash-commands/builtin-registry";
import { createInteractiveModeContext } from "../helpers/interactive-mode-context";
import {
	buildGateTuningPrompt,
	handleIpGateSlashCommand,
	parseGateSlashVerb,
} from "../../src/slash-commands/builtin-gate";
import type { SlashCommandRuntime } from "../../src/slash-commands/types";

describe("/ip-gate builtin", () => {
	it("is registered as a reserved builtin that consumes arguments", () => {
		const spec = lookupBuiltinSlashCommand("ip-gate");
		expect(spec).toBeDefined();
		expect(spec?.allowArgs).toBe(true);
		expect(spec?.subcommandOptional).toBe(true);
		expect(spec?.subcommands?.map(command => command.name)).toEqual([
			"status",
			"update",
			"dry-run",
			"off",
			"on",
			"allow",
		]);
		expect(spec?.subcommands?.some(command => command.name === "lock")).toBe(false);
		expect(BUILTIN_SLASH_COMMAND_RESERVED_NAMES.has("ip-gate")).toBe(true);
	});

	it("parses the old bare invocation as status", () => {
		expect(parseGateSlashVerb("")).toBe("status");
		expect(parseGateSlashVerb("status")).toBe("status");
		expect(parseGateSlashVerb("update")).toBe("update");
		expect(parseGateSlashVerb("dry-run")).toBe("dry-run");
		expect(parseGateSlashVerb("off")).toBe("off");
		expect(parseGateSlashVerb("on")).toBe("on");
		expect(parseGateSlashVerb("allow")).toBe("allow");
		expect(parseGateSlashVerb("lock")).toBeNull();
	});

	it("builds a user-attributed ip-gate-tuning skill prompt with the session token", () => {
		const plan: GateTuningPlan = {
			session: {
				id: "tune-abc",
				token: "secret-apply-token",
				draftPath: "/state/config.draft.json",
				createdAt: "2026-12-10T00:00:00.000Z",
				expiresAt: "2026-12-10T00:30:00.000Z",
				guardrailHash: "sha256:guardrails",
			},
			draftPath: "/state/config.draft.json",
			config: createDefaultGateConfig(),
			configPath: "/config/config.json",
			gateUrl: "http://127.0.0.1:3128",
			mode: "dry-run",
			previousMode: "off",
			finishMode: "on",
		};
		const built = buildGateTuningPrompt(plan);
		expect(built.message.customType).toBe("skill-prompt");
		expect(built.message.attribution).toBe("user");
		expect(built.message.display).toBe(true);
		expect(built.message.details.name).toBe("ip-gate-tuning");
		expect(built.message.content).toContain("ip-gate-tuning");
		expect(built.message.content).toContain("/state/config.draft.json");
		expect(built.message.content).toContain("secret-apply-token");
		expect(built.message.content).toContain("Never call `/ip-gate on`");
		expect(built.message.content).toContain("omp gate update finish --session-token");
		expect(built.message.content).toContain("after tuning: auto-on");
		expect(built.message.content).toContain("final bench");
		expect(built.message.content).toContain("Do not report a count of candidate tests");
		expect(built.message.content).not.toContain("candidate runs:");
		expect(built.message.content).not.toContain("description: Tune");
		expect(built.queueChipText).toBe("/ip-gate update");
	});

	it("sends the tuning skill prompt through the session for /ip-gate update", async () => {
		const config = createDefaultGateConfig();
		const hash = hashGateConfig(config);
		const state = emptyGateState("dry-run", hash, "2026-12-10T00:00:00.000Z");
		const sent: unknown[] = [];
		const runtime = {
			output: vi.fn(),
			report: vi.fn(),
			session: {
				promptCustomMessage: vi.fn(async (message: unknown) => {
					sent.push(message);
					return true;
				}),
			},
		} as unknown as SlashCommandRuntime;
		const store = {
			load: async () => ({ config, path: "/cfg/config.json", hash, guardrailHash: "g", raw: "" }),
			createDraft: async () => ({
				session: {
					id: "tune-test",
					token: "token-test",
					draftPath: "/state/config.draft.json",
					createdAt: "2026-12-10T00:00:00.000Z",
					expiresAt: "2026-12-10T00:30:00.000Z",
					guardrailHash: "g",
				},
				path: "/state/config.draft.json",
				config,
			}),
		} as unknown as ConfigStore;
		const client = {
			state: async () => state,
			setMode: async () => state,
			reload: async () => state,
		} as unknown as HostClient;

		const result = await handleIpGateSlashCommand({ args: "update" }, runtime, {
			store,
			client,
			gateUrl: "http://127.0.0.1:3128",
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});

		expect(result).toEqual({ consumed: true, agentInvoked: true });
		expect(sent.length).toBe(1);
		const message = sent[0] as { customType: string; attribution: string; content: string };
		expect(message.customType).toBe("skill-prompt");
		expect(message.attribution).toBe("user");
		expect(message.content).toContain("tune-test");
	});

	it("passes --stay-dry-run into the tuning session", async () => {
		const config = createDefaultGateConfig();
		const hash = hashGateConfig(config);
		const state = emptyGateState("dry-run", hash, "2026-12-10T00:00:00.000Z");
		const sent: { content: string }[] = [];
		const seen: unknown[] = [];
		const runtime = {
			output: vi.fn(),
			report: vi.fn(),
			session: {
				promptCustomMessage: vi.fn(async (message: { content: string }) => {
					sent.push(message);
					return true;
				}),
			},
		} as unknown as SlashCommandRuntime;
		const store = {
			load: async () => ({ config, path: "/cfg/config.json", hash, guardrailHash: "g", raw: "" }),
			createDraft: async (options?: { finishMode?: "on" | "dry-run" }) => {
				seen.push(options);
				return {
					session: {
						id: "tune-test",
						token: "token-test",
						draftPath: "/state/config.draft.json",
						createdAt: "2026-12-10T00:00:00.000Z",
						expiresAt: "2026-12-10T00:30:00.000Z",
						guardrailHash: "g",
						finishMode: options?.finishMode,
					},
					path: "/state/config.draft.json",
					config,
				};
			},
		} as unknown as ConfigStore;
		const client = {
			state: async () => state,
			setMode: async () => state,
			reload: async () => state,
		} as unknown as HostClient;

		const result = await handleIpGateSlashCommand({ args: "update --stay-dry-run" }, runtime, {
			store,
			client,
			gateUrl: "http://127.0.0.1:3128",
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});

		expect(result).toEqual({ consumed: true, agentInvoked: true });
		expect(seen).toEqual([{ finishMode: "dry-run" }]);
		expect(sent[0]?.content).toContain("after tuning: stay dry-run");
		expect(sent[0]?.content).toContain("omp gate update finish --session-token");
	});

	it("refuses /ip-gate on when the host has no confirmation surface", async () => {
		const config = createDefaultGateConfig();
		const hash = hashGateConfig(config);
		const state = emptyGateState("dry-run", hash, "2026-12-10T00:00:00.000Z");
		const output = vi.fn();
		const runtime = {
			output,
			session: { promptCustomMessage: vi.fn() },
		} as unknown as SlashCommandRuntime;
		const store = {
			load: async () => ({ config, path: "/cfg/config.json", hash, guardrailHash: "g", raw: "" }),
		} as unknown as ConfigStore;
		const client = {
			state: async () => state,
			setMode: vi.fn(async () => state),
			reload: async () => state,
		} as unknown as HostClient;

		const result = await handleIpGateSlashCommand({ args: "on" }, runtime, {
			store,
			client,
			gateUrl: "http://127.0.0.1:3128",
			verifyIntegrity: async () => ({ ok: true, reasons: [] }),
		});

		expect(result).toEqual({ consumed: true, failed: true });
		expect(output.mock.calls.join("\n")).toContain("without user confirmation");
		expect((client.setMode as ReturnType<typeof vi.fn>).mock.calls.length).toBe(0);
	});

	it("routes arguments through the TUI dispatcher (allowArgs)", async () => {
		const ctx = createInteractiveModeContext();
		const report = vi.spyOn(ctx, "showCommandReport");
		const result = await executeBuiltinSlashCommand("/ip-gate lock", { ctx });
		expect(result).toBe(true);
		expect(report).toHaveBeenCalled();
	});
});
