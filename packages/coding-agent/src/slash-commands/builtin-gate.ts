/**
 * `/ip-gate` — the user-facing surface of the local OMP egress gate.
 *
 * The gate itself (container, config store, admin client, bench) lives in
 * `packages/gate` as `@oh-my-pi/omp-gate`. This builtin only parses the
 * subcommand, forwards output/confirmation to the host, and turns a tuning
 * session into a user-attributed `ip-gate-tuning` skill prompt so the current
 * model can drive `omp gate bench` / `omp gate config apply`.
 *
 * Safety rules enforced here:
 * - `update` requires/enters `dry-run`; its finalizer may auto-enable the gate
 *   after the same checks as `on`, unless the update used `--stay-dry-run`.
 * - `on` needs an explicit user confirmation from the TUI; non-interactive
 *   hosts refuse it.
 * - There is no `lock` subcommand.
 */

import * as path from "node:path";
import type { GateCommandName, GateCommandOptions, GateTuningPlan } from "@oh-my-pi/omp-gate/host/commands";
import ipGateTuningSkill from "@oh-my-pi/omp-gate/skills/ip-gate-tuning/SKILL.md" with { type: "text" };
import { renderSkillPromptMessage } from "../extensibility/skills";
import { SKILL_PROMPT_MESSAGE_TYPE, type SkillPromptDetails } from "../session/messages";
import { commandConsumed, usage } from "./helpers/parse";
import type { SlashCommandResult, SlashCommandRuntime, SlashCommandSpec } from "./types";

const SKILL_NAME = "ip-gate-tuning";
const SKILL_FALLBACK_FILE = "packages/gate/skills/ip-gate-tuning/SKILL.md";

const GATE_VERBS = ["status", "update", "dry-run", "off", "on", "allow"] as const;

/** The skill body without its YAML frontmatter (the loader normally strips it). */
function stripFrontmatter(text: string): string {
	if (!text.startsWith("---")) return text.trim();
	const end = text.indexOf("\n---", 3);
	if (end === -1) return text.trim();
	return text
		.slice(end + 4)
		.replace(/^[\r\n]+/, "")
		.trim();
}

const ipGateTuningBody = stripFrontmatter(ipGateTuningSkill);

/** Locate the skill for transcript metadata; the body is embedded at build time. */
function skillLocation(): { name: string; filePath: string; baseDir: string } {
	try {
		const filePath = Bun.resolveSync("@oh-my-pi/omp-gate/skills/ip-gate-tuning/SKILL.md", import.meta.dir);
		return { name: SKILL_NAME, filePath, baseDir: path.dirname(filePath) };
	} catch {
		// Compiled binaries embed the body; the path only drives transcript metadata.
		return {
			name: SKILL_NAME,
			filePath: SKILL_FALLBACK_FILE,
			baseDir: SKILL_FALLBACK_FILE.slice(0, SKILL_FALLBACK_FILE.lastIndexOf("/")),
		};
	}
}

/** Facts the skill needs: which mode it is in, the draft, and the apply token. */
function tuningArgs(tuning: GateTuningPlan): string {
	return [
		"mode: dry-run",
		`gate: ${tuning.gateUrl || "(unknown)"}`,
		`config: ${tuning.configPath}`,
		`draft: ${tuning.draftPath}`,
		`tuning session: ${tuning.session.id} (expires ${tuning.session.expiresAt})`,
		`apply token: ${tuning.session.token}`,
		`previous mode: ${tuning.previousMode}`,
		`after tuning: ${(tuning.finishMode ?? "on") === "on" ? "auto-on" : "stay dry-run"}`,
		"Apply with: omp gate config apply --draft <draft> --session-token <apply token>",
		"Finish with: omp gate update finish --session-token <apply token>",
	].join("\n");
}

/** Built custom message and queue chip for `/ip-gate update`. */
export interface BuiltGateTuningPrompt {
	message: {
		customType: typeof SKILL_PROMPT_MESSAGE_TYPE;
		content: string;
		display: true;
		details: SkillPromptDetails;
		attribution: "user";
	};
	queueChipText: string;
}

export function buildGateTuningPrompt(tuning: GateTuningPlan): BuiltGateTuningPrompt {
	const built = renderSkillPromptMessage(
		skillLocation(),
		{ args: tuningArgs(tuning), prompt: "/ip-gate update" },
		ipGateTuningBody,
		"user",
	);
	return {
		message: {
			customType: SKILL_PROMPT_MESSAGE_TYPE,
			content: built.message,
			display: true,
			details: built.details,
			attribution: "user",
		},
		queueChipText: built.details.prompt ?? "/ip-gate update",
	};
}

/** Parse the argument text; bare `/ip-gate` means `status`, like the old command. */
export function parseGateSlashVerb(args: string): GateCommandName | null {
	const verb = args.trim().split(/\s+/, 1)[0]?.toLowerCase() ?? "";
	if (verb === "") return "status";
	return (GATE_VERBS as readonly string[]).includes(verb) ? (verb as GateCommandName) : null;
}

export async function handleIpGateSlashCommand(
	command: { args: string },
	runtime: SlashCommandRuntime,
	options?: GateCommandOptions,
): Promise<SlashCommandResult> {
	const { GATE_COMMAND_USAGE, runGateCommand } = await import("@oh-my-pi/omp-gate/host/commands");
	const verb = parseGateSlashVerb(command.args);
	if (!verb) {
		if (runtime.report) {
			runtime.report("IP gate", GATE_COMMAND_USAGE);
			return commandConsumed({ failed: true });
		}
		return usage(GATE_COMMAND_USAGE, runtime);
	}
	const args = command.args.trim().split(/\s+/).slice(1);
	const updateFinishMode = verb === "update" && args.includes("--stay-dry-run") ? "dry-run" : "on";
	const commandOptions = { ...options };
	if (verb === "update") commandOptions.updateFinishMode = updateFinishMode;
	if (verb === "allow") {
		const first = args[0]?.toLowerCase();
		if (first === "add" || first === "remove") {
			commandOptions.allowAction = first;
			commandOptions.allowProviders = args.slice(1);
		} else if (!first || first === "list" || first === "status") {
			commandOptions.allowAction = "list";
		} else {
			// `/ip-gate allow kimi-code deepseek wuji` is shorthand for add.
			commandOptions.allowAction = "add";
			commandOptions.allowProviders = args;
		}
	}
	const result = await runGateCommand(
		verb,
		{ output: runtime.output, report: runtime.report, confirm: runtime.confirm },
		commandOptions,
	);
	if (result.status === "failed") return commandConsumed({ failed: true });
	if (result.status === "tuning") {
		const built = buildGateTuningPrompt(result.tuning);
		const admitted = await runtime.session.promptCustomMessage(built.message, {
			streamingBehavior: "steer",
			queueChipText: built.queueChipText,
		});
		if (!admitted) {
			await runtime.output("ip-gate: the tuning prompt was not admitted; check the session state and retry.");
		}
		return commandConsumed({ agentInvoked: admitted });
	}
	return commandConsumed();
}

export const BUILTIN_GATE_SLASH_COMMANDS: ReadonlyArray<SlashCommandSpec> = [
	{
		name: "ip-gate",
		icon: "shield",
		description: "Local egress gate: status, update, dry-run, off, on",
		allowArgs: true,
		subcommandOptional: true,
		subcommands: [
			{ name: "status", description: "Read gate state (no model call)" },
			{ name: "update", description: "Enter dry-run, tune DNS, then auto-enable unless --stay-dry-run" },
			{ name: "dry-run", description: "Run checks and record metrics; never refuse" },
			{ name: "off", description: "Pure forwarding; the gate does not affect provider traffic" },
			{ name: "on", description: "Refuse traffic that fails egress/purity checks (asks first)" },
			{ name: "allow", description: "List/add/remove trusted providers that skip gate checks" },
		],
		handle: (command, runtime) => handleIpGateSlashCommand(command, runtime),
	},
];
