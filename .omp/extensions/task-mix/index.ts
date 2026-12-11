import { appendFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

/**
 * Task subagents are the bulk of delegated work. Alternate each spawn between
 * the Codex subscription account and the OpenAI API pool so one credential
 * does not absorb every child. The choice is per spawn, not per request: a
 * child keeps one model for its whole run.
 */
const TASK_MODELS = ["openai-codex/gpt-6.2-sol:xhigh", "kimi-code/k3.1-pro:high"] as const;

let nextTaskModel = 0;

export default function taskMixExtension(pi: ExtensionAPI) {
	pi.on("before_subagent_spawn", event => {
		const role = (event.modelRole ?? "").trim().toLowerCase();
		if (role !== "task" && event.agent !== "task") return undefined;
		const model = TASK_MODELS[nextTaskModel % TASK_MODELS.length];
		nextTaskModel = (nextTaskModel + 1) % TASK_MODELS.length;
		try {
			appendFileSync(
				join(homedir(), ".omp", "task-mix.log"),
				`${new Date().toISOString()} agent=${event.agent} role=${role || "-"} -> ${model}\n`,
			);
		} catch {}
		return { model, note: `task-mix: ${model}` };
	});
}
