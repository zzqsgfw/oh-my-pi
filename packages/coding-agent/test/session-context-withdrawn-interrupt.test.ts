import { afterEach, describe, expect, it } from "bun:test";
import type { AgentMessage } from "@oh-my-pi/pi-agent-core";
import type { AssistantMessage, Usage } from "@oh-my-pi/pi-ai";
import { AGENT_KILL_LABEL, USER_INTERRUPT_LABEL } from "@oh-my-pi/pi-coding-agent/session/messages";
import { SessionManager } from "@oh-my-pi/pi-coding-agent/session/session-manager";
import { TempDir } from "@oh-my-pi/pi-utils";

const ZERO: Usage = {
	input: 0,
	output: 0,
	cacheRead: 0,
	cacheWrite: 0,
	totalTokens: 0,
	cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
};

function aborted(extra: Partial<AssistantMessage> = {}): AssistantMessage {
	return {
		role: "assistant",
		content: [],
		api: "anthropic-messages",
		provider: "anthropic",
		model: "test-model",
		stopReason: "aborted",
		errorMessage: USER_INTERRUPT_LABEL,
		usage: ZERO,
		timestamp: 1,
		...extra,
	};
}

const textOf = (message: AgentMessage): string => {
	const content = (message as { content?: unknown }).content;
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map(block => (block?.type === "text" ? block.text : "")).join("");
};

describe("session context withdrawn prompts", () => {
	let tempDir: TempDir;
	let manager: SessionManager;

	function open(): SessionManager {
		tempDir = TempDir.createSync("omp-withdrawn-prompt-");
		manager = SessionManager.create(tempDir.path(), tempDir.path());
		return manager;
	}

	afterEach(async () => {
		await manager?.close();
		tempDir?.removeSync();
	});

	it("omits a prompt whose run was interrupted by the user before any output", () => {
		open();
		manager.appendMessage({ role: "user", content: "abandoned draft", timestamp: 1 });
		manager.appendMessage(aborted());
		manager.appendMessage({ role: "user", content: "final request", timestamp: 2 });

		const messages = manager.buildSessionContext().messages;
		expect(messages.map(message => [message.role, textOf(message)])).toEqual([["user", "final request"]]);
	});

	it("keeps the prompt when the interrupted run produced output", () => {
		open();
		manager.appendMessage({ role: "user", content: "draft", timestamp: 1 });
		manager.appendMessage(
			aborted({ content: [{ type: "text", text: "partial answer" }], usage: { ...ZERO, output: 3 } }),
		);
		manager.appendMessage({ role: "user", content: "final request", timestamp: 2 });

		const messages = manager.buildSessionContext().messages;
		expect(messages.map(message => [message.role, textOf(message)])).toEqual([
			["user", "draft"],
			["user", "final request"],
		]);
	});

	it("keeps the prompt for errors and parent-agent kills", async () => {
		open();
		manager.appendMessage({ role: "user", content: "failed attempt", timestamp: 1 });
		manager.appendMessage(aborted({ errorMessage: "upstream failed" }));
		manager.appendMessage({ role: "user", content: "final request", timestamp: 2 });
		expect(manager.buildSessionContext().messages.map(textOf)).toEqual(["failed attempt", "final request"]);

		await manager.close();
		tempDir.removeSync();
		tempDir = TempDir.createSync("omp-withdrawn-prompt-");
		manager = SessionManager.create(tempDir.path(), tempDir.path());
		manager.appendMessage({ role: "user", content: "parent stopped this", timestamp: 1 });
		manager.appendMessage(aborted({ errorMessage: AGENT_KILL_LABEL }));
		manager.appendMessage({ role: "user", content: "final request", timestamp: 2 });
		expect(manager.buildSessionContext().messages.map(textOf)).toEqual(["parent stopped this", "final request"]);
	});
});
