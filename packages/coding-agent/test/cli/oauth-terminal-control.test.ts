import { describe, expect, test } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import { ControlPresentation } from "@oh-my-pi/pi-coding-agent/cli/oauth-terminal";

/** Synchronous stdout capture; `text` is complete as soon as a frame is emitted. */
class CaptureWriter extends Writable {
	text = "";

	override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
		this.text += chunk.toString("utf8");
		callback();
	}
}

/** Parse stdout as JSONL, failing the test on any human text. */
function frames(text: string): Array<Record<string, unknown>> {
	const parsed = Bun.JSONL.parse(text) as Array<Record<string, unknown>>;
	for (const frame of parsed) expect(frame.v).toBe(1);
	return parsed;
}

function answer(id: string, value: string): string {
	return `${JSON.stringify({ v: 1, type: "answer", id, value })}\n`;
}

describe("ControlPresentation", () => {
	test("streams auth, progress, result, and error frames as JSON lines only", () => {
		const output = new CaptureWriter();
		const presentation = new ControlPresentation({ input: new PassThrough(), output });
		presentation.auth({
			url: "https://idp.example/authorize?state=abc",
			launchUrl: "http://127.0.0.1:4545/launch",
			instructions: "Continue in the browser",
		});
		presentation.auth({ url: "https://idp.example/device" });
		presentation.progress("Waiting for the browser");
		presentation.result({
			type: "oauth",
			email: "dev@example.test",
			accountId: "acct_1",
			orgName: "Acme",
			orgId: "org_1",
		});
		presentation.error(new Error("provider denied"));

		expect(frames(output.text)).toEqual([
			{
				v: 1,
				type: "auth",
				url: "https://idp.example/authorize?state=abc",
				launchUrl: "http://127.0.0.1:4545/launch",
				instructions: "Continue in the browser",
			},
			{ v: 1, type: "auth", url: "https://idp.example/device" },
			{ v: 1, type: "progress", message: "Waiting for the browser" },
			{
				v: 1,
				type: "result",
				identity: { email: "dev@example.test", accountId: "acct_1", orgName: "Acme", orgId: "org_1" },
			},
			{ v: 1, type: "error", message: "provider denied" },
		]);
		presentation.dispose();
	});

	test("increments prompt ids, passes flags through, and resolves matching answers", async () => {
		const input = new PassThrough();
		const output = new CaptureWriter();
		const presentation = new ControlPresentation({ input, output });
		const first = presentation.prompt({ message: "Email", placeholder: "you@example.test", secret: true });
		const second = presentation.prompt({
			message: "Accept the risk?",
			placeholder: "yes",
			riskAcknowledgement: true,
		});

		expect(frames(output.text)).toEqual([
			{
				v: 1,
				type: "prompt",
				id: "p1",
				message: "Email",
				placeholder: "you@example.test",
				secret: true,
			},
			{ v: 1, type: "prompt", id: "p2", message: "Accept the risk?", placeholder: "yes", risk: true },
		]);

		input.write(answer("p2", "yes"));
		input.write(answer("p1", "dev@example.test"));
		await expect(first).resolves.toBe("dev@example.test");
		await expect(second).resolves.toBe("yes");
		// Answers never write anything back to stdout.
		expect(frames(output.text)).toHaveLength(2);
		presentation.dispose();
	});

	test("manualCode prompts carry manualCode:true and accept pasted input", async () => {
		const input = new PassThrough();
		const output = new CaptureWriter();
		const presentation = new ControlPresentation({ input, output });
		const pending = presentation.manualCode();
		expect(frames(output.text)).toEqual([
			{
				v: 1,
				type: "prompt",
				id: "p1",
				message: "Paste the address from your browser (or the code it shows):",
				manualCode: true,
			},
		]);
		input.write(answer("p1", "http://127.0.0.1:4545/callback?code=abc"));
		await expect(pending).resolves.toBe("http://127.0.0.1:4545/callback?code=abc");
		presentation.dispose();
	});

	test("stdin EOF rejects pending prompts and cancels the login signal", async () => {
		const input = new PassThrough();
		const presentation = new ControlPresentation({ input, output: new CaptureWriter() });
		const pending = presentation.prompt({ message: "Code?" });
		input.end();
		await expect(pending).rejects.toThrow("stdin closed");
		expect(presentation.signal.aborted).toBe(true);
		presentation.dispose();
	});

	test("an external abort rejects pending prompts", async () => {
		const external = new AbortController();
		const presentation = new ControlPresentation({
			input: new PassThrough(),
			output: new CaptureWriter(),
			signal: external.signal,
		});
		const pending = presentation.prompt({ message: "Code?" });
		external.abort(new Error("remote cancelled"));
		await expect(pending).rejects.toThrow("remote cancelled");
		expect(presentation.signal.aborted).toBe(true);
		presentation.dispose();
	});

	test("a prompt-scoped abort rejects only that prompt", async () => {
		const presentation = new ControlPresentation({ input: new PassThrough(), output: new CaptureWriter() });
		const controller = new AbortController();
		const pending = presentation.manualCode(controller.signal);
		controller.abort(new Error("callback settled"));
		await expect(pending).rejects.toThrow("callback settled");
		expect(presentation.signal.aborted).toBe(false);
		presentation.dispose();
	});

	test("an unanswered prompt times out when configured", async () => {
		const presentation = new ControlPresentation({
			input: new PassThrough(),
			output: new CaptureWriter(),
			timeoutMs: 10,
		});
		await expect(presentation.prompt({ message: "Code?" })).rejects.toThrow("Timed out waiting for answer to p1");
		presentation.dispose();
	});
});
