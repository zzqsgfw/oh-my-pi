import { describe, expect, test } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import type { AuthStorage, OAuthLoginController, OAuthLoginIdentity } from "@oh-my-pi/pi-ai";
import { AuthLiteUsageError, parseAuthLiteArgs, runAuthLiteLogin } from "../src/auth";

/** Synchronous stdout capture so frames are complete when the login resolves. */
class CaptureWriter extends Writable {
	text = "";

	override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
		this.text += chunk.toString("utf8");
		callback();
	}
}

function frames(text: string): Array<Record<string, unknown>> {
	return Bun.JSONL.parse(text) as Array<Record<string, unknown>>;
}

function answer(id: string, value: string): string {
	return `${JSON.stringify({ v: 1, type: "answer", id, value })}\n`;
}

function fakeStorage(login: (ctrl: OAuthLoginController) => Promise<OAuthLoginIdentity | undefined>): AuthStorage {
	return {
		oauth: { login: (_provider: string, ctrl: OAuthLoginController) => login(ctrl) },
	} as unknown as AuthStorage;
}

describe("parseAuthLiteArgs", () => {
	test("broker with no flags", () => {
		expect(parseAuthLiteArgs(["broker"])).toEqual({ kind: "broker", flags: {} });
	});

	test("broker --bind=host:port", () => {
		expect(parseAuthLiteArgs(["broker", "--bind=127.0.0.1:9000"])).toEqual({
			kind: "broker",
			flags: { bind: "127.0.0.1:9000" },
		});
	});

	test("broker --bind host:port --trust-proxy-headers", () => {
		expect(parseAuthLiteArgs(["broker", "--bind", "0.0.0.0:81", "--trust-proxy-headers"])).toEqual({
			kind: "broker",
			flags: { bind: "0.0.0.0:81", trustProxyHeaders: true },
		});
	});

	test("broker rejects --no-auth", () => {
		expect(() => parseAuthLiteArgs(["broker", "--no-auth"])).toThrow(AuthLiteUsageError);
	});

	test("gateway with all flags", () => {
		expect(parseAuthLiteArgs(["gateway", "--bind=127.0.0.1:4000", "--trust-proxy-headers", "--no-auth"])).toEqual({
			kind: "gateway",
			flags: { bind: "127.0.0.1:4000", trustProxyHeaders: true, noAuth: true },
		});
	});

	test("gateway boolean flags reject inline values", () => {
		expect(() => parseAuthLiteArgs(["gateway", "--no-auth=false"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["gateway", "--trust-proxy-headers=1"])).toThrow(AuthLiteUsageError);
	});

	test("login maps provider into flags.provider", () => {
		expect(parseAuthLiteArgs(["login", "anthropic"])).toEqual({
			kind: "login",
			flags: { provider: "anthropic" },
		});
	});

	test("login requires exactly one provider", () => {
		expect(() => parseAuthLiteArgs(["login"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "anthropic", "openai"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "--provider=anthropic"])).toThrow(AuthLiteUsageError);
	});

	test("help", () => {
		expect(parseAuthLiteArgs(["help"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["--help"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["-h"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["broker", "--help"])).toEqual({ kind: "help" });
	});

	test("usage errors", () => {
		expect(() => parseAuthLiteArgs([])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["frobnicate"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bogus"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bind"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bind="])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "stray"])).toThrow(AuthLiteUsageError);
	});
});

describe("login --control", () => {
	test("accepts --control before or after the provider", () => {
		expect(parseAuthLiteArgs(["login", "--control", "anthropic"])).toEqual({
			kind: "login",
			flags: { provider: "anthropic", control: true },
		});
		expect(parseAuthLiteArgs(["login", "anthropic", "--control"])).toEqual({
			kind: "login",
			flags: { provider: "anthropic", control: true },
		});
	});

	test("still rejects unknown flags and a missing provider", () => {
		expect(() => parseAuthLiteArgs(["login", "--control=1", "anthropic"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "anthropic", "--bogus"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "--control"])).toThrow(AuthLiteUsageError);
	});

	test("drives the provider login through the control presentation", async () => {
		const input = new PassThrough();
		// Answer each prompt frame as it arrives, like a control client would.
		const answers = new Map([
			["Email", "dev@example.test"],
			["Accept the risk?", "yes"],
		]);
		let outputText = "";
		const output = new Writable({
			write(chunk: Buffer, _encoding, callback) {
				const text = chunk.toString("utf8");
				outputText += text;
				for (const frame of Bun.JSONL.parse(text) as Array<Record<string, unknown>>) {
					if (frame.type === "prompt" && typeof frame.id === "string" && typeof frame.message === "string") {
						const value = answers.get(frame.message);
						if (value !== undefined) input.write(answer(frame.id, value));
					}
				}
				callback();
			},
		});
		const storage = fakeStorage(async ctrl => {
			ctrl.onProgress?.("authenticating");
			ctrl.onAuth({
				url: "https://idp.example/authorize?state=abc",
				launchUrl: "http://127.0.0.1:4545/launch",
				instructions: "Continue in the browser",
			});
			const email = await ctrl.onPrompt({ message: "Email", placeholder: "you@example.test", secret: true });
			const consent = await ctrl.onPrompt({
				message: "Accept the risk?",
				placeholder: "yes",
				riskAcknowledgement: true,
			});
			expect(consent).toBe("yes");
			return { type: "oauth", email, accountId: "acct_1", orgName: "Acme", orgId: "org_1" };
		});
		const previousExitCode = process.exitCode;
		process.exitCode = 0;
		try {
			await runAuthLiteLogin("anthropic", { control: true, storage, input, output });
			expect(process.exitCode ?? 0).toBe(0);
		} finally {
			process.exitCode = previousExitCode;
			input.end();
		}
		expect(frames(outputText)).toEqual([
			{ v: 1, type: "progress", message: "authenticating" },
			{
				v: 1,
				type: "auth",
				url: "https://idp.example/authorize?state=abc",
				launchUrl: "http://127.0.0.1:4545/launch",
				instructions: "Continue in the browser",
			},
			{ v: 1, type: "prompt", id: "p1", message: "Email", placeholder: "you@example.test", secret: true },
			{ v: 1, type: "prompt", id: "p2", message: "Accept the risk?", placeholder: "yes", risk: true },
			{
				v: 1,
				type: "result",
				identity: { email: "dev@example.test", accountId: "acct_1", orgName: "Acme", orgId: "org_1" },
			},
		]);
	});

	test("offers manualCode to non-paste-code providers through the control presentation", async () => {
		const input = new PassThrough();
		let outputText = "";
		const output = new Writable({
			write(chunk: Buffer, _encoding, callback) {
				const text = chunk.toString("utf8");
				outputText += text;
				for (const frame of Bun.JSONL.parse(text) as Array<Record<string, unknown>>) {
					if (frame.type === "prompt" && typeof frame.id === "string") {
						input.write(answer(frame.id, "pasted-code"));
					}
				}
				callback();
			},
		});
		const storage = fakeStorage(async ctrl => {
			expect(typeof ctrl.onManualCodeInput).toBe("function");
			const code = await ctrl.onManualCodeInput?.();
			return { type: "oauth", email: `${code}@example.test` };
		});
		const previousExitCode = process.exitCode;
		process.exitCode = 0;
		try {
			await runAuthLiteLogin("antigravity-cli", { control: true, storage, input, output });
			expect(process.exitCode ?? 0).toBe(0);
		} finally {
			process.exitCode = previousExitCode;
			input.end();
		}
		expect(frames(outputText)).toEqual([
			{
				v: 1,
				type: "prompt",
				id: "p1",
				message: "Paste the address from your browser (or the code it shows):",
				manualCode: true,
			},
			{ v: 1, type: "result", identity: { email: "pasted-code@example.test" } },
		]);
	});

	test("reports flow failures as a JSON error frame with a non-zero exit code", async () => {
		const output = new CaptureWriter();
		const storage = fakeStorage(async () => {
			throw new Error("provider denied");
		});
		const previousExitCode = process.exitCode;
		process.exitCode = 0;
		try {
			await runAuthLiteLogin("anthropic", { control: true, storage, input: new PassThrough(), output });
			expect(process.exitCode).toBe(1);
		} finally {
			process.exitCode = previousExitCode;
		}
		expect(frames(output.text)).toEqual([{ v: 1, type: "error", message: "provider denied" }]);
	});

	test("reports an unknown provider as a JSON error frame", async () => {
		const output = new CaptureWriter();
		const previousExitCode = process.exitCode;
		process.exitCode = 0;
		try {
			await runAuthLiteLogin("no-such-provider-xyz", {
				control: true,
				input: new PassThrough(),
				output,
			});
			expect(process.exitCode).toBe(1);
		} finally {
			process.exitCode = previousExitCode;
		}
		const [frame] = frames(output.text);
		expect(frame?.type).toBe("error");
		expect(String(frame?.message)).toContain("Unknown OAuth provider");
	});
});
