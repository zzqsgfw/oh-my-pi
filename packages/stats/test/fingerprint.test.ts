import { afterEach, describe, expect, test } from "bun:test";
import { startServer } from "../src/server";
import {
	fingerprintAccountsResponse,
	fingerprintEventsResponse,
	fingerprintRunResponse,
	fingerprintSelection,
	fingerprintStopResponse,
	fingerprintWaitText,
	setStatsFingerprintProvider,
	type FingerprintPage,
	type FingerprintProgress,
	type FingerprintReport,
	type StatsFingerprintProvider,
} from "../src/fingerprint";
import { installStatsTestIsolation } from "./helpers/temp-agent";

installStatsTestIsolation("@pi-stats-fingerprint-");

const PROGRESS = {
	stage: "sampling" as const,
	model: "gpt-6.2-sol",
	account: "a@example.com",
	note: "Challenge 1 returned 300 numbers.",
	challenges: [],
};

const REPORT: FingerprintReport = {
	model: "gpt-6.2-sol",
	account: "a@example.com",
	decision: "scored",
	prediction: "gpt-5.6-luna",
	score: 4.6,
	probability: 0.99,
	requestedRank: 8,
	requestedScore: 1.2,
	top: [{ model: "gpt-5.6-luna", score: 4.6, probability: 0.99 }],
	usedOutputs: 3,
	evidence: "ok",
	sequence: null,
	samples: [
		{
			index: 0,
			id: "en",
			prompt: "English",
			expected: 300,
			parsed: 300,
			minimum: 160,
			outOfRange: 0,
			accepted: true,
			elapsedMs: 1000,
			stopReason: "stop",
			outputTokens: 200,
			reasoningTokens: null,
			chars: 800,
			output: "1 2 3",
		},
	],
};

afterEach(() => {
	setStatsFingerprintProvider(undefined);
});

describe("fingerprint routes", () => {
	test("refuses to list logins when the dashboard has no sampler", async () => {
		const response = await fingerprintAccountsResponse();
		expect(response.status).toBe(503);
	});

	test("rejects a run that does not name a login and a model", async () => {
		setStatsFingerprintProvider(provider());
		const missingLogin = fingerprintRunResponse({ loginId: "  ", modelId: "m" }, new AbortController().signal);
		const missingModel = fingerprintRunResponse(
			{ loginId: "active:deepseek", modelId: " " },
			new AbortController().signal,
		);
		expect(missingLogin.status).toBe(400);
		expect(missingModel.status).toBe(400);
	});

	test("a later session follows the round already running, and closing the first page does not stop it", async () => {
		let release: () => void = () => {};
		let runs = 0;
		const gate = new Promise<void>(resolve => {
			release = resolve;
		});
		setStatsFingerprintProvider({
			...provider(),
			run: async (_target, options) => {
				runs += 1;
				options?.onProgress?.(PROGRESS);
				await gate;
				return REPORT;
			},
		});

		const firstAbort = new AbortController();
		const first = fingerprintRunResponse(
			{ loginId: "oauth:openai-codex:1", modelId: "gpt-6.2-sol" },
			firstAbort.signal,
		);
		const joined = fingerprintRunResponse(
			{ loginId: "active:deepseek", modelId: "deepseek-v4-flash" },
			new AbortController().signal,
		);
		expect(joined.status).toBe(200);
		expect(runs).toBe(1);
		firstAbort.abort();
		await first.body?.cancel();

		release();
		expect(await readEvents(joined)).toEqual([
			{ type: "progress", progress: PROGRESS },
			{ type: "report", report: REPORT },
		]);

		const later = fingerprintEventsResponse(new AbortController().signal);
		expect(await readEvents(later)).toEqual([
			{ type: "progress", progress: PROGRESS },
			{ type: "report", report: REPORT },
		]);
		const page = await fingerprintAccountsResponse();
		const body = (await page.json()) as { run: { active: boolean; report: FingerprintReport } };
		expect(body.run.active).toBe(false);
		expect(body.run.report.prediction).toBe("gpt-5.6-luna");
		expect(runs).toBe(1);
	});

	test("a refresh keeps the round's login instead of the first provider in the list", () => {
		const page: FingerprintPage = {
			logins: [
				{ id: "api_key:deepseek:1", provider: "deepseek", label: "API key", plan: null, priority: 0 },
				{
					id: "oauth:openai-codex:outlook",
					provider: "openai-codex",
					label: "ada@example.com",
					plan: "pro",
					priority: 99,
				},
			],
			models: [
				{ provider: "deepseek", id: "deepseek-flash" },
				{ provider: "openai-codex", id: "gpt-6.2-sol" },
			],
			run: {
				active: true,
				loginId: "oauth:openai-codex:outlook",
				modelId: null,
				progress: PROGRESS,
				report: null,
				error: null,
			},
		};
		expect(fingerprintSelection(page, { loginId: "", modelId: "" })).toEqual({
			loginId: "oauth:openai-codex:outlook",
			modelId: "gpt-6.2-sol",
		});
		page.run = { active: false, loginId: null, modelId: null, progress: null, report: null, error: null };
		expect(fingerprintSelection(page, { loginId: "", modelId: "" })).toEqual({
			loginId: "api_key:deepseek:1",
			modelId: "deepseek-flash",
		});
	});

	test("Stop aborts the round, and closing the page does not", async () => {
		let seen: AbortSignal | undefined;
		setStatsFingerprintProvider({
			...provider(),
			run: async (_target, options) => {
				seen = options?.signal;
				options?.onProgress?.(PROGRESS);
				await new Promise<void>((_resolve, reject) => {
					if (options?.signal?.aborted) {
						reject(new Error("Stopped."));
						return;
					}
					options?.signal?.addEventListener("abort", () => reject(new Error("Stopped.")), { once: true });
				});
				return REPORT;
			},
		});

		const pageSignal = new AbortController();
		const stream = fingerprintRunResponse(
			{ loginId: "oauth:openai-codex:1", modelId: "gpt-6.2-sol" },
			pageSignal.signal,
		);
		expect(seen?.aborted).toBe(false);
		pageSignal.abort();
		await stream.body?.cancel();
		expect(seen?.aborted).toBe(false);

		const stopped = fingerprintStopResponse();
		expect(stopped.status).toBe(200);
		expect(await stopped.json()).toEqual({ stopped: true });
		expect(seen?.aborted).toBe(true);
		await Bun.sleep(0);
		const later = fingerprintEventsResponse(new AbortController().signal);
		expect(await readEvents(later)).toEqual([
			{ type: "progress", progress: PROGRESS },
			{ type: "error", error: "Stopped." },
		]);
		expect((await fingerprintStopResponse().json()) as { stopped: boolean }).toEqual({ stopped: false });
	});

	test("says which model reply the page is waiting on", () => {
		const progress: FingerprintProgress = {
			stage: "sampling",
			model: "gpt-6.2-sol",
			account: "a@example.com",
			note: "stale",
			challenges: [
				{
					index: 0,
					id: "en",
					prompt: "English",
					expected: 300,
					state: "done",
					elapsedMs: 1000,
					stopReason: "stop",
					outputTokens: 10,
					reasoningTokens: null,
					parsed: 300,
					chars: 20,
					error: null,
					output: null,
					startedAt: 1,
				},
				{
					index: 1,
					id: "ja",
					prompt: "Japanese",
					expected: 307,
					state: "sampling",
					elapsedMs: null,
					stopReason: null,
					outputTokens: null,
					reasoningTokens: null,
					parsed: null,
					chars: null,
					error: null,
					output: null,
					startedAt: 2,
				},
				{
					index: 2,
					id: "ko",
					prompt: "Korean",
					expected: 332,
					state: "sampling",
					elapsedMs: null,
					stopReason: null,
					outputTokens: null,
					reasoningTokens: null,
					parsed: null,
					chars: null,
					error: null,
					output: null,
					startedAt: 3,
				},
			],
		};
		expect(fingerprintWaitText(progress)).toBe(
			"Waiting for gpt-6.2-sol on a@example.com to reply to challenges 2 and 3. 1 of 3 replies are back.",
		);
		progress.challenges[2] = {
			...progress.challenges[2],
			state: "failed",
			error: "Codex error event: overloaded",
		};
		expect(fingerprintWaitText(progress)).toBe(
			"Waiting for gpt-6.2-sol on a@example.com to reply to challenge 2. 1 of 3 replies are back. Challenge 3 failed: Codex error event: overloaded.",
		);
		progress.challenges[1] = {
			...progress.challenges[1],
			parsed: 1200,
			chars: 5000,
			stopReason: "streaming",
		};
		expect(fingerprintWaitText(progress)).toBe(
			"gpt-6.2-sol on a@example.com is still writing challenge 2. 1 of 3 replies are back. Challenge 2 already passed the requested count. Scoring starts when the model stops. Challenge 3 failed: Codex error event: overloaded.",
		);
	});

	test(
		"the stream stays open while the model replies are still pending",
		async () => {
			let release: () => void = () => {};
			const gate = new Promise<void>(resolve => {
				release = resolve;
			});
			setStatsFingerprintProvider({
				...provider(),
				run: async (_target, options) => {
					options?.onProgress?.(PROGRESS);
					await gate;
					return REPORT;
				},
			});
			const server = await startServer(0);
			try {
				const response = await fetch(`http://127.0.0.1:${server.port}/api/fingerprint`, {
					method: "POST",
					headers: { "Content-Type": "application/json", "X-Omp-Stats-Action": "1" },
					body: JSON.stringify({ loginId: "active:deepseek", modelId: "deepseek-v4-flash" }),
				});
				expect(response.status).toBe(200);
				const reader = response.body?.getReader();
				if (!reader) throw new Error("missing body");
				const decoder = new TextDecoder();
				let buffer = "";
				const readChunk = async (): Promise<"data" | "done"> => {
					try {
						const chunk = await reader.read();
						if (chunk.done) return "done";
						buffer += decoder.decode(chunk.value, { stream: true });
						return "data";
					} catch (error) {
						const message = error instanceof Error ? error.message : String(error);
						throw new Error(`stream closed while waiting: ${message}`, { cause: error });
					}
				};
				expect(await readChunk()).toBe("data");
				// Bun's default idle timeout is 10s and the socket actually resets around 12s.
				// Heartbeats must not be required for this window: the exemption has to cover a silent gap.
				const deadline = Date.now() + 15_000;
				while (Date.now() < deadline) {
					const step = await Promise.race([
						readChunk(),
						Bun.sleep(Math.max(0, deadline - Date.now())).then(() => "idle" as const),
					]);
					if (step === "done") throw new Error(`stream closed while waiting: ${buffer}`);
					if (step === "idle") break;
				}
				release();
				while ((await readChunk()) === "data") {
					// Drain the report and the close.
				}
				expect(buffer).toContain('"type":"report"');
				expect(buffer).not.toContain("Error in input stream");
			} finally {
				server.stop();
			}
		},
		{ timeout: 25_000 },
	);
});

async function readEvents(response: Response): Promise<unknown[]> {
	const text = await response.text();
	return text
		.split("\n\n")
		.map(frame => frame.trim())
		.filter(Boolean)
		.flatMap(frame => {
			const line = frame.split("\n").find(item => item.startsWith("data: "));
			if (!line) return [];
			return [JSON.parse(line.slice("data: ".length)) as unknown];
		});
}

function provider(): StatsFingerprintProvider {
	return {
		list: async () => ({ logins: [], models: [] }),
		run: async () => REPORT,
	};
}
