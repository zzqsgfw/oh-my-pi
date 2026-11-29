import { describe, expect, test } from "bun:test";
import type { Analysis } from "lmfpd-sdk";
import { shapeFingerprintReport } from "../src/stats/fingerprint-report";

function analysis(overrides: Partial<Analysis> = {}): Analysis {
	return {
		decision: "scored",
		prediction: "gpt-5.6-luna",
		prediction_name: "GPT-5.6 Luna",
		family_prediction: "gpt-5.6-luna",
		family_prediction_name: "GPT-5.6 Luna",
		results: [
			{
				model: "gpt-5.6-luna",
				display_name: "GPT-5.6 Luna",
				family: "gpt-5.6-luna",
				family_name: "GPT-5.6 Luna",
				score: 4.6,
				probability: 0.99,
			},
			{
				model: "gpt-6.2-sol",
				display_name: "GPT-6.2 Sol",
				family: "gpt-6.2-sol",
				family_name: "GPT-6.2 Sol",
				score: 1.2,
				probability: 0.001,
			},
		],
		ranking_score: 4.6,
		probability: 0.99,
		probability_status: "reference_calibrated",
		probability_scope: "reference-closed-set",
		calibration: null,
		used_outputs: 3,
		diagnostics: [
			{ index: 0, parsed_numbers: 300, minimum_numbers: 160, accepted: true, raw_out_of_range_count: 0 },
			{ index: 2, parsed_numbers: 10, minimum_numbers: 160, accepted: false, raw_out_of_range_count: 1 },
		],
		sequence: null,
		method: "reference",
		model_version: { base_sha256: "abc" },
		evidence: { insufficient: false, label: "ok", reason: "", threshold: null, method: "reference" },
		...overrides,
	};
}

describe("shapeFingerprintReport", () => {
	test("ranks the requested model and keeps challenge sizes on their diagnostic index", () => {
		const report = shapeFingerprintReport({
			modelId: "gpt-6.2-sol",
			account: "a@example.com",
			analysis: analysis(),
			expected: [316, 292, 332],
			observations: [
				{
					index: 2,
					id: "ko",
					prompt: "Korean",
					expected: 332,
					elapsedMs: 1200,
					stopReason: "stop",
					outputTokens: 400,
					reasoningTokens: 20,
					chars: 900,
					output: "9 9 9",
				},
			],
		});

		expect(report.prediction).toBe("gpt-5.6-luna");
		expect(report.requestedRank).toBe(2);
		expect(report.requestedScore).toBe(1.2);
		expect(report.top.map(row => row.model)).toEqual(["gpt-5.6-luna", "gpt-6.2-sol"]);
		expect(report.usedOutputs).toBe(3);
		expect(report.evidence).toBe("ok");
		expect(report.sequence).toBeNull();
		expect(report.samples).toEqual([
			{
				index: 0,
				id: "",
				prompt: "",
				expected: 316,
				parsed: 300,
				minimum: 160,
				outOfRange: 0,
				accepted: true,
				elapsedMs: null,
				stopReason: null,
				outputTokens: null,
				reasoningTokens: null,
				chars: null,
				output: null,
				error: null,
			},
			{
				index: 2,
				id: "ko",
				prompt: "Korean",
				expected: 332,
				parsed: 10,
				minimum: 160,
				outOfRange: 1,
				accepted: false,
				elapsedMs: 1200,
				stopReason: "stop",
				outputTokens: 400,
				reasoningTokens: 20,
				chars: 900,
				output: "9 9 9",
				error: null,
			},
		]);
	});

	test("scores a round when a middle challenge left a hole and keeps the refusal", () => {
		const observations: Parameters<typeof shapeFingerprintReport>[0]["observations"] = [];
		observations[0] = {
			index: 0,
			id: "en",
			prompt: "English",
			expected: 320,
			elapsedMs: 36_600,
			stopReason: "stop",
			outputTokens: 1024,
			reasoningTokens: 91,
			chars: 1531,
			output: "1 2 3",
		};
		observations[2] = {
			index: 2,
			id: "fr",
			prompt: "French",
			expected: 315,
			elapsedMs: 40_000,
			stopReason: "stop",
			outputTokens: 900,
			reasoningTokens: 10,
			chars: 1400,
			output: "4 5 6",
		};
		const report = shapeFingerprintReport({
			modelId: "gpt-6.2-sol",
			account: "a@example.com",
			analysis: analysis({
				diagnostics: [
					{ index: 0, parsed_numbers: 319, minimum_numbers: 176, accepted: true, raw_out_of_range_count: 0 },
					{ index: 2, parsed_numbers: 300, minimum_numbers: 173, accepted: true, raw_out_of_range_count: 0 },
				],
			}),
			expected: [320, 306, 315],
			observations,
			failures: [
				{
					index: 1,
					id: "mid",
					prompt: "Middle",
					expected: 306,
					elapsedMs: 21_000,
					error: "Codex error event: usage policy",
				},
			],
		});

		expect(report.samples.map(sample => sample.index)).toEqual([0, 1, 2]);
		expect(report.samples[0]?.prompt).toBe("English");
		expect(report.samples[1]?.error).toBe("Codex error event: usage policy");
		expect(report.samples[1]?.expected).toBe(306);
		expect(report.samples[2]?.prompt).toBe("French");
		expect(report.samples[2]?.expected).toBe(315);
	});

	test("reports a requested model the bank does not contain", () => {
		const report = shapeFingerprintReport({
			modelId: "not-a-model",
			account: "a@example.com",
			analysis: analysis(),
			expected: [],
		});

		expect(report.requestedRank).toBeNull();
		expect(report.requestedScore).toBeNull();
	});

	test("matches the requested id without caring about case", () => {
		const report = shapeFingerprintReport({
			modelId: "GPT-5.6-Luna",
			account: "a@example.com",
			analysis: analysis(),
			expected: [],
		});

		expect(report.requestedRank).toBe(1);
	});
});
