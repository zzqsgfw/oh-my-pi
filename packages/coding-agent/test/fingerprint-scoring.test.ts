import { describe, expect, test } from "bun:test";
import { alignScoredDiagnostics, repliesForScoring } from "../src/stats/fingerprint-probe";

const overload =
	"Codex error event: Our servers are currently overloaded. Please try again later. (code=server_is_overloaded) retry-after-ms=375000";

describe("fingerprint scoring inputs", () => {
	test("sends the whole reply, including numbers past the requested count", () => {
		const text = Array.from({ length: 400 }, (_, index) => String(index + 1)).join(", ");
		const scored = repliesForScoring([{ status: "fulfilled", value: { text, expected_count: 319 } }]);
		expect(scored.replies).toEqual([{ text, expected_count: 319 }]);
		expect(scored.replies[0]?.text.split(", ").length).toBe(400);
		expect(scored.error).toBeNull();
	});

	test("keeps finished replies when another challenge is refused", () => {
		const scored = repliesForScoring([
			{ status: "fulfilled", value: { text: "1, 2, 3", expected_count: 3 } },
			{ status: "rejected", reason: new Error(overload) },
			{ status: "fulfilled", value: { text: "4, 5, 6", expected_count: 3 } },
		]);
		expect(scored.replies.map(reply => reply.text)).toEqual(["1, 2, 3", "4, 5, 6"]);
		expect(scored.error).toBe(overload);
	});

	test("puts scored diagnostics back on the challenges that answered", () => {
		const settled = [
			{ status: "fulfilled" as const, value: { text: "1", expected_count: 320 } },
			{ status: "rejected" as const, reason: new Error("usage policy") },
			{ status: "fulfilled" as const, value: { text: "2", expected_count: 315 } },
		];
		const aligned = alignScoredDiagnostics(
			[
				{ index: 0, parsed_numbers: 319 },
				{ index: 1, parsed_numbers: 300 },
			],
			settled,
		);
		expect(aligned.map(row => row.index)).toEqual([0, 2]);
	});

	test("reports the upstream refusal when every challenge failed", () => {
		const scored = repliesForScoring([{ status: "rejected", reason: new Error(overload) }]);
		expect(scored.replies).toEqual([]);
		expect(scored.error).toBe(overload);
	});
});
