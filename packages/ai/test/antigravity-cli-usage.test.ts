import { describe, expect, test } from "bun:test";
import { parseAgyUsagePayload } from "../src/usage/antigravity-cli";

const payload = {
	status: "SUCCESS",
	command: {
		name: "usage",
		data: {
			groups: [
				{
					name: "Gemini Models",
					description: "Gemini 4 Neon, Gemini 4 Carbon",
					buckets: [
						{
							id: "gemini-weekly",
							name: "Weekly Limit Remaining",
							description: "Weekly quota",
							window: "weekly",
							remaining_fraction: 0.98,
							reset_time: "2026-12-14T05:28:22Z",
						},
						{
							id: "gemini-5h",
							name: "Five Hour Limit Remaining",
							window: "5h",
							remaining_fraction: 0.25,
							reset_time: "2026-12-07T10:28:22Z",
						},
					],
				},
			],
		},
	},
};

describe("parseAgyUsagePayload", () => {
	test("maps each bucket to a remaining usage limit", () => {
		const report = parseAgyUsagePayload(payload);
		expect(report?.provider).toBe("antigravity-cli");
		expect(report?.limits).toHaveLength(2);
		const [weekly, fiveHour] = report!.limits;
		expect(weekly).toMatchObject({
			id: "antigravity-cli:Gemini Models:gemini-weekly",
			label: "Gemini Models",
			status: "ok",
			window: { id: "gemini-weekly", label: "Weekly Limit Remaining", durationMs: 604_800_000 },
		});
		expect(weekly!.amount.usedFraction).toBeCloseTo(0.02);
		expect(weekly!.amount.remainingFraction).toBeCloseTo(0.98);
		expect(weekly!.amount.unit).toBe("percent");
		expect(fiveHour!.amount.usedFraction).toBeCloseTo(0.75);
		expect(fiveHour!.amount.remainingFraction).toBeCloseTo(0.25);
		expect(fiveHour!.status).toBe("ok");
		expect(fiveHour!.window?.resetsAt).toBe(Date.parse("2026-12-07T10:28:22Z"));
	});

	test("rejects an unsuccessful or empty payload", () => {
		expect(parseAgyUsagePayload({ status: "ERROR" })).toBeNull();
		expect(parseAgyUsagePayload({ status: "SUCCESS", command: { data: { groups: [] } } })).toBeNull();
	});
});
