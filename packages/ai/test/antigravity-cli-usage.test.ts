import { describe, expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { antigravityCliUsageProvider, parseAgyUsagePayload } from "../src/usage/antigravity-cli";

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

test.skipIf(process.platform === "win32" || !Bun.which("setsid"))(
	"runs agy usage without a controlling tty",
	async () => {
		const root = await fs.mkdtemp(path.join(os.tmpdir(), "agy-usage-test-"));
		const marker = path.join(root, "tty");
		const fake = path.join(root, "agy");
		const report = {
			status: "SUCCESS",
			command: {
				name: "usage",
				data: { groups: [{ name: "G", buckets: [{ id: "w", name: "W", remaining_fraction: 0.5 }] }] },
			},
		};
		await Bun.write(
			fake,
			`#!/bin/sh
{ [ -t 0 ] && echo stdin-tty; } > "${marker}"
if (exec 3</dev/tty) 2>/dev/null; then echo dev-tty >> "${marker}"; fi
cat <<'JSON'
${JSON.stringify(report)}
JSON
`,
		);
		await fs.chmod(fake, 0o755);
		const old = process.env.PI_AGY_PATH;
		process.env.PI_AGY_PATH = fake;
		try {
			const result = await antigravityCliUsageProvider.fetchUsage(
				{ provider: "antigravity-cli", credential: { type: "oauth", accessToken: "test" } },
				{ fetch, logger: { debug() {}, warn() {} } },
			);
			expect(result?.provider).toBe("antigravity-cli");
			expect((await Bun.file(marker).text()).trim()).toBe("");
		} finally {
			if (old === undefined) delete process.env.PI_AGY_PATH;
			else process.env.PI_AGY_PATH = old;
			await fs.rm(root, { recursive: true, force: true });
		}
	},
);
