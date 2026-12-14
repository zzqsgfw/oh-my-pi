import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { getProviderWindowStats } from "@oh-my-pi/omp-stats/aggregator";
import {
	computeUsageWindowStats,
	fetchUsageData,
	mergeUsageRows,
	readUsageSidecarSnapshots,
	usageSidecarDir,
	usageSidecarFingerprint,
	type UsageSnapshotRow,
} from "@oh-my-pi/omp-stats/usage-windows";
import { installStatsTestIsolation } from "./helpers/temp-agent";

// Redirects the stats DB and PI_CODING_AGENT_DIR into a per-test TempDir.
installStatsTestIsolation("pi-stats-usage-sidecar-");

const T0 = Date.UTC(2026, 10, 2, 9, 0, 0);
const MINUTE = 60_000;
const BROKER_ENV = ["OMP_AUTH_BROKER_URL", "OMP_AUTH_BROKER_TOKEN"] as const;
let savedBrokerEnv: Record<string, string | undefined> = {};

beforeEach(() => {
	savedBrokerEnv = {};
	for (const key of BROKER_ENV) {
		savedBrokerEnv[key] = process.env[key];
		delete process.env[key];
	}
});

afterEach(() => {
	for (const key of BROKER_ENV) {
		const value = savedBrokerEnv[key];
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});

function writeSidecar(name: string, value: unknown, mtimeMs?: number): string {
	const dir = usageSidecarDir();
	fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
	const file = path.join(dir, name);
	fs.writeFileSync(file, typeof value === "string" ? value : `${JSON.stringify(value)}\n`);
	if (mtimeMs !== undefined) fs.utimesSync(file, new Date(mtimeMs), new Date(mtimeMs));
	return file;
}

/** Legal host-uk usage.snapshot event; overrides replace top-level fields. */
function snapshotEvent(overrides: Record<string, unknown> = {}) {
	return {
		v: 1,
		event: "usage.snapshot",
		provider: "host-uk",
		fetchedAt: T0,
		account: { email: "uk@example.test", accountId: "acct-uk" },
		limits: [
			{
				id: "monthly",
				label: "Monthly",
				window: { id: "month", label: "Monthly", resetsAt: T0 + 30 * MINUTE },
				usedFraction: 0.61,
				status: "ok",
			},
		],
		...overrides,
	};
}

describe("usageSidecarDir", () => {
	it("resolves the agent dir exactly like the remote-models extension", () => {
		expect(usageSidecarDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "/srv/agent" })).toBe(
			"/srv/agent/provider-events/usage",
		);
		expect(usageSidecarDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "~/agent" })).toBe(
			"/home/u/agent/provider-events/usage",
		);
		expect(usageSidecarDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "agent" })).toBe(
			"/home/u/agent/provider-events/usage",
		);
		expect(usageSidecarDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "~" })).toBe("/home/u/provider-events/usage");
		expect(usageSidecarDir({ HOME: "/home/u" })).toBe("/home/u/.omp/agent/provider-events/usage");
	});
});

describe("readUsageSidecarSnapshots", () => {
	it("maps a host-uk monthly snapshot into rows, insights and series", async () => {
		writeSidecar("usage-uk.json", snapshotEvent());

		const rows = await readUsageSidecarSnapshots(0);
		expect(rows).toEqual([
			{
				recordedAt: T0,
				provider: "host-uk",
				accountKey: "acct-uk",
				email: "uk@example.test",
				accountId: "acct-uk",
				limitId: "monthly",
				label: "Monthly",
				windowLabel: "Monthly",
				usedFraction: 0.61,
				status: "ok",
			},
		]);

		const computed = computeUsageWindowStats(rows, new Map());
		expect(computed.windowInsights).toEqual([
			expect.objectContaining({ provider: "host-uk", windowLabel: "Monthly", latestUsedFraction: 0.61 }),
		]);
		expect(computed.usageSeries).toEqual([
			expect.objectContaining({ provider: "host-uk", accountLabel: "uk@example.test" }),
		]);
		expect(computed.usageSeries[0].points.map(point => point.usedFraction)).toEqual([0.61]);

		const stats = await getProviderWindowStats("all", "host-uk");
		expect(stats.windowInsights.map(insight => [insight.provider, insight.latestUsedFraction])).toEqual([
			["host-uk", 0.61],
		]);
		expect(stats.usageSeries.map(series => series.provider)).toEqual(["host-uk"]);
	});

	it("merges the same email recorded with and without an accountId", async () => {
		writeSidecar(
			"with-id.json",
			snapshotEvent({
				account: { email: "user@example.test", accountId: "acct-1" },
				fetchedAt: T0,
			}),
		);
		writeSidecar(
			"email-only.json",
			snapshotEvent({
				account: { email: "user@example.test" },
				fetchedAt: T0 + MINUTE,
			}),
		);
		const rows = await readUsageSidecarSnapshots(0);
		expect(rows.map(row => row.accountKey)).toEqual(["acct-1", "acct-1"]);
		const computed = computeUsageWindowStats(rows, new Map());
		expect(computed.windowInsights[0]?.accounts).toBe(1);
	});

	it("composite provider rows supersede their legacy bare parent", async () => {
		writeSidecar("legacy-uk.json", snapshotEvent());
		writeSidecar("agy.json", snapshotEvent({ provider: "host-uk/antigravity-cli", fetchedAt: T0 + MINUTE }));
		writeSidecar("ultra.json", snapshotEvent({ provider: "host-uk/google-ai-ultra", fetchedAt: T0 + 2 * MINUTE }));

		const rows = await readUsageSidecarSnapshots(0);
		expect(rows.map(row => row.provider).sort()).toEqual(["host-uk/antigravity-cli", "host-uk/google-ai-ultra"]);
	});

	it("derives the account key from accountId, then email, then credentialId", async () => {
		writeSidecar("usage-id.json", snapshotEvent({ account: { accountId: "acct-id", email: "e@example.test" } }));
		writeSidecar(
			"usage-email.json",
			snapshotEvent({
				fetchedAt: T0 + MINUTE,
				account: { email: "e@example.test" },
				limits: [{ id: "l", label: "L" }],
			}),
		);
		writeSidecar(
			"usage-cred.json",
			snapshotEvent({
				fetchedAt: T0 + 2 * MINUTE,
				account: { credentialId: -7 },
				limits: [{ id: "l", label: "L" }],
			}),
		);
		const rows = await readUsageSidecarSnapshots(0);
		expect(rows.map(row => row.accountKey)).toEqual(["acct-id", "acct-id", "-7"]);
		expect(rows.map(row => row.windowLabel)).toEqual(["Monthly", null, null]);
	});

	it("ignores corrupt, oversized, body-shaped, unknown-field and out-of-range files", async () => {
		writeSidecar("usage-good.json", snapshotEvent());
		writeSidecar("usage-bad-json.json", "{not json");
		writeSidecar("usage-body.json", snapshotEvent({ body: "never persisted" }));
		writeSidecar("usage-body-nested.json", snapshotEvent({ account: { email: "a@example.test", content: "x" } }));
		writeSidecar("usage-unknown.json", snapshotEvent({ note: "newer schema" }));
		writeSidecar("usage-bad-fraction.json", snapshotEvent({ limits: [{ id: "l", label: "L", usedFraction: -0.1 }] }));
		writeSidecar("usage-bad-status.json", snapshotEvent({ limits: [{ id: "l", label: "L", status: "fine" }] }));
		writeSidecar("usage-bad-window.json", snapshotEvent({ limits: [{ id: "l", label: "L", window: "Month" }] }));
		writeSidecar("usage-huge.json", snapshotEvent({ padding: "x".repeat(70 * 1024) }));
		writeSidecar("usage-not-json.txt", snapshotEvent());

		const rows = await readUsageSidecarSnapshots(0);
		expect(rows).toHaveLength(1);
		expect(rows[0]).toMatchObject({ provider: "host-uk", usedFraction: 0.61 });
	});

	it("dedupes identical rows across files, sorts oldest first and honors sinceMs", async () => {
		writeSidecar(
			"usage-late.json",
			snapshotEvent({ fetchedAt: T0 + MINUTE, limits: [{ id: "monthly", label: "Monthly", usedFraction: 0.7 }] }),
		);
		writeSidecar(
			"usage-early.json",
			snapshotEvent({ fetchedAt: T0, limits: [{ id: "monthly", label: "Monthly", usedFraction: 0.61 }] }),
		);
		writeSidecar(
			"usage-early-copy.json",
			snapshotEvent({ fetchedAt: T0, limits: [{ id: "monthly", label: "Monthly", usedFraction: 0.61 }] }),
		);

		const rows = await readUsageSidecarSnapshots(0);
		expect(rows.map(row => row.usedFraction)).toEqual([0.61, 0.7]);
		expect(await readUsageSidecarSnapshots(T0 + 1)).toEqual([
			expect.objectContaining({ recordedAt: T0 + MINUTE, usedFraction: 0.7 }),
		]);
	});

	it("falls back to the file mtime when fetchedAt is missing or invalid", async () => {
		const file = writeSidecar("usage-mtime.json", snapshotEvent({ fetchedAt: "yesterday" }), T0 + 5 * MINUTE);
		const mtimeMs = fs.statSync(file).mtimeMs;
		const rows = await readUsageSidecarSnapshots(0);
		expect(rows).toHaveLength(1);
		expect(rows[0].recordedAt).toBe(mtimeMs);
	});
});

describe("mergeUsageRows", () => {
	const row = (recordedAt: number, usedFraction: number, provider = "prov-a"): UsageSnapshotRow => ({
		recordedAt,
		provider,
		accountKey: "acct",
		email: null,
		accountId: null,
		limitId: "5h",
		label: "5h",
		windowLabel: "5h",
		usedFraction,
		status: null,
	});

	it("dedupes by identity across sources and sorts by recordedAt", () => {
		expect(mergeUsageRows([row(T0 + 1, 0.2)], [row(T0, 0.1), row(T0 + 1, 0.9)])).toEqual([
			row(T0, 0.1),
			row(T0 + 1, 0.2),
		]);
	});
});

describe("fetchUsageData sidecar merge", () => {
	it("merges sidecar rows into the local branch", async () => {
		writeSidecar("usage-uk.json", snapshotEvent());
		const snapshot = await fetchUsageData(0);
		expect(snapshot.rows.map(row => row.provider)).toEqual(["host-uk"]);
		expect(snapshot.fleetTokensByProvider).toBeNull();
	});

	it("merges sidecar rows into the broker branch and the fallback", async () => {
		writeSidecar("usage-uk.json", snapshotEvent());
		const brokerEntry = {
			recordedAt: T0 + MINUTE,
			provider: "host-uk",
			accountKey: "acct-broker",
			limitId: "monthly",
			label: "Monthly",
			windowLabel: "Monthly",
			usedFraction: 0.2,
			status: "ok",
		};
		const server = Bun.serve({
			port: 0,
			fetch(request) {
				const url = new URL(request.url);
				if (url.pathname === "/v1/usage/history") {
					return Response.json({ generatedAt: T0, entries: [brokerEntry] });
				}
				if (url.pathname === "/v1/usage/clients") {
					return Response.json({
						generatedAt: T0,
						clients: [
							{
								installId: "install-1",
								firstSeen: T0,
								lastSeen: T0,
								providers: [
									{
										provider: "host-uk",
										requests: 1,
										inputTokens: 10,
										outputTokens: 20,
										cacheReadTokens: 3,
										cacheWriteTokens: 4,
										costUsd: 0,
									},
								],
							},
						],
					});
				}
				return new Response("missing", { status: 404 });
			},
		});
		try {
			process.env.OMP_AUTH_BROKER_URL = `http://127.0.0.1:${server.port}`;
			process.env.OMP_AUTH_BROKER_TOKEN = "test-token";
			const snapshot = await fetchUsageData(0);
			expect(snapshot.rows.map(row => row.accountKey).sort()).toEqual(["acct-broker", "acct-uk"]);
			// Fleet tokens keep their broker behavior while sidecar rows are merged in.
			expect(snapshot.fleetTokensByProvider?.get("host-uk")).toBe(37);
		} finally {
			server.stop(true);
		}

		// Broker unreachable: local fallback must still carry the sidecar rows.
		process.env.OMP_AUTH_BROKER_URL = "http://127.0.0.1:1";
		const fallback = await fetchUsageData(0);
		expect(fallback.rows.map(row => row.provider)).toEqual(["host-uk"]);
		expect(fallback.fleetTokensByProvider).toBeNull();
	});
});

describe("usage cache fingerprint", () => {
	it("changes when a snapshot arrives and refreshes cached window stats", async () => {
		writeSidecar(
			"usage-1.json",
			snapshotEvent({ fetchedAt: T0, limits: [{ id: "monthly", label: "Monthly", usedFraction: 0.61 }] }),
		);
		const before = await usageSidecarFingerprint();
		const first = await getProviderWindowStats("all", "host-uk");
		expect(first.windowInsights[0]?.latestUsedFraction).toBe(0.61);

		writeSidecar(
			"usage-2.json",
			snapshotEvent({
				fetchedAt: T0 + MINUTE,
				limits: [{ id: "monthly", label: "Monthly", usedFraction: 0.72 }],
			}),
		);
		const after = await usageSidecarFingerprint();
		expect(after).not.toBe(before);

		const second = await getProviderWindowStats("all", "host-uk");
		expect(second.windowInsights[0]?.latestUsedFraction).toBe(0.72);
		expect(second.usageSeries[0]?.points.map(point => point.usedFraction)).toEqual([0.61, 0.72]);
	});
});
