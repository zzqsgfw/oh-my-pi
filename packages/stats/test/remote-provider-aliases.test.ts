import { describe, expect, it, afterEach } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { closeDb, initDb, insertMessageStats, insertToolCalls, insertUserMessageStats } from "@oh-my-pi/omp-stats/db";
import { parseSessionFile } from "@oh-my-pi/omp-stats/parser";
import {
	buildStatsProviderAliases,
	catalogProviderFor,
	EMPTY_STATS_PROVIDER_ALIASES,
	loadStatsProviderAliases,
	normalizeStatsProvider,
	providerAliasSignature,
	setStatsProviderAliasesForTesting,
	statsProviderEventsDir,
} from "@oh-my-pi/omp-stats/remote-provider-aliases";
import type { MessageStatsInput } from "@oh-my-pi/omp-stats/types";
import { getSessionsDir } from "@oh-my-pi/pi-utils";
import { installStatsTestIsolation } from "./helpers/temp-agent";

installStatsTestIsolation("pi-stats-provider-alias-");

const T0 = Date.UTC(2026, 11, 1, 10, 0, 0);
const ZERO_COST = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 };
const USAGE = { input: 10, output: 5, cacheRead: 0, cacheWrite: 0, totalTokens: 15, cost: ZERO_COST };
const ALIASES = buildStatsProviderAliases(["host-uk/antigravity-cli", "host-uk/google-ai-ultra"]);

afterEach(() => {
	setStatsProviderAliasesForTesting(null);
});

describe("normalizeStatsProvider", () => {
	it("folds an upstream with exactly one composite into that composite", () => {
		expect(normalizeStatsProvider("antigravity-cli", "gemini-4-neon", ALIASES)).toBe("host-uk/antigravity-cli");
		expect(normalizeStatsProvider("google-ai-ultra", "gemini-4-hydrogen", ALIASES)).toBe("host-uk/google-ai-ultra");
	});

	it("leaves an upstream ambiguous across remotes alone", () => {
		const ambiguous = buildStatsProviderAliases(["host-uk/antigravity-cli", "host-de/antigravity-cli"]);
		expect(normalizeStatsProvider("antigravity-cli", "gemini-4-neon", ambiguous)).toBe("antigravity-cli");
		// The remote-base rule is still exact: the full composite was seen.
		expect(normalizeStatsProvider("host-uk", "antigravity-cli/gemini-4-neon", ambiguous)).toBe(
			"host-uk/antigravity-cli",
		);
	});

	it("resolves a remote base plus `<upstream>/<model>` from the model prefix", () => {
		expect(normalizeStatsProvider("host-uk", "google-ai-ultra/gemini-4-neon", ALIASES)).toBe(
			"host-uk/google-ai-ultra",
		);
		// The roster is gateway-qualified even before a usage sidecar names it.
		expect(normalizeStatsProvider("host-uk", "google/gemini-4-hydrogen", ALIASES)).toBe("host-uk/google");
		expect(normalizeStatsProvider("host-uk", "gemini-4-neon", ALIASES)).toBe("host-uk");
		expect(normalizeStatsProvider("host-uk", null, ALIASES)).toBe("host-uk");
	});

	it("prices a composite label as its upstream in catalog lookups", () => {
		expect(catalogProviderFor("host-uk/antigravity-cli", ALIASES)).toBe("antigravity-cli");
		expect(catalogProviderFor("anthropic", ALIASES)).toBe("anthropic");
		expect(catalogProviderFor("other-remote/antigravity-cli", ALIASES)).toBe("other-remote/antigravity-cli");
	});

	it("keeps composite and unrelated providers unchanged", () => {
		expect(normalizeStatsProvider("host-uk/antigravity-cli", "gemini-4-neon", ALIASES)).toBe(
			"host-uk/antigravity-cli",
		);
		expect(normalizeStatsProvider("anthropic", "claude-fable-5", ALIASES)).toBe("anthropic");
		expect(normalizeStatsProvider("antigravity-cli", "gemini-4-neon", EMPTY_STATS_PROVIDER_ALIASES)).toBe(
			"antigravity-cli",
		);
	});
});

describe("loadStatsProviderAliases", () => {
	it("reads composites from usage snapshots and ignores malformed files", () => {
		const home = fs.mkdtempSync(path.join(os.tmpdir(), "omp-alias-usage-"));
		try {
			const usageDir = path.join(home, ".omp", "agent", "provider-events", "usage");
			fs.mkdirSync(usageDir, { recursive: true });
			for (const provider of ["host-uk/antigravity-cli", "host-uk/google-ai-ultra", "host-uk"]) {
				fs.writeFileSync(
					path.join(usageDir, `${provider.replace(/\//g, "-")}.json`),
					JSON.stringify({ v: 1, event: "usage.snapshot", provider, fetchedAt: 1, account: {}, limits: [] }),
				);
			}
			fs.writeFileSync(path.join(usageDir, "broken.json"), "{not json");

			const aliases = loadStatsProviderAliases({ HOME: home });
			expect([...aliases.compositeProviders].sort()).toEqual(["host-uk/antigravity-cli", "host-uk/google-ai-ultra"]);
			expect([...aliases.remoteBases]).toEqual(["host-uk"]);
			expect(aliases.upstreamToComposite.get("antigravity-cli")).toBe("host-uk/antigravity-cli");
			expect(normalizeStatsProvider("google-ai-ultra", null, aliases)).toBe("host-uk/google-ai-ultra");
		} finally {
			fs.rmSync(home, { recursive: true, force: true });
		}
	});

	it("falls back to request sidecars when usage snapshots carry no composite", () => {
		const home = fs.mkdtempSync(path.join(os.tmpdir(), "omp-alias-request-"));
		try {
			const eventsDir = path.join(home, ".omp", "agent", "provider-events");
			fs.mkdirSync(path.join(eventsDir, "usage"), { recursive: true });
			fs.writeFileSync(
				path.join(eventsDir, "usage", "bare.json"),
				JSON.stringify({
					v: 1,
					event: "usage.snapshot",
					provider: "host-uk",
					fetchedAt: 1,
					account: {},
					limits: [],
				}),
			);
			fs.writeFileSync(
				path.join(eventsDir, "req.json"),
				JSON.stringify({ v: 1, event: "request.end", provider: "host-uk/antigravity-cli", model: "gemini-4-neon" }),
			);

			const aliases = loadStatsProviderAliases({ HOME: home });
			expect(aliases.upstreamToComposite.get("antigravity-cli")).toBe("host-uk/antigravity-cli");
		} finally {
			fs.rmSync(home, { recursive: true, force: true });
		}
	});

	it("returns an empty alias set when the sidecar directory is missing", () => {
		const home = path.join(os.tmpdir(), "omp-alias-missing-does-not-exist");
		const aliases = loadStatsProviderAliases({ HOME: home });
		expect(aliases.compositeProviders.size).toBe(0);
		expect(normalizeStatsProvider("antigravity-cli", "gemini-4-neon", aliases)).toBe("antigravity-cli");
	});

	it("resolves the events directory like the relay writer", () => {
		expect(statsProviderEventsDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "/srv/agent" })).toBe(
			"/srv/agent/provider-events",
		);
		expect(statsProviderEventsDir({ HOME: "/home/u", PI_CODING_AGENT_DIR: "~/agent" })).toBe(
			"/home/u/agent/provider-events",
		);
		expect(statsProviderEventsDir({ HOME: "/home/u" })).toBe("/home/u/.omp/agent/provider-events");
	});
});

describe("parser provider normalisation", () => {
	function assistantEntry(id: string, provider: string, model: string, stopReason = "stop"): string {
		return JSON.stringify({
			type: "message",
			id,
			timestamp: new Date(T0).toISOString(),
			message: {
				role: "assistant",
				content: [],
				api: "google-interactions",
				provider,
				model,
				usage: USAGE,
				stopReason,
				timestamp: T0,
			},
		});
	}

	it("rewrites provider spellings but never the model", async () => {
		setStatsProviderAliasesForTesting(ALIASES);
		const file = path.join(getSessionsDir(), "--tmp--provider-alias", "session.jsonl");
		fs.mkdirSync(path.dirname(file), { recursive: true });
		await Bun.write(
			file,
			`${[
				assistantEntry("upstream", "antigravity-cli", "gemini-4-neon"),
				assistantEntry("base", "host-uk", "google-ai-ultra/gemini-4-neon", "error"),
				assistantEntry("unknown", "host-uk", "google/gemini-4-hydrogen", "error"),
			].join("\n")}\n`,
		);

		const result = await parseSessionFile(file);
		const byId = new Map(result.stats.map(stats => [stats.entryId, stats]));
		expect(byId.get("upstream")).toMatchObject({
			provider: "host-uk/antigravity-cli",
			model: "gemini-4-neon",
		});
		expect(byId.get("base")).toMatchObject({
			provider: "host-uk/google-ai-ultra",
			model: "google-ai-ultra/gemini-4-neon",
		});
		expect(byId.get("unknown")).toMatchObject({
			provider: "host-uk/google",
			model: "google/gemini-4-hydrogen",
		});
	});
});

describe("remote provider alias backfill", () => {
	const message = (entryId: string, provider: string, model: string): MessageStatsInput => ({
		sessionFile: `/tmp/alias-${entryId}.jsonl`,
		entryId,
		folder: "/tmp/project",
		model,
		provider,
		api: "google-interactions",
		timestamp: T0,
		duration: 1000,
		ttft: 100,
		stopReason: "stop",
		errorMessage: null,
		usage: USAGE,
		agentType: "main",
	});

	it("rewrites stored messages, user messages and tool calls once per alias snapshot", async () => {
		setStatsProviderAliasesForTesting(ALIASES);
		const first = await initDb();
		insertMessageStats([
			message("m-upstream", "antigravity-cli", "gemini-4-neon"),
			message("m-base", "host-uk", "google-ai-ultra/gemini-4-neon"),
			message("m-unknown", "host-uk", "google/gemini-4-hydrogen"),
			message("m-composite", "host-uk/antigravity-cli", "gemini-4-neon"),
		]);
		expect(
			insertUserMessageStats([
				{
					sessionFile: "/tmp/alias-user.jsonl",
					entryId: "u1",
					folder: "/tmp/project",
					timestamp: T0,
					model: "gemini-4-neon",
					provider: "antigravity-cli",
					chars: 10,
					words: 2,
					yelling: 0,
					profanity: 0,
					anguish: 0,
					negation: 0,
					repetition: 0,
					blame: 0,
					prose: "",
					proseHash: "",
				},
			]),
		).toBe(1);
		expect(
			insertToolCalls([
				{
					sessionFile: "/tmp/alias-tool.jsonl",
					entryId: "t1",
					toolCallId: "call-1",
					folder: "/tmp/project",
					toolName: "bash",
					model: "gemini-4-hydrogen",
					provider: "google-ai-ultra",
					timestamp: T0,
					agentType: "main",
					callsInTurn: 1,
					argsChars: 2,
				},
			]),
		).toBe(1);

		// Simulate a database written before the alias backfill existed.
		first.query("DELETE FROM meta WHERE key = ?").run("remote_provider_alias_v1");
		closeDb();
		const reopened = await initDb();

		const messages = reopened.query("SELECT entry_id, provider, model FROM messages ORDER BY entry_id").all() as {
			entry_id: string;
			provider: string;
			model: string;
		}[];
		expect(messages).toEqual([
			{
				entry_id: "m-base",
				provider: "host-uk/google-ai-ultra",
				model: "google-ai-ultra/gemini-4-neon",
			},
			{
				entry_id: "m-composite",
				provider: "host-uk/antigravity-cli",
				model: "gemini-4-neon",
			},
			{ entry_id: "m-unknown", provider: "host-uk/google", model: "google/gemini-4-hydrogen" },
			{ entry_id: "m-upstream", provider: "host-uk/antigravity-cli", model: "gemini-4-neon" },
		]);
		expect(reopened.query("SELECT provider FROM user_messages WHERE entry_id = 'u1'").get()).toEqual({
			provider: "host-uk/antigravity-cli",
		});
		expect(reopened.query("SELECT provider, model FROM tool_calls WHERE entry_id = 't1'").get()).toEqual({
			provider: "host-uk/google-ai-ultra",
			model: "gemini-4-hydrogen",
		});
		expect(reopened.query("SELECT value FROM meta WHERE key = ?").get("remote_provider_alias_v1")).toEqual({
			value: providerAliasSignature(ALIASES),
		});
		// The composite provider is still priced through its upstream catalog row.
		insertMessageStats([
			{
				...message("m-priced", "host-uk/antigravity-cli", "gemini-4-neon"),
				usage: { ...USAGE, input: 1000, output: 100, totalTokens: 1100 },
			},
		]);
		const priced = reopened.query("SELECT cost_total FROM messages WHERE entry_id = 'm-priced'").get() as {
			cost_total: number;
		};
		expect(priced.cost_total).toBeGreaterThan(0);
	});
});
