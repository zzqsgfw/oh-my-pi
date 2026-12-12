/**
 * Artificial Analysis metrics fetched from the public site.
 *
 * The model picker already gets intelligence scores from the bundled catalog,
 * but many provider/model rows have no score or only a stale one. AA publishes
 * the same metrics in the HTML of /models and /agents/coding-agents. Fetch that
 * HTML (no API key needed), cache it under ~/.omp/cache, and use it for rows
 * the catalog cannot score. The coding-agent page supplies cost per task; its
 * Coding Agent Index is intentionally not used for the brain badge.
 */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import * as path from "node:path";
import type { Model } from "@oh-my-pi/pi-catalog/types";

const MODELS_URL = "https://artificialanalysis.ai/models";
const AGENTS_URL = "https://artificialanalysis.ai/agents/coding-agents";
const CACHE_VERSION = 1;
const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 30_000;
const CACHE_PATH = path.join(homedir(), ".omp", "cache", "aa-metrics.json");
/**
 * Bun's test runner sets NODE_ENV=test. Tests must not read the developer's AA
 * cache or race the module-load refresh against the public AA site: both would
 * make model picker assertions depend on the host and the network. Production
 * behavior is unchanged; {@link refreshAaMetrics} stays callable explicitly.
 */
const TEST_MODE = process.env.NODE_ENV === "test";

const NEXT_PUSH = /self\.__next_f\.push\(\[1,("(?:\\.|[^"\\])*")\]\)/g;
const EFFORT_WORDS = /\b(max|xhigh|high|medium|low|default|fallback|preview|thinking|reasoning|non-reasoning)\b/g;

interface CostChoice {
	agentSlug?: string;
	provider?: string;
	cost: number;
	default: boolean;
	index: number;
}

interface CacheEntry {
	int?: number;
	costs?: CostChoice[];
}

interface MetricsCache {
	version: number;
	fetchedAt: number;
	entries: Record<string, CacheEntry>;
}

let cache: MetricsCache | undefined = loadCache();
let refreshing: Promise<void> | undefined;

/** Normalize an AA/omp model name into one lookup key. */
function normalize(value: string): string {
	return value
		.toLowerCase()
		.replace(/\([^)]*\)/g, " ")
		.replace(EFFORT_WORDS, " ")
		.replace(/[^a-z0-9]+/g, "");
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Decode the React Server Components payload embedded in a Next.js page. */
function decodeNextPayload(html: string): string {
	let payload = "";
	for (const match of html.matchAll(NEXT_PUSH)) {
		try {
			payload += JSON.parse(match[1]!) as string;
		} catch {
			// A malformed chunk must not discard the rest of the page.
		}
	}
	return payload;
}

/** Read one JSON array starting at `start`. */
function arrayAt(payload: string, start: number): unknown[] | undefined {
	let depth = 0;
	let quoted = false;
	let escaped = false;
	for (let i = start; i < payload.length; i++) {
		const char = payload[i]!;
		if (quoted) {
			if (escaped) escaped = false;
			else if (char === "\\") escaped = true;
			else if (char === '"') quoted = false;
			continue;
		}
		if (char === '"') quoted = true;
		else if (char === "[") depth++;
		else if (char === "]") {
			depth--;
			if (depth === 0) {
				try {
					const value = JSON.parse(payload.slice(start, i + 1)) as unknown;
					return Array.isArray(value) ? value : undefined;
				} catch {
					return undefined;
				}
			}
		}
	}
	return undefined;
}

/** All JSON arrays under `key` (AA repeats `rows` for several leaderboards). */
function arraysFor(payload: string, key: string): unknown[][] {
	const out: unknown[][] = [];
	const marker = `"${key}":[`;
	for (let at = payload.indexOf(marker); at >= 0; at = payload.indexOf(marker, at + marker.length)) {
		const start = payload.indexOf("[", at);
		if (start < 0) continue;
		const value = arrayAt(payload, start);
		if (value) out.push(value);
	}
	return out;
}

function aliasesFor(value: unknown): string[] {
	if (typeof value !== "string" || !value.trim()) return [];
	const out = [normalize(value)];
	const withoutSuffix = value.replace(/\([^)]*\)/g, " ");
	for (const part of [value, withoutSuffix]) {
		const at = part.indexOf(" - ");
		if (at >= 0) out.push(normalize(part.slice(at + 3)));
	}
	return out;
}

function entryFor(entries: Map<string, CacheEntry>, alias: string): CacheEntry {
	let entry = entries.get(alias);
	if (!entry) {
		entry = {};
		entries.set(alias, entry);
	}
	return entry;
}

function addModel(entries: Map<string, CacheEntry>, row: Record<string, unknown>): void {
	const score = typeof row.intelligenceIndex === "number" ? row.intelligenceIndex : undefined;
	if (score === undefined || !Number.isFinite(score)) return;
	const aliases = [
		...aliasesFor(row.slug),
		...aliasesFor(row.name),
		...aliasesFor(row.shortName),
		...(isRecord(row.release) ? [...aliasesFor(row.release.name), ...aliasesFor(row.release.shortName)] : []),
	];
	for (const alias of new Set(aliases)) {
		if (!alias) continue;
		const entry = entryFor(entries, alias);
		entry.int = entry.int === undefined ? score : Math.max(entry.int, score);
	}
}

function addAgentCost(entries: Map<string, CacheEntry>, row: Record<string, unknown>): void {
	const mean = isRecord(row.mean) ? row.mean : undefined;
	const cost = typeof mean?.costUsd === "number" && Number.isFinite(mean.costUsd) ? mean.costUsd : undefined;
	if (cost === undefined) return;
	const display = isRecord(row.display) ? row.display : undefined;
	const model = isRecord(row.model) ? row.model : undefined;
	const labels = [
		typeof display?.model === "string" ? display.model : undefined,
		typeof model?.name === "string" ? model.name : undefined,
		typeof row.displayLabel === "string" ? row.displayLabel : undefined,
	].filter((value): value is string => typeof value === "string" && value.length > 0);
	const aliases = new Set(labels.flatMap(aliasesFor));
	if (aliases.size === 0) return;
	const choice: CostChoice = {
		...(typeof row.agentSlug === "string" ? { agentSlug: row.agentSlug } : {}),
		...(typeof row.provider === "string" ? { provider: row.provider } : {}),
		cost,
		default: row.isDefault === true,
		index: typeof row.indexScore === "number" && Number.isFinite(row.indexScore) ? row.indexScore : 0,
	};
	for (const alias of aliases) {
		if (!alias) continue;
		const entry = entryFor(entries, alias);
		entry.costs = [...(entry.costs ?? []), choice];
	}
}

function buildCache(models: unknown[], agents: unknown[]): MetricsCache {
	const entries = new Map<string, CacheEntry>();
	for (const row of models) if (isRecord(row)) addModel(entries, row);
	for (const row of agents) if (isRecord(row)) addAgentCost(entries, row);
	// The company gateway calls DeepSeek V4.1 Flash `deepseek-flash`; AA exposes
	// the scored release under its full id.
	const flash = entries.get("deepseekv41flash1017");
	if (flash) {
		for (const alias of ["deepseekflash", "wujideepseekflash", "deepseekflashwuji"]) {
			if (!entries.has(alias)) entries.set(alias, flash);
		}
	}
	return { version: CACHE_VERSION, fetchedAt: Date.now(), entries: Object.fromEntries(entries) };
}

function loadCache(): MetricsCache | undefined {
	if (TEST_MODE) return undefined;
	try {
		const parsed = JSON.parse(readFileSync(CACHE_PATH, "utf8")) as unknown;
		if (
			!isRecord(parsed) ||
			parsed.version !== CACHE_VERSION ||
			typeof parsed.fetchedAt !== "number" ||
			!isRecord(parsed.entries)
		)
			return undefined;
		return parsed as unknown as MetricsCache;
	} catch {
		return undefined;
	}
}

function writeCache(value: MetricsCache): void {
	mkdirSync(path.dirname(CACHE_PATH), { recursive: true });
	const temporary = `${CACHE_PATH}.${process.pid}.tmp`;
	writeFileSync(temporary, JSON.stringify(value), { mode: 0o600 });
	renameSync(temporary, CACHE_PATH);
}

async function fetchPage(url: string, signal: AbortSignal): Promise<string> {
	const response = await fetch(url, {
		headers: { "User-Agent": "Mozilla/5.0 (compatible; omp-aa-metrics)" },
		signal,
	});
	if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
	return response.text();
}

/** Refresh the AA metrics cache from the two public HTML pages. */
export async function refreshAaMetrics(): Promise<void> {
	if (refreshing) return refreshing;
	refreshing = (async () => {
		const signal = AbortSignal.timeout(FETCH_TIMEOUT_MS);
		const [modelsHtml, agentsHtml] = await Promise.all([
			fetchPage(MODELS_URL, signal),
			fetchPage(AGENTS_URL, signal),
		]);
		const modelsPayload = decodeNextPayload(modelsHtml);
		const agentsPayload = decodeNextPayload(agentsHtml);
		const models = arraysFor(modelsPayload, "initialModels").flat();
		const agents = [...arraysFor(agentsPayload, "rows").flat(), ...arraysFor(agentsPayload, "benchmarkRows").flat()];
		if (models.length === 0 || agents.length === 0) throw new Error("AA metrics payload changed");
		const next = buildCache(models, agents);
		writeCache(next);
		cache = next;
	})().finally(() => {
		refreshing = undefined;
	});
	return refreshing;
}

function providerAgent(provider: string): string | undefined {
	if (provider === "antigravity-cli") return "antigravity-cli";
	if (provider === "openai-codex" || provider === "openai") return "codex";
	if (provider === "wuji" || provider === "deepseek") return "deepseek-harness";
	return undefined;
}

function entryForModel(model: Model): CacheEntry | undefined {
	if (!cache) return undefined;
	const keys = new Set<string>();
	for (const value of [model.id, model.name, model.id.split("/").at(-1) ?? ""]) {
		if (!value) continue;
		keys.add(normalize(value));
	}
	if (model.provider === "wuji" || model.provider === "deepseek") {
		const id = model.id.toLowerCase();
		if (id.includes("deepseek") && id.includes("flash")) keys.add("deepseekflash");
	}
	for (const key of keys) {
		const entry = cache.entries[key];
		if (entry) return entry;
	}
	return undefined;
}

/** AA Intelligence Index for a model, when AA has a scored row for it. */
export function aaIntelligenceOf(model: Model): number | undefined {
	const value = entryForModel(model)?.int;
	return value !== undefined && Number.isFinite(value) ? value : undefined;
}

/** AA Coding Agent Index cost per task in USD, when AA has a measured row for it. */
export function aaCostPerTaskOf(model: Model): number | undefined {
	const costs = entryForModel(model)?.costs;
	if (!costs || costs.length === 0) return undefined;
	const preferred = providerAgent(model.provider);
	// Do not borrow another harness's cost: a Claude Code run is not an
	// Antigravity CLI run, and a Codex run is not a raw OpenAI API run.
	const picks = preferred ? costs.filter(choice => choice.agentSlug === preferred) : costs;
	if (picks.length === 0) return undefined;
	const chosen = picks.find(choice => choice.default) ?? [...picks].sort((a, b) => b.index - a.index)[0];
	return chosen?.cost;
}

/** Compact cost-per-task cell; empty when AA has no measured row. */
export function formatAaCostPerTask(model: Model): string {
	const cost = aaCostPerTaskOf(model);
	if (cost === undefined) return "";
	if (cost < 0.01) return `$${cost.toFixed(3)}`;
	if (cost < 10) return `$${cost.toFixed(2)}`;
	return `$${cost.toFixed(1)}`;
}

// Keep the picker warm: the first process after a stale cache refreshes in the
// background; an existing cache is used synchronously for this frame.
if (!TEST_MODE && (!cache || Date.now() - cache.fetchedAt > CACHE_TTL_MS)) {
	void refreshAaMetrics().catch(() => undefined);
}
