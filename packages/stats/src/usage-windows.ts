/**
 * Provider subscription-window analytics for the stats dashboard.
 *
 * The auth layer appends one row to `usage_history` in agent.db every time a
 * provider usage report is fetched (see AuthStorage's usage recording). This
 * module reads those snapshots read-only and derives:
 *   - utilization series (used fraction over time per account and limit window),
 *   - per-window subscription insights: window-equivalents consumed, an
 *     estimate of how many tokens one full window buys, peak concurrent
 *     utilization across accounts, and the account count that peak implies.
 *
 * A missing agent DB or `usage_history` table yields empty results — the
 * dashboard must keep working for API-key-only setups that never record usage.
 */
import { Database } from "bun:sqlite";
import type { Dirent, Stats } from "node:fs";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { AuthBrokerClient, resolveAuthBrokerConfig } from "@oh-my-pi/pi-ai/auth-broker";
import type { ClientUsageClientSummary } from "@oh-my-pi/pi-ai/usage";
import { getAgentDbPath, logger } from "@oh-my-pi/pi-utils";
import type { ProviderWindowInsight, UsageWindowPoint, UsageWindowSeries } from "./shared-types";

/** Subset of a `usage_history` row consumed by the window analytics. */
export interface UsageSnapshotRow {
	/** Epoch ms the report was fetched. */
	recordedAt: number;
	provider: string;
	/** Stable credential identity key. */
	accountKey: string;
	email: string | null;
	accountId: string | null;
	limitId: string;
	label: string;
	windowLabel: string | null;
	/** Used fraction (0..1, >1 = overage) when the provider reported one. */
	usedFraction: number | null;
	status: string | null;
}

/** Utilization series + derived insights for every provider window in range. */
export interface UsageWindowStats {
	usageSeries: UsageWindowSeries[];
	windowInsights: ProviderWindowInsight[];
}

/** Usage snapshots plus, in broker mode, fleet-wide token burn per provider. */
export interface UsageDataSnapshot {
	rows: UsageSnapshotRow[];
	/**
	 * Total tokens (input + output + cache read/write) per provider summed
	 * across every install reporting to the auth broker, or `null` when no
	 * broker is configured or no client reports exist for the range. Matches
	 * the fleet-wide window fractions in `rows`, unlike local message stats
	 * which only see this install's burn.
	 */
	fleetTokensByProvider: Map<string, number> | null;
}

/** A used-fraction drop smaller than this is jitter, not a window reset. */
const RESET_DROP_THRESHOLD = 0.05;
/** Minimum window-equivalents consumed before extrapolating tokens/window. */
const MIN_EXTRAPOLATION_FRACTION = 0.1;
/** Fleet-capacity headroom target: peak demand should stay under 90%. */
const TARGET_PEAK_UTILIZATION = 0.9;
/** Used fraction at or above this counts as exhausted even without a status. */
const EXHAUSTED_FRACTION = 0.999;
/** Utilization series are downsampled (peak per bucket) to at most this many points. */
const MAX_SERIES_POINTS = 400;

/**
 * Read usage-limit snapshots recorded at or after `sinceMs`, oldest first.
 * Opens the agent DB read-only; returns `[]` when the DB or table is absent.
 */
export function readUsageSnapshots(sinceMs: number, dbPath = getAgentDbPath()): UsageSnapshotRow[] {
	let db: Database | null = null;
	try {
		db = new Database(dbPath, { readonly: true });
		db.run("PRAGMA busy_timeout = 5000");
		const rows = db
			.prepare(
				`SELECT recorded_at, provider, account_key, email, account_id, limit_id, label, window_label, used_fraction, status
				 FROM usage_history
				 WHERE recorded_at >= ?
				 ORDER BY recorded_at ASC`,
			)
			.all(sinceMs) as Array<{
			recorded_at: number;
			provider: string;
			account_key: string;
			email: string | null;
			account_id: string | null;
			limit_id: string;
			label: string;
			window_label: string | null;
			used_fraction: number | null;
			status: string | null;
		}>;
		return rows.map(row => ({
			recordedAt: row.recorded_at,
			provider: row.provider,
			accountKey: row.account_key,
			email: row.email,
			accountId: row.account_id,
			limitId: row.limit_id,
			label: row.label,
			windowLabel: row.window_label,
			usedFraction: row.used_fraction,
			status: row.status,
		}));
	} catch (err) {
		// Expected for fresh installs (no agent.db) or pre-usage-history schemas.
		logger.debug("usage_history unavailable for provider stats", { dbPath, error: String(err) });
		return [];
	} finally {
		db?.close();
	}
}

// ---------------------------------------------------------------------------
// Usage-snapshot sidecars
// ---------------------------------------------------------------------------

/** Per-file cap for usage snapshots; anything larger is not a snapshot we wrote. */
export const USAGE_SIDECAR_MAX_BYTES = 64 * 1024;
/** Snapshot sidecars live under `<agent dir>/provider-events/usage`. */
const USAGE_SIDECAR_SUBDIR = "provider-events/usage";
const USAGE_SIDECAR_TOP_LEVEL_KEYS = new Set(["v", "event", "provider", "fetchedAt", "account", "limits"]);
const USAGE_SIDECAR_ACCOUNT_KEYS = new Set(["email", "accountId", "orgId", "credentialId"]);
const USAGE_SIDECAR_LIMIT_KEYS = new Set(["id", "label", "window", "usedFraction", "status"]);
const USAGE_SIDECAR_WINDOW_KEYS = new Set(["id", "label", "resetsAt"]);
const USAGE_SIDECAR_STATUSES = new Set(["ok", "warning", "exhausted", "unknown"]);
/** Body- or credential-shaped keys must never appear in a snapshot we ingest. */
const USAGE_SIDECAR_FORBIDDEN_KEYS = new Set([
	"prompt",
	"response",
	"content",
	"messages",
	"message",
	"toolargs",
	"toolresult",
	"authorization",
	"body",
	"requestbody",
	"responsebody",
]);

/** Thrown while validating one sidecar file; caught to skip the file. */
class InvalidUsageSidecar extends Error {
	constructor() {
		super("invalid usage sidecar");
		this.name = "InvalidUsageSidecar";
	}
}

function isSidecarRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sidecarHome(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home && home.length > 0 ? home : os.homedir();
}

/**
 * Directory the remote-models extension writes usage snapshots to:
 * `${PI_CODING_AGENT_DIR ?? ~/.omp/agent}/provider-events/usage`.
 *
 * Resolution matches the extension exactly: `~` and `~/` expand against
 * `HOME` (falling back to the OS home), and a relative agent dir resolves
 * against the home directory.
 */
export function usageSidecarDir(env: Record<string, string | undefined> = process.env): string {
	const home = sidecarHome(env);
	const agentDir = env.PI_CODING_AGENT_DIR?.trim();
	if (!agentDir) return path.join(home, ".omp", "agent", USAGE_SIDECAR_SUBDIR);
	let expanded = agentDir;
	if (expanded === "~") expanded = home;
	else if (expanded.startsWith("~/")) expanded = path.join(home, expanded.slice(2));
	const absolute = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(home, expanded);
	return path.join(absolute, USAGE_SIDECAR_SUBDIR);
}

/**
 * Cheap change detector for the sidecar directory: directory mtime, `.json`
 * file count and the newest file mtime. The usage cache keys on it so a
 * freshly written snapshot invalidates a cached fetch without reading bodies.
 */
export async function usageSidecarFingerprint(dir: string = usageSidecarDir()): Promise<string> {
	try {
		const dirStat = await fs.stat(dir);
		const names = await fs.readdir(dir);
		let count = 0;
		let newestMtimeMs = 0;
		await Promise.all(
			names.map(async name => {
				if (!name.endsWith(".json")) return;
				try {
					const fileStat = await fs.stat(path.join(dir, name));
					if (!fileStat.isFile()) return;
					count++;
					if (fileStat.mtimeMs > newestMtimeMs) newestMtimeMs = fileStat.mtimeMs;
				} catch {
					// Raced with retention or another writer.
				}
			}),
		);
		return `${dirStat.mtimeMs}:${count}:${newestMtimeMs}`;
	} catch {
		return "missing";
	}
}

/** Reject body- or credential-shaped field names anywhere in the document. */
function hasForbiddenSidecarField(value: unknown, depth = 0): boolean {
	if (depth > 8) return false;
	if (Array.isArray(value)) return value.some(item => hasForbiddenSidecarField(item, depth + 1));
	if (!isSidecarRecord(value)) return false;
	for (const [key, item] of Object.entries(value)) {
		const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, "");
		if (
			USAGE_SIDECAR_FORBIDDEN_KEYS.has(normalized) ||
			normalized.startsWith("refresh") ||
			normalized.startsWith("dpop")
		) {
			return true;
		}
		if (hasForbiddenSidecarField(item, depth + 1)) return true;
	}
	return false;
}

function assertSidecarKeys(record: Record<string, unknown>, allowed: Set<string>): void {
	for (const key of Object.keys(record)) {
		if (!allowed.has(key)) throw new InvalidUsageSidecar();
	}
}

function sidecarString(record: Record<string, unknown>, key: string, required = false): string | null {
	const value = record[key];
	if (value === undefined || value === null) {
		if (required) throw new InvalidUsageSidecar();
		return null;
	}
	if (typeof value !== "string") throw new InvalidUsageSidecar();
	if (value.length === 0) {
		if (required) throw new InvalidUsageSidecar();
		return null;
	}
	return value;
}

/** Non-negative finite number helper for `resetsAt`; `null` when absent. */
function sidecarTimestamp(record: Record<string, unknown>, key: string): number | null {
	const value = record[key];
	if (value === undefined || value === null) return null;
	if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw new InvalidUsageSidecar();
	return value;
}

/** Credential ids are signed: the gateway uses negative sentinels. */
function sidecarCredentialId(record: Record<string, unknown>): number | null {
	const value = record.credentialId;
	if (value === undefined || value === null) return null;
	if (typeof value !== "number" || !Number.isInteger(value)) throw new InvalidUsageSidecar();
	return value;
}

/**
 * Map one parsed sidecar event to usage rows, or `null` when the file is not a
 * v1 `usage.snapshot` we can trust. Schema checks are strict: unknown fields,
 * body-shaped fields and malformed account/limit/window entries skip the
 * whole file. `fetchedAt` falls back to the file mtime when it is missing or
 * not a positive finite number.
 */
function sidecarRows(raw: unknown, fileMtimeMs: number): UsageSnapshotRow[] | null {
	try {
		if (!isSidecarRecord(raw) || hasForbiddenSidecarField(raw)) return null;
		assertSidecarKeys(raw, USAGE_SIDECAR_TOP_LEVEL_KEYS);
		if (raw.v !== 1 || raw.event !== "usage.snapshot") return null;
		const provider = sidecarString(raw, "provider", true);
		if (provider === null) return null;

		const accountRaw = raw.account;
		if (!isSidecarRecord(accountRaw)) throw new InvalidUsageSidecar();
		assertSidecarKeys(accountRaw, USAGE_SIDECAR_ACCOUNT_KEYS);
		const email = sidecarString(accountRaw, "email");
		const accountId = sidecarString(accountRaw, "accountId");
		// Validate orgId even though rows do not carry it.
		sidecarString(accountRaw, "orgId");
		const credentialId = sidecarCredentialId(accountRaw);
		const accountKey = accountId ?? email ?? (credentialId === null ? "unknown" : String(credentialId));

		const fetchedAt = raw.fetchedAt;
		const recordedAt =
			typeof fetchedAt === "number" && Number.isFinite(fetchedAt) && fetchedAt > 0 ? fetchedAt : fileMtimeMs;

		const limits = raw.limits;
		if (!Array.isArray(limits)) return null;
		const rows: UsageSnapshotRow[] = [];
		for (const limitRaw of limits) {
			if (!isSidecarRecord(limitRaw)) return null;
			assertSidecarKeys(limitRaw, USAGE_SIDECAR_LIMIT_KEYS);
			const limitId = sidecarString(limitRaw, "id", true);
			const label = sidecarString(limitRaw, "label", true);
			if (limitId === null || label === null) return null;

			let windowLabel: string | null = null;
			const windowRaw = limitRaw.window;
			if (windowRaw !== undefined && windowRaw !== null) {
				if (!isSidecarRecord(windowRaw)) return null;
				assertSidecarKeys(windowRaw, USAGE_SIDECAR_WINDOW_KEYS);
				sidecarString(windowRaw, "id", true);
				windowLabel = sidecarString(windowRaw, "label", true);
				sidecarTimestamp(windowRaw, "resetsAt");
			}

			let usedFraction: number | null = null;
			const usedFractionRaw = limitRaw.usedFraction;
			if (usedFractionRaw !== undefined && usedFractionRaw !== null) {
				if (typeof usedFractionRaw !== "number" || !Number.isFinite(usedFractionRaw) || usedFractionRaw < 0) {
					return null;
				}
				usedFraction = usedFractionRaw;
			}

			let status: string | null = null;
			const statusRaw = limitRaw.status;
			if (statusRaw !== undefined && statusRaw !== null) {
				if (typeof statusRaw !== "string" || !USAGE_SIDECAR_STATUSES.has(statusRaw)) return null;
				status = statusRaw;
			}

			rows.push({
				recordedAt,
				provider,
				accountKey,
				email,
				accountId,
				limitId,
				label,
				windowLabel,
				usedFraction,
				status,
			});
		}
		return rows;
	} catch (err) {
		if (err instanceof InvalidUsageSidecar) return null;
		throw err;
	}
}

/**
 * Collapse the same account recorded under different keys. Older relay
 * snapshots could omit `accountId` and key an account by its email while
 * newer ones key it by accountId; the dashboard then renders the same email
 * twice (`#1`, `#2`). When an email maps to exactly one accountId, adopt it
 * for the rows that lack one.
 */
function normalizeAccountKeys<T extends UsageSnapshotRow>(rows: readonly T[]): T[] {
	const idsByEmail = new Map<string, Set<string>>();
	for (const row of rows) {
		const email = row.email?.trim().toLowerCase();
		if (!email || !row.accountId) continue;
		const ids = idsByEmail.get(email) ?? new Set<string>();
		ids.add(row.accountId);
		idsByEmail.set(email, ids);
	}
	if (idsByEmail.size === 0) return [...rows];
	return rows.map(row => {
		if (row.accountId) return row;
		const email = row.email?.trim().toLowerCase();
		if (!email) return row;
		const ids = idsByEmail.get(email);
		if (!ids || ids.size !== 1) return row;
		const accountId = [...ids][0]!;
		return { ...row, accountId, accountKey: accountId };
	});
}

function usageRowIdentity(row: UsageSnapshotRow): string {
	return `${row.recordedAt}|${row.provider}|${row.accountKey}|${row.limitId}|${row.windowLabel ?? ""}`;
}

/**
 * Merge snapshot sources, dropping rows that share
 * `(recordedAt, provider, accountKey, limitId, windowLabel)` and sorting
 * oldest first so per-account deltas stay chronological.
 */
export function mergeUsageRows(...sources: Array<readonly UsageSnapshotRow[]>): UsageSnapshotRow[] {
	const seen = new Set<string>();
	const merged: UsageSnapshotRow[] = [];
	for (const source of sources) {
		for (const row of source) {
			const identity = usageRowIdentity(row);
			if (seen.has(identity)) continue;
			seen.add(identity);
			merged.push(row);
		}
	}
	return merged.sort((a, b) => a.recordedAt - b.recordedAt);
}

/**
 * Read usage snapshots the remote-models extension wrote to the local sidecar
 * directory at or after `sinceMs`. Missing directories, unreadable/corrupt
 * files, schema violations and oversized files are ignored. Rows are deduped
 * on `(recordedAt, provider, accountKey, limitId, windowLabel)` and sorted
 * oldest first.
 */
export async function readUsageSidecarSnapshots(
	sinceMs: number,
	dir: string = usageSidecarDir(),
): Promise<UsageSnapshotRow[]> {
	let entries: Dirent[];
	try {
		entries = await fs.readdir(dir, { withFileTypes: true });
	} catch {
		return [];
	}
	const rows: UsageSnapshotRow[] = [];
	await Promise.all(
		entries.map(async entry => {
			if (!entry.isFile() || !entry.name.endsWith(".json")) return;
			const file = path.join(dir, entry.name);
			let fileStat: Stats;
			try {
				fileStat = await fs.stat(file);
			} catch {
				return;
			}
			if (!fileStat.isFile() || fileStat.size > USAGE_SIDECAR_MAX_BYTES) return;
			let text: string;
			try {
				text = await fs.readFile(file, "utf8");
			} catch {
				return;
			}
			if (Buffer.byteLength(text, "utf8") > USAGE_SIDECAR_MAX_BYTES) return;
			let raw: unknown;
			try {
				raw = JSON.parse(text);
			} catch {
				return;
			}
			const parsed = sidecarRows(raw, fileStat.mtimeMs);
			if (parsed !== null) rows.push(...parsed);
		}),
	);
	// Pre-`<remote>/<provider>` sidecars merged every relay provider under the
	// bare remote id (`host-uk`). Once a composite child exists, the bare
	// parent is a stale aggregate: drop those legacy rows until retention
	// removes the old files, so the dashboard never shows both `host-uk` and
	// `host-uk/antigravity-cli` as separate providers.
	const compositeParents = new Set<string>();
	for (const row of rows) {
		const slash = row.provider.indexOf("/");
		if (slash > 0) compositeParents.add(row.provider.slice(0, slash));
	}
	const current = rows.filter(row => {
		if (row.recordedAt < sinceMs) return false;
		return row.provider.includes("/") || !compositeParents.has(row.provider);
	});
	return mergeUsageRows(normalizeAccountKeys(current));
}

/**
 * Fetch usage data from wherever it actually accumulates: the auth broker's
 * durable history plus per-client observed-usage reports when a broker is
 * configured (the broker performs every upstream usage fetch in that mode, so
 * the local `usage_history` stays frozen), else the local agent DB. Broker
 * errors fall back to the local read so the dashboard degrades to
 * stale-but-present data instead of failing.
 */
export async function fetchUsageData(sinceMs: number): Promise<UsageDataSnapshot> {
	// Local usage-snapshot sidecars exist in both modes: the broker holds every
	// install's history, while the sidecar is this install's latest relay view.
	const sidecarRows = await readUsageSidecarSnapshots(sinceMs);
	try {
		const brokerConfig = await resolveAuthBrokerConfig();
		if (brokerConfig) {
			const client = new AuthBrokerClient({ url: brokerConfig.url, token: brokerConfig.token });
			const [response, fleetTokensByProvider] = await Promise.all([
				client.fetchUsageHistory({ sinceMs }),
				fetchFleetTokens(client, sinceMs),
			]);
			const brokerRows: UsageSnapshotRow[] = response.entries.map(entry => ({
				recordedAt: entry.recordedAt,
				provider: entry.provider,
				accountKey: entry.accountKey,
				email: entry.email ?? null,
				accountId: entry.accountId ?? null,
				limitId: entry.limitId,
				label: entry.label,
				windowLabel: entry.windowLabel ?? null,
				usedFraction: entry.usedFraction ?? null,
				status: entry.status ?? null,
			}));
			return { rows: mergeUsageRows(brokerRows, sidecarRows), fleetTokensByProvider };
		}
	} catch (err) {
		logger.debug("broker usage history unavailable, falling back to local", { error: String(err) });
	}
	return { rows: mergeUsageRows(readUsageSnapshots(sinceMs), sidecarRows), fleetTokensByProvider: null };
}

/**
 * Sum broker-recorded client token burn per provider since `sinceMs`.
 * Returns `null` on fetch failure or when no client has reported usage, so
 * callers fall back to local message stats instead of zeroing estimates.
 */
async function fetchFleetTokens(client: AuthBrokerClient, sinceMs: number): Promise<Map<string, number> | null> {
	try {
		const summary = await client.fetchClientUsageSummary({ sinceMs });
		return sumFleetTokens(summary.clients);
	} catch (err) {
		logger.debug("broker client usage summary unavailable", { error: String(err) });
		return null;
	}
}

/**
 * Fold per-client provider aggregates into total tokens per provider
 * (input + output + cache read/write, matching message-stat `totalTokens`).
 * Returns `null` when no client reported anything, signalling "no data"
 * rather than "zero burn".
 */
export function sumFleetTokens(clients: ClientUsageClientSummary[]): Map<string, number> | null {
	const tokens = new Map<string, number>();
	for (const client of clients) {
		for (const p of client.providers) {
			const total = p.inputTokens + p.outputTokens + p.cacheReadTokens + p.cacheWriteTokens;
			tokens.set(p.provider, (tokens.get(p.provider) ?? 0) + total);
		}
	}
	return tokens.size > 0 ? tokens : null;
}

/** True when a snapshot reports an exhausted window, by status or by fraction. */
function isExhausted(fraction: number | null, status: string | null): boolean {
	if (status === "exhausted") return true;
	return fraction !== null && fraction >= EXHAUSTED_FRACTION;
}

/**
 * Reduce a point list to at most {@link MAX_SERIES_POINTS} by keeping the
 * peak-fraction point per time bucket, so utilization peaks survive downsampling.
 */
function downsamplePoints(points: UsageWindowPoint[]): UsageWindowPoint[] {
	if (points.length <= MAX_SERIES_POINTS) return points;
	const first = points[0].timestamp;
	const span = points[points.length - 1].timestamp - first;
	const bucketMs = Math.max(1, Math.ceil(span / MAX_SERIES_POINTS));
	const out: UsageWindowPoint[] = [];
	let bucket = -1;
	for (const point of points) {
		const b = Math.floor((point.timestamp - first) / bucketMs);
		if (b !== bucket) {
			out.push(point);
			bucket = b;
			continue;
		}
		const last = out[out.length - 1];
		if ((point.usedFraction ?? -1) >= (last.usedFraction ?? -1)) out[out.length - 1] = point;
	}
	return out;
}

interface AccountSeries {
	accountKey: string;
	accountLabel: string;
	rows: UsageSnapshotRow[];
}

interface WindowGroup {
	provider: string;
	windowKey: string;
	windowLabel: string;
	accounts: Map<string, AccountSeries>;
}

/**
 * Display label for one limit window: the limit label, plus the window label
 * when it adds information ("Usage (Google) · Daily"). The limit label alone
 * distinguishes same-duration windows ("Claude 7 Day" vs "Claude 7 Day
 * (Fable)"); the window-label suffix distinguishes same-named limits with
 * different durations (a daily vs weekly "Usage").
 */
function windowDisplayLabel(row: UsageSnapshotRow): string {
	const { label, windowLabel } = row;
	if (!windowLabel || label.toLowerCase().includes(windowLabel.toLowerCase())) return label;
	return `${label} · ${windowLabel}`;
}

/** Trailing limit-id segment naming the report slot a window arrived in, not the quota itself. */
const POSITIONAL_SLOT = /:(?:primary|secondary)$/;

/**
 * Cross-account identity of one limit window: usually the limit id. Positional
 * ids (Codex's `openai-codex:primary`) name a slot, not a window — a Team plan
 * reports its 5-hour window as `primary` and its 7-day one as `secondary`,
 * while a weekly-only plan reports its 7-day window as `primary`. For those,
 * the quota family (the id minus the slot) plus the recorded window label is
 * the identity, so both plans' weeklies share a group while Spark's
 * (`openai-codex:spark:*`) stays apart. A row without a window label keeps its
 * raw id rather than having its window guessed from the slot.
 */
function windowKeyOf(row: UsageSnapshotRow): string {
	if (!row.windowLabel || !POSITIONAL_SLOT.test(row.limitId)) return row.limitId;
	return `${row.limitId.replace(POSITIONAL_SLOT, "")}:${row.windowLabel}`;
}

/**
 * Derive utilization series and per-window insights from raw snapshots.
 *
 * Windows are grouped by `(provider, windowKeyOf(row))` — never by display
 * label alone. Distinct limits can share a duration label (Anthropic's overall
 * and model-scoped 7-day windows, Codex's base and Spark weeklies); merging
 * them interleaves unrelated fractions per account and wildly inflates
 * consumption. Conversely, one window reported under different positional
 * slots by different accounts must merge (see {@link windowKeyOf}).
 *
 * `tokensByProvider` supplies each provider's token burn over the same time
 * range (fleet-wide broker client reports when available, else local message
 * stats); it converts consumed window fraction into an estimated token
 * capacity per window. Attribution note: tokens are per provider, not per
 * account, so the estimate treats the account fleet as one pooled
 * subscription — which is exactly how round-robin auth uses it.
 */
export function computeUsageWindowStats(
	rows: UsageSnapshotRow[],
	tokensByProvider: ReadonlyMap<string, number>,
): UsageWindowStats {
	const groups = new Map<string, WindowGroup>();
	for (const row of rows) {
		const windowKey = windowKeyOf(row);
		const groupKey = `${row.provider}\u0000${windowKey}`;
		let group = groups.get(groupKey);
		if (!group) {
			group = {
				provider: row.provider,
				windowKey,
				windowLabel: windowDisplayLabel(row),
				accounts: new Map(),
			};
			groups.set(groupKey, group);
		}
		// Labels can change across snapshots (provider renames); latest wins.
		group.windowLabel = windowDisplayLabel(row);
		let account = group.accounts.get(row.accountKey);
		if (!account) {
			account = { accountKey: row.accountKey, accountLabel: row.email ?? row.accountId ?? row.accountKey, rows: [] };
			group.accounts.set(row.accountKey, account);
		}
		if (row.email || row.accountId) account.accountLabel = row.email ?? row.accountId ?? row.accountKey;
		account.rows.push(row);
	}

	const usageSeries: UsageWindowSeries[] = [];
	const windowInsights: ProviderWindowInsight[] = [];

	for (const group of groups.values()) {
		let fractionConsumed = 0;
		let cycles = 0;
		let exhaustedEvents = 0;
		let latestUsedFraction: number | null = null;

		for (const account of group.accounts.values()) {
			const points: UsageWindowPoint[] = account.rows.map(row => ({
				timestamp: row.recordedAt,
				usedFraction: row.usedFraction,
				exhausted: isExhausted(row.usedFraction, row.status),
			}));
			usageSeries.push({
				provider: group.provider,
				accountKey: account.accountKey,
				accountLabel: account.accountLabel,
				windowKey: group.windowKey,
				windowLabel: group.windowLabel,
				points: downsamplePoints(points),
			});

			let prevFraction: number | null = null;
			let prevExhausted = false;
			let lastUsed: number | null = null;
			for (const row of account.rows) {
				const exhausted = isExhausted(row.usedFraction, row.status);
				if (exhausted && !prevExhausted) exhaustedEvents++;
				prevExhausted = exhausted;
				if (row.usedFraction === null) continue;
				lastUsed = row.usedFraction;
				if (prevFraction !== null) {
					const delta = row.usedFraction - prevFraction;
					if (delta > 0) fractionConsumed += delta;
					else if (delta < -RESET_DROP_THRESHOLD) cycles++;
				}
				prevFraction = row.usedFraction;
			}
			if (lastUsed !== null) latestUsedFraction = Math.max(latestUsedFraction ?? 0, lastUsed);
		}

		const providerTokens = tokensByProvider.get(group.provider) ?? 0;
		const peak = peakConcurrentFraction(group);
		windowInsights.push({
			provider: group.provider,
			windowKey: group.windowKey,
			windowLabel: group.windowLabel,
			accounts: group.accounts.size,
			latestUsedFraction,
			cycles,
			fractionConsumed,
			estTokensPerWindow:
				providerTokens > 0 && fractionConsumed >= MIN_EXTRAPOLATION_FRACTION
					? Math.round(providerTokens / fractionConsumed)
					: null,
			peakConcurrentFraction: peak,
			idealAccounts: Math.max(1, Math.ceil(peak / TARGET_PEAK_UTILIZATION)),
			exhaustedEvents,
		});
	}

	usageSeries.sort(
		(a, b) =>
			a.provider.localeCompare(b.provider) ||
			a.windowKey.localeCompare(b.windowKey) ||
			a.accountLabel.localeCompare(b.accountLabel),
	);
	windowInsights.sort((a, b) => a.provider.localeCompare(b.provider) || b.fractionConsumed - a.fractionConsumed);
	return { usageSeries, windowInsights };
}

/**
 * Peak of sum-across-accounts used fraction at any sampled instant: sweep all
 * snapshot times, forward-filling each account's last known fraction. A peak
 * of 1.7 means demand simultaneously held 1.7 windows' worth of quota.
 */
function peakConcurrentFraction(group: WindowGroup): number {
	type Event = { timestamp: number; account: string; fraction: number };
	const events: Event[] = [];
	for (const account of group.accounts.values()) {
		for (const row of account.rows) {
			if (row.usedFraction === null) continue;
			events.push({ timestamp: row.recordedAt, account: account.accountKey, fraction: row.usedFraction });
		}
	}
	events.sort((a, b) => a.timestamp - b.timestamp);

	const current = new Map<string, number>();
	let sum = 0;
	let peak = 0;
	for (const event of events) {
		sum += event.fraction - (current.get(event.account) ?? 0);
		current.set(event.account, event.fraction);
		if (sum > peak) peak = sum;
	}
	return peak;
}
