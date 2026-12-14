/**
 * Relay provider attribution for stats rows.
 *
 * The remote-models relay writes `usage.snapshot` sidecars whose `provider` is
 * the composite `<remote>/<upstream>` label (`host-uk/antigravity-cli`). A
 * transcript, however, can record the same upstream three ways depending on
 * whether relay metadata had arrived when the turn was persisted:
 *
 *   - `antigravity-cli` (upstream alone),
 *   - `host-uk` + model `antigravity-cli/gemini-4-neon` (failed request before
 *     the sidecar rewrite; the model still carries the upstream prefix),
 *   - `host-uk/antigravity-cli` (already composite).
 *
 * The dashboard groups by provider, so those spellings split one upstream
 * across several rows. This module derives aliases from the local usage
 * sidecars and folds the alternate spellings into the composite label.
 *
 * Everything here is best-effort: a missing or unreadable sidecar directory
 * yields an empty alias set and {@link normalizeStatsProvider} is the
 * identity. Stats startup must never depend on the sidecars being present.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

/** Per-file cap for usage snapshots; mirrors the dashboard's sidecar reader. */
const USAGE_SIDECAR_MAX_BYTES = 64 * 1024;
/** Request events carry more timing fields; only read them as a fallback. */
const REQUEST_SIDECAR_MAX_BYTES = 256 * 1024;
/**
 * Fallback scan bound: request sidecars accumulate one file per relay call, so
 * a pathological directory must not stall stats startup. Usage snapshots are
 * the primary source and are not capped.
 */
const REQUEST_SIDECAR_SCAN_LIMIT = 4096;
const USAGE_SIDECAR_SUBDIR = "usage";
const PROVIDER_EVENTS_DIRNAME = "provider-events";

/** Resolved provider spellings derived from relay metadata sidecars. */
export interface StatsProviderAliases {
	/**
	 * Upstream provider (`antigravity-cli`) to its composite label
	 * (`host-uk/antigravity-cli`). An upstream seen under more than one remote
	 * is ambiguous and deliberately absent: the normaliser must not guess.
	 */
	readonly upstreamToComposite: ReadonlyMap<string, string>;
	/** Every composite label seen, used to validate remote-base + model prefix rules. */
	readonly compositeProviders: ReadonlySet<string>;
	/** Remote bases (`host-uk`) seen in composite labels. */
	readonly remoteBases: ReadonlySet<string>;
}

/** No aliases: normalisation is the identity. */
export const EMPTY_STATS_PROVIDER_ALIASES: StatsProviderAliases = Object.freeze({
	upstreamToComposite: new Map<string, string>(),
	compositeProviders: new Set<string>(),
	remoteBases: new Set<string>(),
});

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sidecarHome(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home && home.length > 0 ? home : os.homedir();
}

/**
 * `${PI_CODING_AGENT_DIR ?? ~/.omp/agent}/provider-events`, resolved exactly
 * like the dashboard's usage-sidecar reader (and the relay writer): `~` and
 * `~/` expand against `HOME`, and a relative agent dir resolves against it.
 */
export function statsProviderEventsDir(env: Record<string, string | undefined> = process.env): string {
	const home = sidecarHome(env);
	const agentDir = env.PI_CODING_AGENT_DIR?.trim();
	if (!agentDir) return path.join(home, ".omp", "agent", PROVIDER_EVENTS_DIRNAME);
	let expanded = agentDir;
	if (expanded === "~") expanded = home;
	else if (expanded.startsWith("~/")) expanded = path.join(home, expanded.slice(2));
	const absolute = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(home, expanded);
	return path.join(absolute, PROVIDER_EVENTS_DIRNAME);
}

/** Read the `provider` string of one sidecar, or null when it is unusable. */
function readSidecarProvider(file: string, maxBytes: number): string | null {
	try {
		const stat = fs.statSync(file);
		if (!stat.isFile() || stat.size <= 0 || stat.size > maxBytes) return null;
		const raw: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
		if (!isRecord(raw)) return null;
		const provider = raw.provider;
		return typeof provider === "string" && provider.length > 0 ? provider : null;
	} catch {
		// Missing, racing with retention, corrupt JSON: not an alias source.
		return null;
	}
}

/** Read provider names from every `*.json` file in `dir` (bounded when asked). */
function readSidecarProviders(dir: string, maxBytes: number, fileLimit = Number.POSITIVE_INFINITY): string[] {
	let entries: fs.Dirent[];
	try {
		entries = fs.readdirSync(dir, { withFileTypes: true });
	} catch {
		return [];
	}
	const providers: string[] = [];
	let visited = 0;
	for (const entry of entries) {
		if (visited >= fileLimit) break;
		if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
		visited++;
		const provider = readSidecarProvider(path.join(dir, entry.name), maxBytes);
		if (provider !== null) providers.push(provider);
	}
	return providers;
}

/**
 * Build the alias tables from known provider spellings. Providers without a
 * `/`, with an empty side, or that otherwise cannot name `<remote>/<upstream>`
 * are ignored.
 */
export function buildStatsProviderAliases(providers: Iterable<string>): StatsProviderAliases {
	const compositeProviders = new Set<string>();
	const remoteBases = new Set<string>();
	const compositesByUpstream = new Map<string, Set<string>>();
	for (const provider of providers) {
		const slash = provider.indexOf("/");
		if (slash <= 0 || slash === provider.length - 1) continue;
		const base = provider.slice(0, slash);
		const upstream = provider.slice(slash + 1);
		compositeProviders.add(provider);
		remoteBases.add(base);
		const composites = compositesByUpstream.get(upstream) ?? new Set<string>();
		composites.add(provider);
		compositesByUpstream.set(upstream, composites);
	}
	const upstreamToComposite = new Map<string, string>();
	for (const [upstream, composites] of compositesByUpstream) {
		// One upstream under several remotes is ambiguous: keep both spellings.
		if (composites.size !== 1) continue;
		const composite = composites.values().next().value;
		if (composite !== undefined) upstreamToComposite.set(upstream, composite);
	}
	return { upstreamToComposite, compositeProviders, remoteBases };
}

/**
 * Load aliases from the local relay sidecars under
 * `${PI_CODING_AGENT_DIR ?? ~/.omp/agent}/provider-events`.
 *
 * Usage snapshots are the authoritative source. Only when they carry no
 * composite label does the loader fall back to the per-request event sidecars,
 * whose directory grows one file per relay call.
 */
export function loadStatsProviderAliases(env: Record<string, string | undefined> = process.env): StatsProviderAliases {
	try {
		const eventsDir = statsProviderEventsDir(env);
		const usageProviders = readSidecarProviders(path.join(eventsDir, USAGE_SIDECAR_SUBDIR), USAGE_SIDECAR_MAX_BYTES);
		if (usageProviders.some(provider => provider.includes("/"))) {
			return buildStatsProviderAliases(usageProviders);
		}
		const requestProviders = readSidecarProviders(eventsDir, REQUEST_SIDECAR_MAX_BYTES, REQUEST_SIDECAR_SCAN_LIMIT);
		return buildStatsProviderAliases([...usageProviders, ...requestProviders]);
	} catch {
		return EMPTY_STATS_PROVIDER_ALIASES;
	}
}

let cachedAliases: StatsProviderAliases | null = null;

/**
 * The process-wide alias snapshot. Loaded lazily (synchronously, from small
 * sidecars) so the parser can normalise while visiting entries without
 * forcing every stats entry point to become async.
 */
export function getStatsProviderAliases(): StatsProviderAliases {
	cachedAliases ??= loadStatsProviderAliases();
	return cachedAliases;
}

/** Reload the snapshot from disk; callers that need a fresh view use this. */
export function reloadStatsProviderAliases(
	env: Record<string, string | undefined> = process.env,
): StatsProviderAliases {
	cachedAliases = loadStatsProviderAliases(env);
	return cachedAliases;
}

/** Replace the snapshot; `null` forces a lazy reload on next use. Tests only. */
export function setStatsProviderAliasesForTesting(aliases: StatsProviderAliases | null): void {
	cachedAliases = aliases;
}

/**
 * Fold one stored `(provider, model)` pair into its composite label:
 *
 *   - an already composite provider is returned unchanged;
 *   - an upstream with one unambiguous composite adopts it;
 *   - a remote base whose model starts `<upstream>/` adopts
 *     `<base>/<upstream>`. Remote rosters are gateway-qualified by
 *     construction, so the prefix is the upstream even when no usage sidecar
 *     has sampled that upstream yet.
 *
 * `model` is only read for the prefix rule and is never rewritten.
 */
export function normalizeStatsProvider(
	provider: string,
	model?: string | null,
	aliases: StatsProviderAliases = getStatsProviderAliases(),
): string {
	if (provider.length === 0 || provider.includes("/")) return provider;
	const composite = aliases.upstreamToComposite.get(provider);
	if (composite !== undefined) return composite;
	if (aliases.remoteBases.has(provider) && typeof model === "string") {
		const slash = model.indexOf("/");
		if (slash > 0 && slash < model.length - 1) return `${provider}/${model.slice(0, slash)}`;
	}
	return provider;
}

/**
 * Catalog lookup provider for a possibly composite label: a known remote base
 * is stripped so `host-uk/antigravity-cli` prices as its upstream. Any other
 * provider (including an unknown `x/y`) is returned unchanged, so this cannot
 * silently repoint a real catalog provider.
 */
export function catalogProviderFor(
	provider: string,
	aliases: StatsProviderAliases = getStatsProviderAliases(),
): string {
	const slash = provider.indexOf("/");
	if (slash <= 0 || slash === provider.length - 1) return provider;
	const base = provider.slice(0, slash);
	return aliases.remoteBases.has(base) ? provider.slice(slash + 1) : provider;
}

/**
 * Stable identity of one alias snapshot, stored in `meta` so the one-time
 * database rewrite re-runs when new sidecars add or disambiguate an alias.
 * Empty when no composite is known (nothing can resolve).
 */
export function providerAliasSignature(aliases: StatsProviderAliases): string {
	if (aliases.compositeProviders.size === 0) return "";
	return [
		...[...aliases.upstreamToComposite].map(([upstream, composite]) => `u:${upstream}=${composite}`),
		...[...aliases.compositeProviders].map(provider => `c:${provider}`),
		...[...aliases.remoteBases].map(base => `r:${base}`),
	]
		.sort()
		.join("|");
}
