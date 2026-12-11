/**
 * Purity / DNS-leak / trace collectors and evaluators.
 *
 * Ported from `extensions/ip-gate/gate-core.ts`, but every endpoint, timeout,
 * threshold, and allow/deny list comes from `GateConfig`. Nothing here knows a
 * company IP, DNS resolver, or token; the only built-in URLs are the public
 * benchmark defaults also present in `createDefaultGateConfig()`.
 *
 * Parsers are lenient by design: upstream JSON changes must degrade a single
 * source to `null`/warnings, never throw into the proxy path.
 */

import type { FetchLike } from "./interfaces";
import { isPrivateOrLocalIp, parseAsn, parseIp, parseIpv4 } from "./net";
import type {
	Clock,
	DnsConfig,
	DnsGeo,
	DnsLeakConfig,
	DnsSnapshot,
	DnsVerdict,
	FullCheck,
	GateConfig,
	PurityConfig,
	PurityEvaluationInput,
	PurityEvaluator,
	PurityFlagName,
	PuritySnapshot,
	PuritySource,
	PuritySourceConfig,
	PurityVerdict,
	RefusalReason,
	RiskSnapshot,
	TraceSnapshot,
	TraceVerdict,
	TracesConfig,
} from "./types";
import { PURITY_BENCHMARK_NAMES, PURITY_FLAG_NAMES, SYSTEM_CLOCK } from "./types";

export const DEFAULT_API_OPENAI_URL = "https://api.openai.com/";
export const DEFAULT_RISK_BASE_URL = "https://ip.net.coffee";
/** Public IPinfo widget demo; used only as a privacy-flag fallback when the primary risk API has no data. */
export const DEFAULT_IPINFO_RISK_URL = "https://ipinfo.io/widget/demo";
export const DEFAULT_TRACE_TIMEOUT_MS = 4_000;
export const DEFAULT_API_OPENAI_TIMEOUT_MS = 6_000;
export const DNS_LEAK_PROBE_ROUNDS = 5;
export const DNS_LEAK_WAIT_MS = 1_500;
export const DNS_LEAK_RESULT_ATTEMPTS = 3;
export const DNS_LEAK_RETRY_WAIT_MS = 1_500;
export const DNS_LEAK_GEO_LIMIT = 10;
export const DNS_LEAK_PROBE_TIMEOUT_MS = 3_000;
export const DNS_LEAK_RESULT_TIMEOUT_MS = 5_000;
export const DNS_LEAK_GEO_TIMEOUT_MS = 5_000;

export interface FetchDeps {
	fetch?: FetchLike;
	clock?: Clock;
	/** Cache-busting query value generator; defaults to clock + counter. */
	nonce?: () => string;
	signal?: AbortSignal;
}

export interface TraceCollectorOptions extends FetchDeps {
	timeoutMs?: number;
}

export interface ApiOpenAiOptions extends FetchDeps {
	url?: string;
	timeoutMs?: number;
}

export interface DnsLeakCollectorOptions extends FetchDeps {
	/** Base for `/api/dns/result` and `/api/geoip`; defaults to the public risk API. */
	resultBaseUrl?: string;
	probeCount?: number;
	waitMs?: number;
	attempts?: number;
	retryWaitMs?: number;
	geoLimit?: number;
	probeTimeoutMs?: number;
	resultTimeoutMs?: number;
	geoTimeoutMs?: number;
	/** Host label generator for leak subdomains; defaults from `nonce`. */
	token?: () => string;
}

export interface FullCheckDeps extends DnsLeakCollectorOptions {
	traceTimeoutMs?: number;
	apiOpenaiUrl?: string | null;
	apiOpenaiTimeoutMs?: number;
}

let nonceCounter = 0;

export function defaultNonce(clock: Clock = SYSTEM_CLOCK): string {
	nonceCounter = (nonceCounter + 1) >>> 0;
	return `${clock.now().toString(36)}${nonceCounter.toString(36)}${Math.random().toString(36).slice(2, 8)}`;
}

function withNonce(url: string, nonce: string): string {
	return `${url}${url.includes("?") ? "&" : "?"}_omp_gate=${encodeURIComponent(nonce)}`;
}

function trimBase(url: string): string {
	return url.replace(/\/+$/, "");
}

function combinedSignal(timeoutMs: number, signal?: AbortSignal): AbortSignal | undefined {
	const timeout = timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined;
	if (signal && timeout) return AbortSignal.any([signal, timeout]);
	return signal ?? timeout;
}

async function fetchWithTimeout(
	fetchImpl: FetchLike,
	url: string,
	init: RequestInit,
	timeoutMs: number,
	signal?: AbortSignal,
): Promise<Response> {
	const combined = combinedSignal(timeoutMs, signal);
	return fetchImpl(url, combined ? { ...init, signal: combined } : init);
}

function recordOf(value: unknown): Record<string, unknown> | undefined {
	return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
}

function nested(value: unknown, ...keys: string[]): unknown {
	let current: unknown = value;
	for (const key of keys) {
		const record = recordOf(current);
		if (!record) return undefined;
		current = record[key];
	}
	return current;
}

function boolOf(value: unknown): boolean | null {
	return typeof value === "boolean" ? value : null;
}

function numOf(value: unknown): number | null {
	return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function textOf(value: unknown): string {
	return typeof value === "string" ? value : "";
}

function stringArrayOf(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

/* ------------------------------------------------------------------------- */
/* Parsers (fixture-tested; never throw)                                      */
/* ------------------------------------------------------------------------- */

/** `cdn-cgi/trace` body → snapshot; keeps the old `off` defaults for warp/gateway. */
export function parseTraceText(text: string, at: string): TraceSnapshot | null {
	const fields: Record<string, string> = {};
	for (const line of text.trim().split("\n")) {
		const equals = line.indexOf("=");
		if (equals > 0) fields[line.slice(0, equals).trim()] = line.slice(equals + 1).trim();
	}
	if (!fields.ip) return null;
	return {
		ip: fields.ip,
		loc: fields.loc ?? "",
		colo: fields.colo ?? "",
		warp: fields.warp ?? "off",
		gateway: fields.gateway ?? "off",
		at,
	};
}

/** `ip.net.coffee /api/iprisk/<ip>` payload → snapshot. */
export function parseRiskPayload(data: unknown, ip: string, at: string): RiskSnapshot | null {
	const record = recordOf(data);
	if (!record) return null;
	return {
		ip,
		countryCode: textOf(record.countryCode),
		asn: numOf(record.asn),
		isp: textOf(record.asOrganization),
		trustScore: numOf(record.trust_score),
		isDatacenter: boolOf(record.is_datacenter),
		isResidential: boolOf(record.isResidential),
		isVpn: boolOf(record.is_vpn),
		isProxy: boolOf(record.is_proxy),
		isTor: boolOf(record.is_tor),
		isAbuser: boolOf(record.is_abuser),
		isCrawler: boolOf(record.is_crawler),
		at,
	};
}

/** `cdnping.org /api/ip/<ip>` payload → common purity source. */
export function parseCdnpingPayload(data: unknown, ip: string, at: string): PuritySource | null {
	const record = recordOf(data);
	const intel = recordOf(record?.intel);
	if (!intel) return null;
	const flags = recordOf(intel.flags) ?? {};
	const hosting =
		boolOf(flags.hosting) === true || boolOf(flags.hostingAsn) === true || boolOf(flags.hostingName) === true;
	return {
		at,
		ip,
		countryCode: textOf(nested(intel, "geo", "country")),
		asn: numOf(intel.asn),
		isp: textOf(intel.isp),
		classification: textOf(intel.type),
		risk: numOf(intel.risk),
		native: textOf(intel.native),
		signals: stringArrayOf(intel.signals),
		flags: {
			proxy: boolOf(flags.proxy),
			vpn: boolOf(flags.vpn),
			tor: boolOf(flags.tor),
			abuser: null,
			hosting,
		},
		// cdnping's `signals` are informational; hard flags are the block signal.
		suspicious: null,
	};
}

/** `ip125.com /api/analysis?ip=<ip>` payload → common purity source. */
export function parseIp125Payload(data: unknown, ip: string, at: string): PuritySource | null {
	const record = recordOf(data);
	if (!record) return null;
	const blackbox = recordOf(nested(record, "crowd", "blackbox", "data"));
	const signals = recordOf(nested(blackbox, "signals")) ?? {};
	const hard = (key: string): boolean | null => boolOf(signals[key]);
	const trueSignals = Object.entries(signals)
		.filter(([, value]) => value === true)
		.map(([key]) => key);
	const radar = recordOf(record.radar) ?? {};
	const ipapi = recordOf(nested(record, "sources", "ipapi")) ?? {};
	const ipinfo = recordOf(nested(record, "sources", "ipinfo")) ?? {};
	const asn = numOf(record.asn) ?? (blackbox ? numOf(nested(blackbox, "asn", "number")) : null);
	return {
		at,
		ip,
		countryCode: textOf(ipapi.countryCode) || textOf(ipinfo.countryCode),
		asn,
		isp: textOf(ipinfo.org) || textOf(ipapi.isp),
		classification: textOf(radar.category) || textOf(blackbox?.classification),
		risk: null,
		native: "",
		signals: trueSignals,
		flags: {
			proxy: hard("proxy") ?? hard("goodvpn"),
			vpn: hard("vpnasn"),
			tor: hard("tor"),
			abuser:
				hard("sfs_listed") ??
				hard("sfs_heavy_listed") ??
				hard("sfs_toxic") ??
				hard("ic3_listed") ??
				hard("spamhaus"),
			hosting: hard("hosting") ?? hard("cloud"),
		},
		suspicious: boolOf(blackbox?.suspicious),
	};
}

/** `/api/dns/result/<token>` payload → deduped resolver list. */
export function parseDnsResolversPayload(data: unknown): string[] {
	const record = recordOf(data);
	const servers = record?.dns_servers;
	if (!Array.isArray(servers)) return [];
	return [...new Set(servers.filter((value): value is string => typeof value === "string" && value.length > 0))];
}

/** `/api/geoip/<resolver>` payload → geo row; failures keep the resolver IP. */
export function parseDnsGeoPayload(data: unknown, resolver: string): DnsGeo {
	const record = recordOf(data);
	return {
		ip: resolver,
		countryCode: textOf(record?.country_code),
		isp: textOf(record?.isp),
	};
}

/* ------------------------------------------------------------------------- */
/* Collectors (fake fetch in tests)                                           */
/* ------------------------------------------------------------------------- */

export async function collectTraceSnapshot(
	hostname: string,
	options: TraceCollectorOptions = {},
): Promise<TraceSnapshot | null> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	try {
		const response = await fetchWithTimeout(
			fetchImpl,
			withNonce(`https://${hostname}/cdn-cgi/trace`, nonce()),
			{ headers: { "cache-control": "no-cache", connection: "close" } },
			options.timeoutMs ?? DEFAULT_TRACE_TIMEOUT_MS,
			options.signal,
		);
		if (!response.ok) return null;
		return parseTraceText(await response.text(), clock.isoNow());
	} catch {
		return null;
	}
}

export async function collectRiskSnapshot(
	source: PuritySourceConfig,
	ip: string,
	options: FetchDeps = {},
): Promise<RiskSnapshot | null> {
	if (parseIpv4(ip) === null) return null;
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	try {
		const response = await fetchWithTimeout(
			fetchImpl,
			withNonce(`${trimBase(source.url)}/api/iprisk/${encodeURIComponent(ip)}`, nonce()),
			{ headers: { connection: "close" } },
			source.timeoutMs,
			options.signal,
		);
		if (!response.ok) return null;
		return parseRiskPayload(await response.json(), ip, clock.isoNow());
	} catch {
		return null;
	}
}

/** IPinfo widget payload → RiskSnapshot. Privacy flags are the useful part; no trust score is exposed. */
export function parseIpinfoRiskPayload(data: unknown, ip: string, at: string): RiskSnapshot | null {
	const root = recordOf(data);
	const info = recordOf(root?.data);
	if (!info) return null;
	const privacy = recordOf(info.privacy);
	const asnRecord = recordOf(info.asn);
	const company = recordOf(info.company);
	const countryCode = textOf(info.country).trim().toUpperCase();
	const asn = parseAsn(textOf(asnRecord?.asn));
	const isp = textOf(company?.name) || textOf(info.org) || textOf(asnRecord?.name);
	if (!privacy && !asnRecord && !company && countryCode.length === 0) return null;
	return {
		ip,
		countryCode,
		asn,
		isp,
		trustScore: null,
		isDatacenter: boolOf(privacy?.hosting) ?? boolOf(info.is_hosting),
		isResidential: null,
		isVpn: boolOf(privacy?.vpn),
		isProxy: boolOf(privacy?.proxy),
		isTor: boolOf(privacy?.tor),
		isAbuser: null,
		isCrawler: null,
		at,
	};
}

/** Fallback risk lookup using IPinfo's public widget demo (privacy flags only). */
export async function collectIpinfoRiskSnapshot(ip: string, options: FetchDeps = {}): Promise<RiskSnapshot | null> {
	if (parseIpv4(ip) === null) return null;
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	try {
		const response = await fetchWithTimeout(
			fetchImpl,
			`${DEFAULT_IPINFO_RISK_URL}/${encodeURIComponent(ip)}`,
			{ headers: { connection: "close" } },
			8_000,
			options.signal,
		);
		if (!response.ok) return null;
		return parseIpinfoRiskPayload(await response.json(), ip, clock.isoNow());
	} catch {
		return null;
	}
}

export async function collectCdnpingSource(
	source: PuritySourceConfig,
	ip: string,
	options: FetchDeps = {},
): Promise<PuritySource | null> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	try {
		const response = await fetchWithTimeout(
			fetchImpl,
			withNonce(`${trimBase(source.url)}/api/ip/${encodeURIComponent(ip)}`, nonce()),
			{ headers: { connection: "close" } },
			source.timeoutMs,
			options.signal,
		);
		if (!response.ok) return null;
		return parseCdnpingPayload(await response.json(), ip, clock.isoNow());
	} catch {
		return null;
	}
}

export async function collectIp125Source(
	source: PuritySourceConfig,
	ip: string,
	options: FetchDeps = {},
): Promise<PuritySource | null> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	try {
		const response = await fetchWithTimeout(
			fetchImpl,
			withNonce(`${trimBase(source.url)}/api/analysis?ip=${encodeURIComponent(ip)}`, nonce()),
			{ headers: { connection: "close" } },
			source.timeoutMs,
			options.signal,
		);
		if (!response.ok) return null;
		return parseIp125Payload(await response.json(), ip, clock.isoNow());
	} catch {
		return null;
	}
}

/** All three purity sources; one failure stays local to that source. */
export async function collectPuritySnapshot(
	config: PurityConfig,
	ip: string,
	options: FetchDeps = {},
): Promise<PuritySnapshot> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const at = clock.isoNow();
	if (parseIp(ip) === null) {
		return { at, ip, cdnping: null, ip125: null, risk: null, errors: [`invalid IP: ${ip}`] };
	}
	const [cdnping, ip125, primaryRisk] = await Promise.all([
		collectCdnpingSource(config.sources.cdnping, ip, options),
		collectIp125Source(config.sources.ip125, ip, options),
		collectRiskSnapshot(config.sources.risk, ip, options),
	]);
	// ip.net.coffee returns 403 for IPs it has no record for. Fall back to
	// IPinfo's privacy flags so proxy/VPN/Tor/hosting signals are not lost.
	const risk = primaryRisk ?? (await collectIpinfoRiskSnapshot(ip, options));
	const errors: string[] = [];
	if (!cdnping) errors.push("cdnping query failed");
	if (!ip125) errors.push("ip125 query failed");
	if (!risk) errors.push("risk query failed");
	return { at, ip, cdnping, ip125, risk, errors };
}

function sanitizeHostLabel(value: string): string {
	const label = value
		.toLowerCase()
		.replace(/[^a-z0-9]/g, "")
		.slice(0, 40);
	return label.length > 0 ? label : "t";
}

/** BrowserLeaks DNS test endpoint: a random subdomain returns observed resolver metadata. */
export const BROWSERLEAKS_DNS_SUFFIX = "dns4.browserleaks.net";
export const DEFAULT_BROWSERLEAKS_DNS_TIMEOUT_MS = 8_000;
const BROWSERLEAKS_TOKEN_ALPHABET = "abcdefghijkmnopqrstuvwyz0123456789";

/** BrowserLeaks tokens are one-shot and must not look like an epoch prefix; use 12 random chars. */
export function browserleaksToken(): string {
	let token = "";
	for (let index = 0; index < 12; index++) {
		token += BROWSERLEAKS_TOKEN_ALPHABET[Math.floor(Math.random() * BROWSERLEAKS_TOKEN_ALPHABET.length)];
	}
	return token;
}

function emptyDnsSnapshot(at: string): DnsSnapshot {
	return { resolvers: [], geo: [], hasChinaResolver: false, ispSet: [], at };
}

/** `{ resolverIp: [countryCode, location, isp] }` → DnsSnapshot. */
export function parseBrowserleaksDnsPayload(data: unknown, at: string): DnsSnapshot {
	const record = recordOf(data);
	if (!record) return emptyDnsSnapshot(at);
	const resolvers: string[] = [];
	const geo: DnsGeo[] = [];
	for (const [resolver, raw] of Object.entries(record)) {
		if (parseIp(resolver) === null || !Array.isArray(raw)) continue;
		const countryCode = textOf(raw[0]).trim().toUpperCase();
		const isp = textOf(raw[2]);
		resolvers.push(resolver);
		geo.push({ ip: resolver, countryCode, isp });
	}
	const hasChinaResolver = geo.some(item => item.countryCode.toUpperCase() === "CN");
	const ispSet = [...new Set(geo.map(item => item.isp.trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
	return { resolvers, geo, hasChinaResolver, ispSet, at };
}

/**
 * BrowserLeaks DNS leak test. One uniquely-named subdomain is resolved through
 * the configured resolver; the public BrowserLeaks endpoint returns the
 * resolver IPs it observed. This replaced the broken ip.net.coffee leak API.
 */
export async function collectBrowserleaksDnsSnapshot(
	options: DnsLeakCollectorOptions = {},
): Promise<DnsSnapshot | null> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const tokenFactory = options.token ?? browserleaksToken;
	// BrowserLeaks' one-shot token can occasionally be rejected by an
	// intermediary DNS cache; retry with a fresh token before giving up.
	const attempts = Math.max(1, options.attempts ?? 3);
	for (let attempt = 0; attempt < attempts; attempt++) {
		const token = sanitizeHostLabel(tokenFactory());
		try {
			const response = await fetchWithTimeout(
				fetchImpl,
				`https://${token}.${BROWSERLEAKS_DNS_SUFFIX}`,
				{ headers: { connection: "close", "cache-control": "no-store" } },
				options.resultTimeoutMs ?? DEFAULT_BROWSERLEAKS_DNS_TIMEOUT_MS,
				options.signal,
			);
			if (response.ok) {
				const snapshot = parseBrowserleaksDnsPayload(await response.json(), clock.isoNow());
				if (snapshot.resolvers.length > 0) return snapshot;
			}
		} catch {
			// Try a fresh token unless the caller aborted.
		}
		if (options.signal?.aborted) break;
	}
	return emptyDnsSnapshot(clock.isoNow());
}

/**
 * DNS leak check: BrowserLeaks is the primary source; the configured
 * ip.net.coffee-style probe remains as a fallback for environments where
 * BrowserLeaks is unreachable.
 */
export async function collectDnsSnapshot(
	leak: DnsLeakConfig,
	options: DnsLeakCollectorOptions = {},
): Promise<DnsSnapshot | null> {
	const browserleaks = await collectBrowserleaksDnsSnapshot(options).catch(() => null);
	if (browserleaks && browserleaks.resolvers.length > 0) return browserleaks;
	let configured: DnsSnapshot | null = null;
	try {
		configured = await collectConfiguredDnsSnapshot(leak, options);
	} catch {
		configured = null;
	}
	return configured ?? browserleaks;
}

/**
 * ip.net.coffee-style DNS-leak check, ported and made configurable. Resolves
 * random subdomains under the leak host, then reads back which resolvers were
 * observed and geolocates them through the configured risk API.
 */
async function collectConfiguredDnsSnapshot(
	leak: DnsLeakConfig,
	options: DnsLeakCollectorOptions = {},
): Promise<DnsSnapshot | null> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	const resultBase = trimBase(options.resultBaseUrl ?? DEFAULT_RISK_BASE_URL);
	let leakHost: string;
	try {
		leakHost = new URL(leak.url).hostname;
	} catch {
		return null;
	}
	if (leakHost.length === 0) return null;
	const probeCount = options.probeCount ?? DNS_LEAK_PROBE_ROUNDS;
	const probeTimeoutMs = options.probeTimeoutMs ?? DNS_LEAK_PROBE_TIMEOUT_MS;
	const resultTimeoutMs = options.resultTimeoutMs ?? DNS_LEAK_RESULT_TIMEOUT_MS;
	const geoTimeoutMs = options.geoTimeoutMs ?? DNS_LEAK_GEO_TIMEOUT_MS;
	const attempts = options.attempts ?? DNS_LEAK_RESULT_ATTEMPTS;
	const retryWaitMs = options.retryWaitMs ?? DNS_LEAK_RETRY_WAIT_MS;
	const waitMs = options.waitMs ?? DNS_LEAK_WAIT_MS;
	const geoLimit = options.geoLimit ?? DNS_LEAK_GEO_LIMIT;
	const token = sanitizeHostLabel(options.token ? options.token() : nonce());
	try {
		await Promise.all(
			Array.from({ length: probeCount }, async (_unused, index) => {
				try {
					const response = await fetchWithTimeout(
						fetchImpl,
						`https://${token}-${index + 1}.${leakHost}/pixel.gif?_=${clock.now()}`,
						{},
						probeTimeoutMs,
						options.signal,
					);
					await response.body?.cancel();
				} catch {
					// A failed probe simply means that round saw no resolver.
				}
			}),
		);
		await clock.sleep(waitMs);
		let resolvers: string[] = [];
		for (let attempt = 0; attempt < attempts; attempt++) {
			try {
				const response = await fetchWithTimeout(
					fetchImpl,
					withNonce(`${resultBase}/api/dns/result/${token}`, nonce()),
					{ headers: { connection: "close" } },
					resultTimeoutMs,
					options.signal,
				);
				if (response.ok) {
					resolvers = parseDnsResolversPayload(await response.json());
					if (resolvers.length > 0) break;
				}
			} catch {
				// Keep polling; the authoritative DNS may still be collecting.
			}
			if (attempt < attempts - 1) await clock.sleep(retryWaitMs);
		}
		const geo = await Promise.all(
			resolvers.slice(0, geoLimit).map(async resolver => {
				try {
					const response = await fetchWithTimeout(
						fetchImpl,
						withNonce(`${resultBase}/api/geoip/${encodeURIComponent(resolver)}`, nonce()),
						{ headers: { connection: "close" } },
						geoTimeoutMs,
						options.signal,
					);
					if (!response.ok) return { ip: resolver, countryCode: "", isp: "" } satisfies DnsGeo;
					return parseDnsGeoPayload(await response.json(), resolver);
				} catch {
					return { ip: resolver, countryCode: "", isp: "" } satisfies DnsGeo;
				}
			}),
		);
		const hasChinaResolver = geo.some(item => item.countryCode.toUpperCase() === "CN");
		const ispSet = [...new Set(geo.map(item => item.isp.trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
		return { resolvers, geo, hasChinaResolver, ispSet, at: clock.isoNow() };
	} catch {
		return null;
	}
}

/** Any HTTP answer means the API link is reachable; only a network failure is down. */
export async function probeApiOpenaiReachable(options: ApiOpenAiOptions = {}): Promise<boolean> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	const nonce = options.nonce ?? (() => defaultNonce(clock));
	try {
		await fetchWithTimeout(
			fetchImpl,
			withNonce(options.url ?? DEFAULT_API_OPENAI_URL, nonce()),
			{ method: "HEAD", redirect: "manual", headers: { connection: "close" } },
			options.timeoutMs ?? DEFAULT_API_OPENAI_TIMEOUT_MS,
			options.signal,
		);
		return true;
	} catch {
		return false;
	}
}

/** Benchmark aggregate used by `omp gate bench` and the gate's full check. */
export async function collectFullCheck(config: GateConfig, options: FullCheckDeps = {}): Promise<FullCheck> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const hostKeys = Object.keys(config.traces.hosts);
	const fetch = options.fetch;
	const clockDep = { clock, fetch, nonce: options.nonce, signal: options.signal };
	const dnsPromise = collectDnsSnapshot(config.dns.leak, {
		...clockDep,
		resultBaseUrl: options.resultBaseUrl ?? config.purity.sources.risk.url,
		probeCount: options.probeCount,
		waitMs: options.waitMs,
		attempts: options.attempts,
		retryWaitMs: options.retryWaitMs,
		geoLimit: options.geoLimit,
		probeTimeoutMs: options.probeTimeoutMs,
		resultTimeoutMs: options.resultTimeoutMs,
		geoTimeoutMs: options.geoTimeoutMs,
		token: options.token,
	});
	const apiPromise =
		options.apiOpenaiUrl === null
			? Promise.resolve(false)
			: probeApiOpenaiReachable({
					...clockDep,
					url: options.apiOpenaiUrl,
					timeoutMs: options.apiOpenaiTimeoutMs,
				});
	const tracePromises = hostKeys.map(host =>
		collectTraceSnapshot(config.traces.hosts[host], {
			...clockDep,
			timeoutMs: options.traceTimeoutMs,
		}),
	);
	const [dns, apiOpenai, ...traceResults] = await Promise.all([dnsPromise, apiPromise, ...tracePromises]);
	const traces: Partial<Record<string, TraceSnapshot>> = {};
	const traceErrors: Partial<Record<string, string>> = {};
	for (const [index, host] of hostKeys.entries()) {
		const trace = traceResults[index] ?? null;
		if (trace) traces[host] = trace;
		else traceErrors[host] = `${config.traces.hosts[host]} trace failed`;
	}
	const risks: Partial<Record<string, RiskSnapshot>> = {};
	const riskHosts = ["chatgpt", "claude"].filter(host => host in config.traces.hosts);
	await Promise.all(
		riskHosts.map(async host => {
			const trace = traces[host];
			if (!trace) return;
			const risk = await collectRiskSnapshot(config.purity.sources.risk, trace.ip, clockDep);
			if (risk) risks[host] = risk;
		}),
	);
	const purityIp =
		traces.cloudflare?.ip ??
		traces.chatgpt?.ip ??
		traceResults.find((trace): trace is TraceSnapshot => trace !== null)?.ip;
	const purity = purityIp ? await collectPuritySnapshot(config.purity, purityIp, clockDep) : null;
	return { at: clock.isoNow(), traces, traceErrors, risks, purity, dns, apiOpenai };
}

/* ------------------------------------------------------------------------- */
/* Evaluators                                                                 */
/* ------------------------------------------------------------------------- */

const PURITY_REASON_ORDER: readonly RefusalReason[] = [
	"purity_source_missing",
	"purity_hard_flag",
	"purity_suspicious",
	"purity_risk",
	"purity_trust_score",
	"purity_country",
];

const TRACE_REASON_ORDER: readonly RefusalReason[] = ["trace_unreachable", "trace_mismatch", "api_openai_unreachable"];

const HOSTING_CLASSIFICATION_RE = /hosting|cloud/i;

function normalizeCountry(value: string | null | undefined): string {
	return (value ?? "").trim().toUpperCase();
}

function patternMatches(value: string, pattern: string): boolean {
	const haystack = value.trim().toLowerCase();
	const needle = pattern.trim().toLowerCase();
	return needle.length > 0 && (haystack === needle || haystack.includes(needle));
}

function asnNumbers(entries: readonly string[]): number[] {
	return entries.map(parseAsn).filter((value): value is number => value !== null);
}

interface ProblemSink {
	problem(reason: RefusalReason, message: string): void;
	warn(message: string): void;
}

function evaluateCountry(
	label: string,
	countryCode: string,
	config: PurityConfig,
	expectedCountry: string,
	sink: ProblemSink,
): void {
	const country = normalizeCountry(countryCode);
	if (country.length === 0) {
		if (config.country.mustMatchTrace) sink.warn(`${label}: country unavailable`);
		return;
	}
	if (config.country.forbid.map(normalizeCountry).includes(country)) {
		sink.problem("purity_country", `${label}: country ${country} is forbidden`);
	}
	if (config.country.mustMatchTrace) {
		if (expectedCountry.length === 0) sink.warn(`${label}: expected country unavailable; match skipped`);
		else if (country !== expectedCountry)
			sink.problem("purity_country", `${label}: country ${country} != ${expectedCountry}`);
	}
}

function evaluateAsnAndIsp(
	label: string,
	asn: number | null,
	isp: string,
	config: PurityConfig,
	sink: ProblemSink,
): void {
	const allow = asnNumbers(config.asn.allow);
	const deny = asnNumbers(config.asn.deny);
	if (asn !== null) {
		if (deny.includes(asn)) sink.problem("purity_hard_flag", `${label}: ASN AS${asn} is denied`);
		else if (allow.length > 0 && !allow.includes(asn)) {
			sink.problem("purity_hard_flag", `${label}: ASN AS${asn} is not allowed`);
		}
	} else if (allow.length > 0) {
		sink.problem("purity_hard_flag", `${label}: ASN unavailable with an ASN allow-list`);
	}
	if (config.isp.deny.some(pattern => patternMatches(isp, pattern))) {
		sink.problem("purity_hard_flag", `${label}: ISP "${isp}" is denied`);
	}
	if (config.isp.allow.length > 0 && !config.isp.allow.some(pattern => patternMatches(isp, pattern))) {
		sink.problem("purity_hard_flag", `${label}: ISP "${isp || "unknown"}" is not allowed`);
	}
}

function evaluateSignals(label: string, signals: readonly string[], config: PurityConfig, sink: ProblemSink): void {
	const deny = config.signals.deny.map(signal => signal.trim().toLowerCase()).filter(Boolean);
	if (deny.length === 0) return;
	const present = signals.filter(signal => deny.includes(signal.trim().toLowerCase()));
	if (present.length > 0) sink.problem("purity_hard_flag", `${label}: signals ${present.join(", ")}`);
}

const RISK_FLAG_FIELDS: Record<PurityFlagName, keyof RiskSnapshot> = {
	proxy: "isProxy",
	vpn: "isVpn",
	tor: "isTor",
	abuser: "isAbuser",
	hosting: "isDatacenter",
};

function evaluatePuritySource(
	name: string,
	source: PuritySource,
	config: PurityConfig,
	expectedCountry: string,
	sink: ProblemSink,
): void {
	for (const flag of config.hardFlags) {
		if (source.flags[flag] === true) sink.problem("purity_hard_flag", `${name}: ${flag}`);
	}
	if (config.blockSuspicious && source.suspicious === true) sink.problem("purity_suspicious", `${name}: suspicious`);
	if (source.risk !== null && source.risk >= config.maxRisk) {
		sink.problem("purity_risk", `${name}: risk ${source.risk} >= ${config.maxRisk}`);
	}
	for (const pattern of config.classification.denyRegex) {
		try {
			if (new RegExp(pattern).test(source.classification)) {
				sink.problem("purity_hard_flag", `${name}: classification "${source.classification}" matches /${pattern}/`);
			}
		} catch {
			sink.warn(`${name}: invalid denyRegex /${pattern}/`);
		}
	}
	const hosting = source.flags.hosting === true || HOSTING_CLASSIFICATION_RE.test(source.classification);
	if (hosting && config.classification.hosting === "block") {
		sink.problem("purity_hard_flag", `${name}: hosting/cloud classification`);
	} else if (hosting && config.classification.hosting === "warn") {
		sink.warn(`${name}: hosting/cloud classification (${source.classification || "hosting"})`);
	}
	evaluateCountry(name, source.countryCode, config, expectedCountry, sink);
	evaluateAsnAndIsp(name, source.asn, source.isp, config, sink);
	evaluateSignals(name, source.signals, config, sink);
}

function evaluateRiskSnapshot(
	risk: RiskSnapshot,
	config: PurityConfig,
	expectedCountry: string,
	sink: ProblemSink,
): void {
	for (const flag of config.hardFlags) {
		const field = RISK_FLAG_FIELDS[flag];
		if (risk[field] === true) sink.problem("purity_hard_flag", `risk: ${flag}`);
	}
	const hostingIsHard = config.hardFlags.includes("hosting");
	if (risk.isDatacenter === true && !hostingIsHard) {
		if (config.classification.hosting === "block") sink.problem("purity_hard_flag", "risk: datacenter IP");
		else if (config.classification.hosting === "warn") sink.warn("risk: datacenter IP");
	}
	if (risk.trustScore !== null && risk.trustScore < config.minTrustScore) {
		sink.problem("purity_trust_score", `risk: trust ${risk.trustScore} < ${config.minTrustScore}`);
	}
	if (risk.isResidential === false) sink.warn("risk: non-residential IP");
	evaluateCountry("risk", risk.countryCode, config, expectedCountry, sink);
	evaluateAsnAndIsp("risk", risk.asn, risk.isp, config, sink);
	evaluateSignals("risk", [], config, sink);
}

function uniqueStrings(values: readonly string[]): string[] {
	return [...new Set(values)];
}

export function evaluatePurity(config: PurityConfig, input: PurityEvaluationInput): PurityVerdict {
	const problems: string[] = [];
	const warnings: string[] = [];
	const reasons = new Set<RefusalReason>();
	const sink: ProblemSink = {
		problem(reason, message) {
			reasons.add(reason);
			problems.push(message);
		},
		warn(message) {
			warnings.push(message);
		},
	};
	const snapshot = input.snapshot;
	if (!snapshot) {
		sink.problem("purity_source_missing", "purity snapshot is missing");
		return finishPurityVerdict(problems, warnings, snapshot, reasons);
	}
	const required = new Set(config.requireSources);
	const expectedCountry = normalizeCountry(input.expectedCountry ?? "");
	for (const name of ["cdnping", "ip125"] as const) {
		const source = snapshot[name];
		if (!source) {
			if (required.has(name)) sink.problem("purity_source_missing", `${name}: required source missing`);
			else sink.warn(`${name}: source missing`);
			continue;
		}
		evaluatePuritySource(name, source, config, expectedCountry, sink);
	}
	if (!snapshot.risk) {
		if (required.has("risk")) sink.problem("purity_source_missing", "risk: required source missing");
		else sink.warn("risk: source missing");
	} else {
		evaluateRiskSnapshot(snapshot.risk, config, expectedCountry, sink);
	}
	for (const error of snapshot.errors) sink.warn(error);
	return finishPurityVerdict(problems, warnings, snapshot, reasons);
}

function finishPurityVerdict(
	problems: readonly string[],
	warnings: readonly string[],
	snapshot: PuritySnapshot | null,
	reasons: ReadonlySet<RefusalReason>,
): PurityVerdict {
	const dedupedProblems = uniqueStrings(problems);
	const ok = dedupedProblems.length === 0;
	const reason = ok
		? undefined
		: (PURITY_REASON_ORDER.find(candidate => reasons.has(candidate)) ?? "purity_hard_flag");
	return { ok, problems: dedupedProblems, warnings: uniqueStrings(warnings), snapshot, reason };
}

export function createPurityEvaluator(config: PurityConfig): PurityEvaluator {
	return {
		config,
		evaluate: input => evaluatePurity(config, input),
	};
}

export interface TraceEvaluationInput {
	traces: Partial<Record<string, TraceSnapshot | null>>;
	traceErrors?: Partial<Record<string, string>>;
	apiOpenai?: boolean | null;
}

/** Trace-loc/warp/gateway/API checks; every host in `traces.hosts` must answer. */
export function evaluateTraces(config: TracesConfig, input: TraceEvaluationInput): TraceVerdict {
	const problems: string[] = [];
	const warnings: string[] = [];
	const reasons = new Set<RefusalReason>();
	const problem = (reason: RefusalReason, message: string) => {
		reasons.add(reason);
		problems.push(message);
	};
	const expectedLoc = normalizeCountry(config.requireLoc);
	for (const host of Object.keys(config.hosts)) {
		const trace = input.traces[host] ?? null;
		if (!trace) {
			problem("trace_unreachable", `${host}: ${input.traceErrors?.[host] ?? "trace failed"}`);
			continue;
		}
		if (expectedLoc.length > 0 && normalizeCountry(trace.loc) !== expectedLoc) {
			problem("trace_mismatch", `${host}: loc ${normalizeCountry(trace.loc) || "?"} != ${expectedLoc}`);
		}
		if (config.requireWarpOff && trace.warp.trim().toLowerCase() !== "off") {
			problem("trace_mismatch", `${host}: warp=${trace.warp}`);
		}
		if (config.requireGatewayOff && trace.gateway.trim().toLowerCase() !== "off") {
			problem("trace_mismatch", `${host}: gateway=${trace.gateway}`);
		}
	}
	if (config.requireApiOpenai && input.apiOpenai !== true) {
		problem("api_openai_unreachable", "api.openai.com is unreachable");
	}
	const dedupedProblems = uniqueStrings(problems);
	const ok = dedupedProblems.length === 0;
	const reason = ok ? undefined : (TRACE_REASON_ORDER.find(candidate => reasons.has(candidate)) ?? "trace_mismatch");
	return { ok, problems: dedupedProblems, warnings: uniqueStrings(warnings), reason };
}

export function evaluateDns(config: DnsConfig, snapshot: DnsSnapshot | null): DnsVerdict {
	if (!snapshot) {
		return { ok: true, problems: [], warnings: ["dns leak check did not run"] };
	}
	const problems: string[] = [];
	const warnings: string[] = [];
	const forbid = new Set(config.leak.forbidCountries.map(normalizeCountry));
	const require = new Set(config.leak.requireCountries.map(normalizeCountry));
	if (snapshot.resolvers.length === 0) {
		const message = "no plaintext DNS resolvers observed";
		if (config.leak.requireAnyResolver) problems.push(message);
		else warnings.push(`${message} (DoH/DoT?)`);
	}
	for (const resolver of snapshot.resolvers) {
		if (isPrivateOrLocalIp(resolver)) problems.push(`resolver ${resolver} is private/loopback/metadata`);
	}
	const observedCountries = new Set<string>();
	for (const geo of snapshot.geo) {
		const country = normalizeCountry(geo.countryCode);
		if (country.length > 0) observedCountries.add(country);
		if (country.length > 0 && forbid.has(country)) {
			problems.push(`resolver ${geo.ip} country ${country} is forbidden`);
		}
	}
	if (
		snapshot.hasChinaResolver &&
		forbid.has("CN") &&
		!snapshot.geo.some(geo => normalizeCountry(geo.countryCode) === "CN")
	) {
		problems.push("CN resolver observed");
	} else if (snapshot.hasChinaResolver && !forbid.has("CN")) {
		warnings.push("CN resolver observed (not forbidden by config)");
	}
	if (require.size > 0) {
		if (snapshot.geo.length === 0) {
			warnings.push("resolver geo unavailable; required-country check skipped");
		} else if (![...require].some(country => observedCountries.has(country))) {
			problems.push(`no resolver in required countries [${[...require].join(", ")}]`);
		}
	}
	const dedupedProblems = uniqueStrings(problems);
	return {
		ok: dedupedProblems.length === 0,
		problems: dedupedProblems,
		warnings: uniqueStrings(warnings),
		reason: dedupedProblems.length === 0 ? undefined : "dns_leak",
	};
}

/* ------------------------------------------------------------------------- */
/* Config-bound collector                                                     */
/* ------------------------------------------------------------------------- */

export interface PurityCollector {
	readonly config: GateConfig;
	collectTrace(host: string): Promise<TraceSnapshot | null>;
	collectRisk(ip: string): Promise<RiskSnapshot | null>;
	collectPurity(ip: string): Promise<PuritySnapshot>;
	collectDns(): Promise<DnsSnapshot | null>;
	probeApiOpenai(): Promise<boolean>;
	collectFullCheck(): Promise<FullCheck>;
}

/** Bind a `GateConfig` and injected fetch/clock to the collector functions. */
export function createPurityCollector(config: GateConfig, deps: FullCheckDeps = {}): PurityCollector {
	const base = { fetch: deps.fetch, clock: deps.clock, nonce: deps.nonce, signal: deps.signal };
	const dnsOptions: DnsLeakCollectorOptions = {
		...base,
		resultBaseUrl: deps.resultBaseUrl ?? config.purity.sources.risk.url,
		probeCount: deps.probeCount,
		waitMs: deps.waitMs,
		attempts: deps.attempts,
		retryWaitMs: deps.retryWaitMs,
		geoLimit: deps.geoLimit,
		probeTimeoutMs: deps.probeTimeoutMs,
		resultTimeoutMs: deps.resultTimeoutMs,
		geoTimeoutMs: deps.geoTimeoutMs,
		token: deps.token,
	};
	return {
		config,
		collectTrace: host => {
			const hostname = config.traces.hosts[host];
			if (!hostname) return Promise.resolve(null);
			return collectTraceSnapshot(hostname, { ...base, timeoutMs: deps.traceTimeoutMs });
		},
		collectRisk: ip => collectRiskSnapshot(config.purity.sources.risk, ip, base),
		collectPurity: ip => collectPuritySnapshot(config.purity, ip, base),
		collectDns: () => collectDnsSnapshot(config.dns.leak, dnsOptions),
		probeApiOpenai: () =>
			deps.apiOpenaiUrl === null
				? Promise.resolve(false)
				: probeApiOpenaiReachable({ ...base, url: deps.apiOpenaiUrl, timeoutMs: deps.apiOpenaiTimeoutMs }),
		collectFullCheck: () => collectFullCheck(config, deps),
	};
}

export { PURITY_BENCHMARK_NAMES, PURITY_FLAG_NAMES };
