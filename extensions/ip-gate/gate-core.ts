/**
 * IP gate core.
 *
 * Collects the same signals as https://ip.net.coffee/#/gpt and /#/claude (shown
 * in omp's dashboard at /#/ip-check) without a browser:
 *
 *  - `<site>/cdn-cgi/trace` for the real egress IP, region, colo and warp flags
 *  - `ip.net.coffee/api/iprisk/<ip>` for trust score and abuse/VPN/datacenter flags
 *  - the `d.ip.net.coffee` token dance plus `/api/dns/result/<token>` for the
 *    DNS resolvers that resolve our queries (the page's DNS-leak check)
 *
 * A lock snapshots those signals; every gated provider request re-checks the
 * traces against it, and a low-frequency monitor refreshes risk/DNS and records
 * mismatches that poison the next request.
 */
import * as fs from "node:fs/promises";
import * as path from "node:path";

export const GATE_VERSION = 1;
export const IP_NET_COFFEE = "https://ip.net.coffee";
export const CDNPING = "https://cdnping.org";
export const IP125 = "https://ip125.com";

/** Countries where OpenAI/Anthropic block or heavily risk-control sessions (ip.net.coffee's list). */
export const RESTRICTED_CC = new Set(["CN", "HK", "MO", "RU", "KP", "IR", "SY", "CU", "BY", "VE"]);

export const TRACE_HOSTS = {
	chatgpt: "chatgpt.com",
	claude: "claude.ai",
	cloudflare: "1.1.1.1",
} as const;

export type HostKey = keyof typeof TRACE_HOSTS;

/** Providers gated by default; DeepSeek and other domestic providers stay out. */
export const DEFAULT_GATED_PROVIDERS = ["openai-codex", "codex", "openai", "anthropic", "antigravity-cli"];

/** Which egress checks a gated provider's requests must match. */
export const DEFAULT_PROVIDER_HOSTS: Record<string, HostKey[]> = {
	"openai-codex": ["chatgpt", "cloudflare"],
	codex: ["chatgpt", "cloudflare"],
	openai: ["chatgpt", "cloudflare"],
	anthropic: ["claude", "cloudflare"],
	"antigravity-cli": ["cloudflare"],
};

export interface TraceSnapshot {
	ip: string;
	loc: string;
	colo: string;
	warp: string;
	gateway: string;
	at: string;
}

export interface RiskSnapshot {
	ip: string;
	countryCode: string;
	asn: number | null;
	isp: string;
	trustScore: number | null;
	isDatacenter: boolean | null;
	isResidential: boolean | null;
	isVpn: boolean | null;
	isProxy: boolean | null;
	isTor: boolean | null;
	isAbuser: boolean | null;
	isCrawler: boolean | null;
	at: string;
}

/** Third-party IP-purity probes. These are signals, not a replacement for the trace lock. */
export interface PurityFlags {
	proxy: boolean | null;
	vpn: boolean | null;
	tor: boolean | null;
	abuser: boolean | null;
	hosting: boolean | null;
}

export interface PuritySource {
	at: string;
	ip: string;
	countryCode: string;
	asn: number | null;
	isp: string;
	classification: string;
	risk: number | null;
	native: string;
	signals: string[];
	flags: PurityFlags;
	suspicious: boolean | null;
}

export interface PuritySnapshot {
	at: string;
	ip: string;
	cdnping: PuritySource | null;
	ip125: PuritySource | null;
	errors: string[];
}

export interface PurityState {
	at: string;
	status: "ok" | "warning" | "mismatch";
	problems: string[];
	warnings: string[];
	snapshot: PuritySnapshot;
}

export interface DnsGeo {
	ip: string;
	countryCode: string;
	isp: string;
}

export interface DnsSnapshot {
	resolvers: string[];
	geo: DnsGeo[];
	hasChinaResolver: boolean;
	ispSet: string[];
	at: string;
}

export interface LockSnapshot {
	version: 1;
	lockedAt: string;
	traces: Partial<Record<HostKey, TraceSnapshot>>;
	risks: Partial<Record<HostKey, RiskSnapshot>>;
	dns: DnsSnapshot | null;
	apiOpenai: boolean;
	gatedProviders: string[];
}

export interface FullCheck {
	at: string;
	traces: Partial<Record<HostKey, TraceSnapshot>>;
	traceErrors: Partial<Record<HostKey, string>>;
	risks: Partial<Record<HostKey, RiskSnapshot>>;
	dns: DnsSnapshot | null;
	apiOpenai: boolean;
}

export interface SlowHostState {
	at: string;
	status: "ok" | "mismatch";
	problems: string[];
	trace?: TraceSnapshot;
	risk?: RiskSnapshot;
	riskAt?: string;
	riskProblems?: string[];
}

export interface GateState {
	version: 1;
	enabled: boolean;
	lock: LockSnapshot | null;
	config?: {
		gatedProviders?: string[];
		providerHosts?: Partial<Record<string, HostKey[]>>;
	};
	slow?: {
		at: string;
		dns?: {
			at: string;
			status: "ok" | "mismatch";
			problems: string[];
			snapshot?: DnsSnapshot;
		};
		hosts?: Partial<Record<HostKey, SlowHostState>>;
	};
	lastViolation?: {
		at: string;
		provider: string;
		problems: string[];
	};
	purity?: PurityState;
	monitor?: {
		pid: number;
		heartbeatAt: number;
	};
}

export function emptyGateState(): GateState {
	return { version: GATE_VERSION, enabled: false, lock: null };
}

export function gateDir(agentDir: string): string {
	const override = process.env.PI_IP_GATE_DIR?.trim();
	return override ? override : path.join(agentDir, "ip-gate");
}

export function gateStatePath(agentDir: string): string {
	return path.join(gateDir(agentDir), "state.json");
}

export function gateLogPath(agentDir: string): string {
	return path.join(gateDir(agentDir), "gate.log");
}

export async function readGateState(agentDir: string): Promise<GateState | null> {
	try {
		const raw = await fs.readFile(gateStatePath(agentDir), "utf8");
		const parsed = JSON.parse(raw) as GateState;
		if (!parsed || parsed.version !== GATE_VERSION) return null;
		return parsed;
	} catch {
		return null;
	}
}

export async function writeGateState(agentDir: string, state: GateState): Promise<void> {
	const dir = gateDir(agentDir);
	await fs.mkdir(dir, { recursive: true });
	const file = gateStatePath(agentDir);
	const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
	await fs.writeFile(tmp, `${JSON.stringify(state, null, 2)}\n`, "utf8");
	await fs.rename(tmp, file);
}

/** Read-modify-write against the freshest state so a monitor cannot resurrect stale lock flags. */
export async function updateGateState(
	agentDir: string,
	mutate: (state: GateState) => GateState | void,
): Promise<GateState> {
	const current = (await readGateState(agentDir)) ?? emptyGateState();
	const next = mutate(current) ?? current;
	next.version = GATE_VERSION;
	await writeGateState(agentDir, next);
	return next;
}

export async function appendGateLog(agentDir: string, line: string): Promise<void> {
	try {
		await fs.mkdir(gateDir(agentDir), { recursive: true });
		await fs.appendFile(gateLogPath(agentDir), `${new Date().toISOString()} ${line}\n`, "utf8");
	} catch {
		// Logging must never break enforcement.
	}
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/**
 * Cache/connection-busting query value. Bun reuses the HTTPS proxy tunnel for
 * the same URL, so a node switch in Clash would otherwise be invisible: after
 * switching, a repeated trace kept reporting the old node's IP. A unique query
 * forces a fresh tunnel through the currently selected node.
 */
let nonceCounter = 0;
function nonce(): string {
	nonceCounter = (nonceCounter + 1) >>> 0;
	return `${Date.now().toString(36)}${nonceCounter.toString(36)}${Math.random().toString(36).slice(2, 6)}`;
}

function isIPv4(ip: string): boolean {
	return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip);
}

/** Runs one trace fetch; null means the check could not be completed. */
export async function collectTrace(host: HostKey, timeoutMs = 4000): Promise<TraceSnapshot | null> {
	try {
		const response = await fetch(`https://${TRACE_HOSTS[host]}/cdn-cgi/trace?_ipgate=${nonce()}`, {
			signal: AbortSignal.timeout(timeoutMs),
			headers: { "cache-control": "no-cache", connection: "close" },
		});
		if (!response.ok) return null;
		const text = await response.text();
		const fields: Record<string, string> = {};
		for (const line of text.trim().split("\n")) {
			const eq = line.indexOf("=");
			if (eq > 0) fields[line.slice(0, eq)] = line.slice(eq + 1);
		}
		if (!fields.ip) return null;
		return {
			ip: fields.ip,
			loc: fields.loc ?? "",
			colo: fields.colo ?? "",
			warp: fields.warp ?? "off",
			gateway: fields.gateway ?? "off",
			at: new Date().toISOString(),
		};
	} catch {
		return null;
	}
}

/** ip.net.coffee's risk lookup, mirroring the GPT/Claude check pages. */
export async function collectRisk(ip: string, timeoutMs = 8000): Promise<RiskSnapshot | null> {
	if (!isIPv4(ip)) return null;
	try {
		const response = await fetch(`${IP_NET_COFFEE}/api/iprisk/${encodeURIComponent(ip)}?_ipgate=${nonce()}`, {
			signal: AbortSignal.timeout(timeoutMs),
			headers: { connection: "close" },
		});
		if (!response.ok) return null;
		const data = (await response.json()) as Record<string, unknown>;
		const bool = (value: unknown) => (typeof value === "boolean" ? value : null);
		const num = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? value : null);
		return {
			ip,
			countryCode: typeof data.countryCode === "string" ? data.countryCode : "",
			asn: num(data.asn),
			isp: typeof data.asOrganization === "string" ? data.asOrganization : "",
			trustScore: num(data.trust_score),
			isDatacenter: bool(data.is_datacenter),
			isResidential: bool(data.isResidential),
			isVpn: bool(data.is_vpn),
			isProxy: bool(data.is_proxy),
			isTor: bool(data.is_tor),
			isAbuser: bool(data.is_abuser),
			isCrawler: bool(data.is_crawler),
			at: new Date().toISOString(),
		};
	} catch {
		return null;
	}
}

function recordOf(value: unknown): Record<string, unknown> | undefined {
	return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
}

function boolOf(value: unknown): boolean | null {
	return typeof value === "boolean" ? value : null;
}

function numOf(value: unknown): number | null {
	return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function stringOf(value: unknown): string {
	return typeof value === "string" ? value : "";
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

/** cdnping's browserless IP-intel endpoint, the same data behind cdnping.org/ip. */
async function collectCdnpingPurity(ip: string, timeoutMs: number): Promise<PuritySource | null> {
	try {
		const response = await fetch(`${CDNPING}/api/ip/${encodeURIComponent(ip)}?_ipgate=${nonce()}`, {
			signal: AbortSignal.timeout(timeoutMs),
			headers: { connection: "close" },
		});
		if (!response.ok) return null;
		const data = (await response.json()) as Record<string, unknown>;
		const intel = recordOf(data.intel);
		if (!intel) return null;
		const flags = recordOf(intel.flags) ?? {};
		const signals = Array.isArray(intel.signals)
			? intel.signals.filter((value): value is string => typeof value === "string")
			: [];
		const hosting =
			boolOf(flags.hosting) === true || boolOf(flags.hostingAsn) === true || boolOf(flags.hostingName) === true;
		return {
			at: new Date().toISOString(),
			ip,
			countryCode: stringOf(nested(intel, "geo", "country")),
			asn: numOf(intel.asn),
			isp: stringOf(intel.isp),
			classification: stringOf(intel.type),
			risk: numOf(intel.risk),
			native: stringOf(intel.native),
			signals,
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
	} catch {
		return null;
	}
}

/** ip125's browserless analysis endpoint, including the Blackbox signal bundle. */
async function collectIp125Purity(ip: string, timeoutMs: number): Promise<PuritySource | null> {
	try {
		const response = await fetch(`${IP125}/api/analysis?ip=${encodeURIComponent(ip)}&_ipgate=${nonce()}`, {
			signal: AbortSignal.timeout(timeoutMs),
			headers: { connection: "close" },
		});
		if (!response.ok) return null;
		const data = (await response.json()) as Record<string, unknown>;
		const blackbox = recordOf(nested(data, "crowd", "blackbox", "data"));
		const signals = recordOf(nested(blackbox, "signals")) ?? {};
		const hard = (key: string): boolean | null => boolOf(signals[key]);
		const trueSignals = Object.entries(signals)
			.filter(([, value]) => value === true)
			.map(([key]) => key);
		const radar = recordOf(data.radar) ?? {};
		const ipapi = recordOf(nested(data, "sources", "ipapi")) ?? {};
		const ipinfo = recordOf(nested(data, "sources", "ipinfo")) ?? {};
		const asn = numOf(data.asn) ?? (blackbox ? numOf(nested(blackbox, "asn", "number")) : null);
		return {
			at: new Date().toISOString(),
			ip,
			countryCode: stringOf(ipapi.countryCode) || stringOf(ipinfo.countryCode),
			asn,
			isp: stringOf(ipinfo.org) || stringOf(ipapi.isp),
			classification: stringOf(radar.category) || stringOf(blackbox?.classification),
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
	} catch {
		return null;
	}
}

/** Two independent purity sources, fetched in parallel; failures stay local to one source. */
export async function collectPurity(ip: string, timeoutMs = 12000): Promise<PuritySnapshot> {
	const at = new Date().toISOString();
	if (!isIPv4(ip)) return { at, ip, cdnping: null, ip125: null, errors: [`无效 IPv4: ${ip}`] };
	const [cdnping, ip125] = await Promise.all([collectCdnpingPurity(ip, timeoutMs), collectIp125Purity(ip, timeoutMs)]);
	const errors: string[] = [];
	if (!cdnping) errors.push("cdnping 查询失败");
	if (!ip125) errors.push("ip125 查询失败");
	return { at, ip, cdnping, ip125, errors };
}

const HARD_PURITY_FLAGS = ["tor", "proxy", "vpn", "abuser"] as const;

/** Turn third-party signals into gate problems (block) and warnings (display only). */
export function evaluatePurity(
	lock: LockSnapshot,
	snapshot: PuritySnapshot,
): { problems: string[]; warnings: string[] } {
	const problems: string[] = [];
	const warnings: string[] = [];
	const expectedCC = (lock.traces.chatgpt?.loc ?? lock.traces.cloudflare?.loc ?? "").toUpperCase();
	for (const [name, source] of [
		["cdnping", snapshot.cdnping],
		["ip125", snapshot.ip125],
	] as const) {
		if (!source) continue;
		for (const flag of HARD_PURITY_FLAGS) {
			if (source.flags[flag] === true) problems.push(`${name}: ${flag}`);
		}
		if (source.suspicious === true) problems.push(`${name}: 可疑信号`);
		if (source.risk !== null && source.risk >= 50) problems.push(`${name}: risk=${source.risk}`);
		if (expectedCC && source.countryCode && source.countryCode.toUpperCase() !== expectedCC) {
			problems.push(`${name}: 国家 ${source.countryCode} != ${expectedCC}`);
		}
		const hosting = source.flags.hosting === true || /hosting|cloud/i.test(source.classification);
		if (hosting) warnings.push(`${name}: 机房/云标记 (${source.classification || "hosting"})`);
		const extra = source.signals.filter(
			signal => !HARD_PURITY_FLAGS.includes(signal as (typeof HARD_PURITY_FLAGS)[number]),
		);
		if (extra.length > 0) warnings.push(`${name}: ${extra.slice(0, 4).join(", ")}`);
	}
	warnings.push(...snapshot.errors);
	return { problems: [...new Set(problems)], warnings: [...new Set(warnings)] };
}

/**
 * The page's DNS-leak check: resolve random subdomains under the site's
 * authoritative DNS, then read back which resolvers were seen. Slow (~4 s),
 * so only the lock and the low-frequency monitor call it.
 */
export async function collectDns(): Promise<DnsSnapshot | null> {
	const token = `${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
	try {
		await Promise.all(
			Array.from({ length: 5 }, async (_, index) => {
				try {
					const response = await fetch(
						`https://${token}-${index + 1}.d.ip.net.coffee/pixel.gif?_=${Date.now()}&_ipgate=${nonce()}`,
						{
							signal: AbortSignal.timeout(3000),
						},
					);
					await response.body?.cancel();
				} catch {
					// A failed probe simply means that round saw no resolver.
				}
			}),
		);
		await sleep(1500);
		let resolvers: string[] = [];
		for (let attempt = 0; attempt < 3; attempt++) {
			try {
				const response = await fetch(`${IP_NET_COFFEE}/api/dns/result/${token}?_ipgate=${nonce()}`, {
					signal: AbortSignal.timeout(5000),
					headers: { connection: "close" },
				});
				if (response.ok) {
					const data = (await response.json()) as { dns_servers?: unknown };
					resolvers = Array.isArray(data.dns_servers)
						? data.dns_servers.filter((value): value is string => typeof value === "string" && value.length > 0)
						: [];
					if (resolvers.length > 0) break;
				}
			} catch {
				// Keep polling; the authoritative DNS may still be collecting.
			}
			if (attempt < 2) await sleep(1500);
		}
		resolvers = [...new Set(resolvers)];
		const geo = await Promise.all(
			resolvers.slice(0, 10).map(async resolver => {
				try {
					const response = await fetch(
						`${IP_NET_COFFEE}/api/geoip/${encodeURIComponent(resolver)}?_ipgate=${nonce()}`,
						{
							signal: AbortSignal.timeout(5000),
							headers: { connection: "close" },
						},
					);
					if (!response.ok) return { ip: resolver, countryCode: "", isp: "" } satisfies DnsGeo;
					const data = (await response.json()) as { country_code?: unknown; isp?: unknown };
					return {
						ip: resolver,
						countryCode: typeof data.country_code === "string" ? data.country_code : "",
						isp: typeof data.isp === "string" ? data.isp : "",
					} satisfies DnsGeo;
				} catch {
					return { ip: resolver, countryCode: "", isp: "" } satisfies DnsGeo;
				}
			}),
		);
		const hasChinaResolver = geo.some(item => item.countryCode.toLowerCase() === "cn");
		const ispSet = [...new Set(geo.map(item => item.isp.trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
		return { resolvers, geo, hasChinaResolver, ispSet, at: new Date().toISOString() };
	} catch {
		return null;
	}
}

/** Any HTTP answer means the Codex/API link is reachable; only a network failure counts as down. */
export async function probeApiOpenai(timeoutMs = 6000): Promise<boolean> {
	try {
		await fetch(`https://api.openai.com/?_ipgate=${nonce()}`, {
			method: "HEAD",
			signal: AbortSignal.timeout(timeoutMs),
			redirect: "manual",
			headers: { connection: "close" },
		});
		return true;
	} catch {
		return false;
	}
}

export async function collectFullCheck(hosts: HostKey[] = Object.keys(TRACE_HOSTS) as HostKey[]): Promise<FullCheck> {
	const [dns, apiOpenai, ...traces] = await Promise.all([
		collectDns(),
		probeApiOpenai(),
		...hosts.map(host => collectTrace(host)),
	]);
	const traceMap: Partial<Record<HostKey, TraceSnapshot>> = {};
	const traceErrors: Partial<Record<HostKey, string>> = {};
	hosts.forEach((host, index) => {
		const trace = traces[index] ?? null;
		if (trace) traceMap[host] = trace;
		else traceErrors[host] = `${TRACE_HOSTS[host]} trace 失败`;
	});
	const riskHosts: HostKey[] = ["chatgpt", "claude"];
	const risks: Partial<Record<HostKey, RiskSnapshot>> = {};
	await Promise.all(
		riskHosts.map(async host => {
			const trace = traceMap[host];
			if (!trace) return;
			const risk = await collectRisk(trace.ip);
			if (risk) risks[host] = risk;
		}),
	);
	return {
		at: new Date().toISOString(),
		traces: traceMap,
		traceErrors,
		risks,
		dns,
		apiOpenai,
	};
}

export function isRestrictedCountry(countryCode: string | undefined): string | null {
	const cc = (countryCode ?? "").trim().toUpperCase();
	return cc && RESTRICTED_CC.has(cc) ? cc : null;
}

/** Hard problems refuse a lock; warnings are shown but allowed. */
export function validateLock(check: FullCheck): { problems: string[]; warnings: string[] } {
	const problems: string[] = [];
	const warnings: string[] = [];
	for (const host of Object.keys(TRACE_HOSTS) as HostKey[]) {
		if (!check.traces[host]) problems.push(check.traceErrors[host] ?? `${host} trace 失败`);
	}
	const egressCC = check.traces.cloudflare?.loc ?? check.traces.chatgpt?.loc ?? "";
	for (const host of ["chatgpt", "claude"] as const) {
		const trace = check.traces[host];
		const risk = check.risks[host];
		const restricted = isRestrictedCountry(trace?.loc) ?? isRestrictedCountry(risk?.countryCode);
		if (restricted) problems.push(`${host} 出口位于受限地区 ${restricted}`);
		if (!risk) {
			warnings.push(`${host} 未取得 IP 风险数据`);
			continue;
		}
		if (risk.isAbuser) problems.push(`${host} IP 有滥用记录`);
		if (risk.isTor) problems.push(`${host} 出口是 Tor`);
		if (risk.trustScore !== null && risk.trustScore < 50) {
			problems.push(`${host} trust_score=${risk.trustScore} 过低`);
		}
		if (risk.isVpn) warnings.push(`${host} 标记为 VPN`);
		if (risk.isProxy) warnings.push(`${host} 标记为代理`);
		if (risk.isDatacenter) warnings.push(`${host} 是数据中心 IP`);
		if (risk.isResidential === false) warnings.push(`${host} 非住宅 IP`);
	}
	if (!check.dns) {
		warnings.push("DNS 泄露检测失败");
	} else if (check.dns.hasChinaResolver && egressCC.toUpperCase() !== "CN") {
		problems.push("DNS 解析器出现中国大陆出口（DNS 泄露）");
	} else if (check.dns.resolvers.length === 0) {
		warnings.push("未检测到明文 DNS 解析器（可能已用 DoH/DoT）");
	}
	if (!check.apiOpenai) warnings.push("api.openai.com 不可达");
	return { problems, warnings };
}

export function compareTraces(
	lock: LockSnapshot,
	hosts: HostKey[],
	current: Partial<Record<HostKey, TraceSnapshot | null>>,
): string[] {
	const problems: string[] = [];
	for (const host of hosts) {
		const want = lock.traces[host];
		if (!want) continue;
		const got = current[host];
		if (!got) {
			problems.push(`${host}: 无法获取出口 trace`);
			continue;
		}
		if (got.ip !== want.ip) problems.push(`${host}: 出口 IP 变了 ${want.ip} → ${got.ip}`);
		if ((got.loc || "").toUpperCase() !== (want.loc || "").toUpperCase()) {
			problems.push(`${host}: 地区变了 ${want.loc || "?"} → ${got.loc || "?"}`);
		}
		if ((got.warp || "off") !== (want.warp || "off")) problems.push(`${host}: warp ${want.warp} → ${got.warp}`);
		if ((got.gateway || "off") !== (want.gateway || "off")) {
			problems.push(`${host}: gateway ${want.gateway} → ${got.gateway}`);
		}
	}
	return problems;
}

export function compareRisk(locked: RiskSnapshot | undefined, current: RiskSnapshot | null): string[] {
	if (!locked || !current) return [];
	const problems: string[] = [];
	const fields: Array<[keyof RiskSnapshot, string]> = [
		["countryCode", "国家"],
		["asn", "ASN"],
		["isAbuser", "滥用记录"],
		["isTor", "Tor"],
		["isProxy", "代理"],
		["isVpn", "VPN"],
		["isDatacenter", "机房"],
		["isResidential", "住宅"],
	];
	for (const [field, label] of fields) {
		const want = locked[field];
		const got = current[field];
		if (want === got) continue;
		if (want === null || got === null || want === undefined || got === undefined) continue;
		problems.push(`${label} ${String(want)} → ${String(got)}`);
	}
	if (locked.trustScore !== null && current.trustScore !== null) {
		const floor = Math.min(50, locked.trustScore - 20);
		if (current.trustScore < floor) {
			problems.push(`trust_score ${locked.trustScore} → ${current.trustScore}`);
		}
	}
	return problems;
}

/**
 * The resolver ISP mix varies between checks (Google anycast and Cloudflare
 * rotate in and out), so only a resolver that is neither public DNS nor part
 * of the locked set counts as a change. A mainland resolver is always a leak
 * when the egress itself is not in mainland China.
 */
const PUBLIC_DNS_ISP = /google|cloudflare|quad9|opendns|cisco|adguard|nextdns/i;

export function compareDns(locked: DnsSnapshot | null, current: DnsSnapshot | null, egressCC: string): string[] {
	if (!locked || !current) return [];
	const problems: string[] = [];
	if (current.hasChinaResolver && egressCC.toUpperCase() !== "CN") {
		problems.push("DNS 解析器出现中国大陆出口");
	}
	if (locked.ispSet.length > 0 && current.ispSet.length > 0) {
		const known = new Set(locked.ispSet.map(value => value.toLowerCase()));
		const added = current.ispSet.filter(value => !known.has(value.toLowerCase()) && !PUBLIC_DNS_ISP.test(value));
		if (added.length > 0) problems.push(`DNS 解析器 ISP 变化: +${added.join("、")}`);
	}
	return problems;
}

export function isFresh(at: string | undefined, ttlMs: number, now = Date.now()): boolean {
	if (!at) return false;
	const parsed = Date.parse(at);
	return Number.isFinite(parsed) && now - parsed <= ttlMs;
}

export function gatedProvidersOf(state: GateState): string[] {
	if (state.config?.gatedProviders) return state.config.gatedProviders;
	// Locks created before a new default provider was added keep their old
	// snapshot; merge the current defaults so the gate covers today's providers.
	return [...new Set([...(state.lock?.gatedProviders ?? []), ...DEFAULT_GATED_PROVIDERS])];
}

export function hostsForProvider(provider: string, state: GateState): HostKey[] {
	const configured = state.config?.providerHosts?.[provider];
	if (configured && configured.length > 0) return configured;
	const builtin = DEFAULT_PROVIDER_HOSTS[provider];
	if (builtin) return builtin;
	const id = provider.toLowerCase();
	if (id.includes("anthropic") || id.includes("claude")) return ["claude", "cloudflare"];
	if (id.includes("openai") || id.includes("codex") || id.includes("gpt")) return ["chatgpt", "cloudflare"];
	return ["cloudflare"];
}
