/**
 * /ip-gate — egress guard for foreign model providers.
 *
 * `lock` snapshots the same signals the ip-check dashboard shows (chatgpt.com /
 * claude.ai / 1.1.1.1 traces, ip.net.coffee risk, DNS resolvers). Every request
 * to a gated provider re-checks the traces first; a mismatch, a failed check,
 * or a slow-loop poison refuses the request and ends the current turn with the
 * reason on screen. The process and the session stay alive — no `omp --resume`.
 */
import type { ExtensionAPI, ExtensionCommandContext, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { blockProviderRequest, getAgentDir } from "@oh-my-pi/pi-coding-agent";
import { createLockView, type LockViewResult } from "./lock-view";
import {
	appendGateLog,
	collectDns,
	collectFullCheck,
	collectPurity,
	collectRisk,
	collectTrace,
	compareDns,
	compareRisk,
	compareTraces,
	DEFAULT_GATED_PROVIDERS,
	evaluatePurity,
	type FullCheck,
	type GateState,
	gatedProvidersOf,
	gateStatePath,
	type HostKey,
	hostsForProvider,
	isFresh,
	readGateState,
	type RiskSnapshot,
	type SlowHostState,
	type TraceSnapshot,
	TRACE_HOSTS,
	updateGateState,
	validateLock,
} from "./gate-core";

const STATUS_KEY = "ip-gate";
const WEBUI_URL = "http://127.0.0.1:3847/#/ip-check?range=24h";

const MONITOR_INTERVAL_MS = 60_000;
const STATUS_REFRESH_MS = 15_000;
const HEARTBEAT_STALE_MS = 180_000;
const RISK_EVERY_MS = 10 * 60_000;
const DNS_EVERY_MS = 15 * 60_000;
const PURITY_EVERY_MS = 15 * 60_000;
const SLOW_POISON_TTL_MS = 30 * 60_000;
const RISK_POISON_TTL_MS = 2 * 60 * 60_000;
const DNS_POISON_TTL_MS = 60 * 60_000;
const PURITY_POISON_TTL_MS = 30 * 60_000;
const VIOLATION_BADGE_MS = 10 * 60_000;

let monitorStarted = false;
let monitorBusy = false;
let monitorCtx: ExtensionContext | undefined;
let lastStatusText: string | undefined;

/**
 * Enforcement probe. Bun keeps an HTTPS proxy tunnel per host alive; after a
 * Clash node switch the first request on that tunnel still reports the old
 * node. The flush request rides (and closes) any pooled tunnel; the second
 * request opens a fresh one through the currently selected node. Concurrent
 * requests for the same hosts share one check.
 */
const inFlightTraceChecks = new Map<string, Promise<Partial<Record<HostKey, TraceSnapshot | null>>>>();

async function checkHostsStrict(hosts: HostKey[]): Promise<Partial<Record<HostKey, TraceSnapshot | null>>> {
	const key = [...hosts].sort().join(",");
	const existing = inFlightTraceChecks.get(key);
	if (existing) return existing;
	const promise = (async () => {
		const current: Partial<Record<HostKey, TraceSnapshot | null>> = {};
		await Promise.all(
			hosts.map(async host => {
				await collectTrace(host);
				current[host] = await collectTrace(host);
			}),
		);
		return current;
	})().finally(() => inFlightTraceChecks.delete(key));
	inFlightTraceChecks.set(key, promise);
	return promise;
}

function isPidAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

function setStatus(ctx: ExtensionContext | undefined, text: string | undefined): void {
	if (!ctx) return;
	if (text === lastStatusText) return;
	lastStatusText = text;
	try {
		ctx.ui.setStatus(STATUS_KEY, text);
	} catch {
		// Status is cosmetic; never fail a request over it.
	}
}

function statusForState(state: GateState | null): string | undefined {
	if (!state?.enabled) return undefined;
	if (!state.lock) return "IP? 未锁定";
	if (state.lastViolation && isFresh(state.lastViolation.at, VIOLATION_BADGE_MS)) return "IP✗ 已拦截";
	const hostKeys = Object.keys(state.lock.traces) as HostKey[];
	const purityBad = Boolean(state.purity?.problems.length && isFresh(state.purity.at, PURITY_POISON_TTL_MS));
	const dnsBad = state.slow?.dns?.status === "mismatch" && isFresh(state.slow.dns.at, DNS_POISON_TTL_MS);
	const hostBad = hostKeys.some(host => {
		const slow = state.slow?.hosts?.[host];
		return (
			(slow?.status === "mismatch" && isFresh(slow.at, SLOW_POISON_TTL_MS)) ||
			(slow?.riskProblems?.length && isFresh(slow.riskAt, RISK_POISON_TTL_MS))
		);
	});
	if (purityBad || dnsBad || hostBad) return "IP✗ 指标变化";
	const ip = state.lock.traces.chatgpt?.ip ?? state.lock.traces.cloudflare?.ip ?? "?";
	return `IP✓ ${ip}`;
}

async function refreshStatus(ctx: ExtensionContext | undefined): Promise<void> {
	if (!ctx) return;
	const state = await readGateState(getAgentDir());
	setStatus(ctx, statusForState(state));
}

function formatTrace(host: HostKey, trace: TraceSnapshot | undefined): string {
	if (!trace) return `  ${TRACE_HOSTS[host].padEnd(14)} 获取失败`;
	const loc = trace.loc ? ` ${trace.loc} (${trace.colo || "-"})` : "";
	const flags = `${trace.warp !== "off" ? ` warp=${trace.warp}` : ""}${trace.gateway !== "off" ? ` gateway=${trace.gateway}` : ""}`;
	return `  ${TRACE_HOSTS[host].padEnd(14)} ${trace.ip}${loc}${flags}`;
}

function formatRisk(host: HostKey, risk: RiskSnapshot | undefined): string {
	if (!risk) return `  ${host.padEnd(8)} 无风险数据`;
	const flags: string[] = [];
	if (risk.isResidential) flags.push("住宅");
	if (risk.isDatacenter) flags.push("机房");
	if (risk.isVpn) flags.push("VPN");
	if (risk.isProxy) flags.push("代理");
	if (risk.isTor) flags.push("Tor");
	if (risk.isAbuser) flags.push("滥用");
	if (risk.countryCode) flags.push(risk.countryCode.toUpperCase());
	return `  ${host.padEnd(8)} trust=${risk.trustScore ?? "?"} ASN ${risk.asn ?? "?"} ${risk.isp}${flags.length ? ` [${flags.join(",")}]` : ""}`;
}

function formatDns(check: FullCheck): string {
	const dns = check.dns;
	if (!dns) return "DNS: 检测失败";
	if (dns.resolvers.length === 0) return "DNS: 未检测到明文解析器（可能 DoH/DoT）";
	const isps = dns.ispSet.length > 0 ? dns.ispSet.join("、") : "未知 ISP";
	const leak = dns.hasChinaResolver ? "，⚠ 含中国大陆解析器" : "，无中国大陆解析器";
	return `DNS: ${dns.resolvers.length} 个解析器（${isps}${leak}）`;
}

function formatPurity(state: GateState): string {
	const purity = state.purity;
	if (!purity) return "纯度: 尚未检查";
	const lines = [`纯度: ${purity.status} ${purity.at}`];
	for (const [name, source] of [
		["cdnping", purity.snapshot.cdnping],
		["ip125", purity.snapshot.ip125],
	] as const) {
		if (!source) {
			lines.push(`  ${name}: 获取失败`);
			continue;
		}
		const flags = Object.entries(source.flags)
			.filter(([, value]) => value === true)
			.map(([key]) => key);
		lines.push(
			`  ${name}: ${source.countryCode || "?"} ${source.classification || "-"} risk=${source.risk ?? "?"}${flags.length ? ` [${flags.join(",")}]` : ""}`,
		);
	}
	if (purity.problems.length > 0) lines.push(...purity.problems.map(item => `  ✗ ${item}`));
	if (purity.warnings.length > 0) lines.push(...purity.warnings.map(item => `  ! ${item}`));
	return lines.join("\n");
}

function formatCheck(check: FullCheck, problems: string[], warnings: string[]): string {
	const lines = [`IP Gate 检查 ${check.at}`, "出口 trace:"];
	for (const host of Object.keys(TRACE_HOSTS) as HostKey[]) lines.push(formatTrace(host, check.traces[host]));
	lines.push("IP 风险:");
	lines.push(formatRisk("chatgpt", check.risks.chatgpt));
	lines.push(formatRisk("claude", check.risks.claude));
	lines.push(formatDns(check));
	lines.push(`api.openai.com: ${check.apiOpenai ? "可达" : "不可达"}`);
	if (problems.length > 0) lines.push(`结论: 不可锁定`, ...problems.map(item => `  ✗ ${item}`));
	else lines.push("结论: 可用（可以锁定）");
	if (warnings.length > 0) lines.push(...warnings.map(item => `  ! ${item}`));
	return lines.join("\n");
}

function formatLockSummary(state: GateState): string {
	const lock = state.lock;
	if (!lock) return "未锁定";
	const lines = [`锁定时间: ${lock.lockedAt}`];
	for (const host of Object.keys(TRACE_HOSTS) as HostKey[]) lines.push(formatTrace(host, lock.traces[host]));
	if (lock.dns) {
		const isps = lock.dns.ispSet.length > 0 ? lock.dns.ispSet.join("、") : "未知";
		lines.push(`DNS: ${lock.dns.resolvers.length} 个解析器（${isps}${lock.dns.hasChinaResolver ? "，含 CN" : ""}）`);
	} else {
		lines.push("DNS: 未记录");
	}
	lines.push(`门控 provider: ${gatedProvidersOf(state).join(", ")}`);
	return lines.join("\n");
}

function formatStatus(state: GateState | null): string {
	if (!state) return "IP Gate: 未初始化（运行 /ip-gate lock 锁定当前出口）";
	const lines = [`IP Gate: ${state.enabled ? "已开启" : "已关闭"}${state.lock ? "" : "（未锁定）"}`];
	if (state.lock) lines.push(formatLockSummary(state));
	if (state.slow) {
		lines.push(`慢检: ${state.slow.at}`);
		for (const host of Object.keys(TRACE_HOSTS) as HostKey[]) {
			const slow = state.slow.hosts?.[host];
			if (!slow) continue;
			lines.push(
				`  ${host}: ${slow.status}${slow.problems.length ? ` — ${slow.problems.join("；")}` : ""}${slow.riskProblems?.length ? `；风险: ${slow.riskProblems.join("；")}` : ""}`,
			);
		}
		if (state.slow.dns) {
			lines.push(
				`  dns: ${state.slow.dns.status}${state.slow.dns.problems.length ? ` — ${state.slow.dns.problems.join("；")}` : ""}`,
			);
		}
	}
	if (state.lastViolation) {
		lines.push(
			`最近拦截: ${state.lastViolation.at} ${state.lastViolation.provider} — ${state.lastViolation.problems.join("；")}`,
		);
	}
	lines.push(formatPurity(state));
	lines.push(`状态文件: ${gateStatePath(getAgentDir())}`);
	return lines.join("\n");
}

function report(
	pi: ExtensionAPI,
	ctx: ExtensionCommandContext,
	text: string,
	type: "info" | "warning" | "error" = "info",
): void {
	const first = text.split("\n")[0] ?? "IP Gate";
	ctx.ui.notify(first.length > 160 ? `${first.slice(0, 157)}…` : first, type);
	pi.sendMessage({ customType: "ip-gate", content: text, display: true, attribution: "user" }, { triggerTurn: false });
}

async function blockRequest(
	pi: ExtensionAPI,
	ctx: ExtensionContext,
	provider: string,
	problems: string[],
): Promise<ReturnType<typeof blockProviderRequest>> {
	const unique = [...new Set(problems)].filter(Boolean);
	const reason = unique.join("；");
	const agentDir = getAgentDir();
	await appendGateLog(agentDir, `BLOCK provider=${provider} ${reason}`);
	await updateGateState(agentDir, state => {
		state.lastViolation = { at: new Date().toISOString(), provider, problems: unique };
	}).catch(() => {});
	const message = `IP Gate 拦截（${provider}）：${reason}\n已停止本次对话，请求未发出。修复网络后用 /ip-gate status 查看，/ip-gate lock 可重新锁定当前出口。`;
	// Do not pi.sendMessage here: inside a streaming turn it queues a steering
	// message, and every failed turn drains it into another provider request —
	// an infinite block/drain loop. The host surfaces the thrown reason as the
	// turn's provider error, and the toast covers the live view.
	ctx.ui.notify(`IP Gate 拦截：${reason}（已停止本次对话）`, "error");
	setStatus(ctx, "IP✗ 已拦截");
	// ctx.abort() is intentionally not called here: aborting inside the payload
	// hook re-enters turn recovery. The marker ends the turn before any bytes
	// leave, and the session stays alive.
	return blockProviderRequest(message);
}

async function monitorTick(): Promise<void> {
	if (monitorBusy) return;
	monitorBusy = true;
	try {
		const agentDir = getAgentDir();
		const state = await readGateState(agentDir);
		if (!state) return;
		const now = Date.now();
		const monitor = state.monitor;
		const leader =
			monitor?.pid === process.pid ||
			!monitor ||
			!isPidAlive(monitor.pid) ||
			now - monitor.heartbeatAt > HEARTBEAT_STALE_MS;
		if (!leader) return;
		if (!state.enabled || !state.lock) {
			await updateGateState(agentDir, latest => {
				latest.monitor = { pid: process.pid, heartbeatAt: Date.now() };
			});
			return;
		}
		const lock = state.lock;
		const hosts = Object.keys(lock.traces) as HostKey[];
		const traces: Partial<Record<HostKey, TraceSnapshot | null>> = {};
		await Promise.all(
			hosts.map(async host => {
				traces[host] = await collectTrace(host);
			}),
		);
		const needDns = !state.slow?.dns || now - Date.parse(state.slow.dns.at) > DNS_EVERY_MS;
		const riskHosts = (["chatgpt", "claude"] as HostKey[]).filter(
			host =>
				lock.risks[host] &&
				(!state.slow?.hosts?.[host]?.riskAt || now - Date.parse(state.slow.hosts[host]!.riskAt!) > RISK_EVERY_MS),
		);
		const dnsPromise = needDns ? collectDns() : Promise.resolve(undefined);
		const needPurity = !state.purity || now - Date.parse(state.purity.at) > PURITY_EVERY_MS;
		const purityIp = traces.cloudflare?.ip ?? traces.chatgpt?.ip;
		const purityPromise = needPurity && purityIp ? collectPurity(purityIp) : Promise.resolve(undefined);
		const riskPromises = riskHosts.map(
			async host => [host, traces[host]?.ip ? await collectRisk(traces[host]!.ip!) : null] as const,
		);
		const [dns, purity, ...riskResults] = await Promise.all([dnsPromise, purityPromise, ...riskPromises]);
		const riskMap = new Map(
			riskResults.filter(([, risk]) => risk !== null).map(([host, risk]) => [host, risk as RiskSnapshot]),
		);
		const at = new Date().toISOString();
		const traceProblems = hosts.flatMap(host => compareTraces(lock, [host], traces));
		const slowProblems = [...traceProblems];
		if (needDns && dns) {
			const egressCC = traces.cloudflare?.loc ?? lock.traces.cloudflare?.loc ?? "";
			slowProblems.push(...compareDns(lock.dns, dns, egressCC));
		}
		const priorSlowBad = Boolean(
			state.slow &&
			(Object.values(state.slow.hosts ?? {}).some(host => host.problems.length > 0) ||
				(state.slow.dns?.problems.length ?? 0) > 0),
		);
		const purityEval = purity ? evaluatePurity(lock, purity) : undefined;
		const purityStatus = purityEval
			? purityEval.problems.length > 0
				? "mismatch"
				: purityEval.warnings.length > 0
					? "warning"
					: "ok"
			: undefined;
		await updateGateState(agentDir, latest => {
			latest.monitor = { pid: process.pid, heartbeatAt: Date.now() };
			if (!latest.lock || latest.lock.lockedAt !== lock.lockedAt) return;
			const slow: NonNullable<GateState["slow"]> = latest.slow ?? { at, hosts: {} };
			slow.at = at;
			const slowHosts: Partial<Record<HostKey, SlowHostState>> = { ...slow.hosts };
			for (const host of hosts) {
				const problems = compareTraces(lock, [host], traces);
				const previous = slowHosts[host];
				const freshRisk = riskMap.get(host);
				const risk = freshRisk ?? previous?.risk;
				const riskProblems = freshRisk ? compareRisk(lock.risks[host], freshRisk) : (previous?.riskProblems ?? []);
				slowHosts[host] = {
					at,
					status: problems.length > 0 ? "mismatch" : "ok",
					problems,
					trace: traces[host] ?? previous?.trace,
					risk,
					riskAt: freshRisk ? at : previous?.riskAt,
					riskProblems,
				};
			}
			slow.hosts = slowHosts;
			if (needDns && dns) {
				const egressCC = traces.cloudflare?.loc ?? lock.traces.cloudflare?.loc ?? "";
				const dnsProblems = compareDns(lock.dns, dns, egressCC);
				slow.dns = { at, status: dnsProblems.length > 0 ? "mismatch" : "ok", problems: dnsProblems, snapshot: dns };
			}
			latest.slow = slow;
			if (purity && purityEval && purityStatus) {
				latest.purity = {
					at: purity.at,
					status: purityStatus,
					problems: purityEval.problems,
					warnings: purityEval.warnings,
					snapshot: purity,
				};
			}
		});
		if (slowProblems.length > 0 && !priorSlowBad) {
			const reason = slowProblems.join("；");
			await appendGateLog(agentDir, `SLOW ${reason}`);
			try {
				monitorCtx?.ui.notify(`IP Gate 出口告警：${reason}`, "error");
			} catch {
				// A closed surface must not stop the monitor.
			}
		}
		if (purityEval && purityEval.problems.length > 0 && state.purity?.status !== "mismatch") {
			const reason = purityEval.problems.join("；");
			await appendGateLog(agentDir, `PURITY ${reason}`);
			try {
				monitorCtx?.ui.notify(`IP Gate 纯度告警：${reason}`, "error");
			} catch {
				// A closed surface must not stop the monitor.
			}
		}
	} finally {
		monitorBusy = false;
	}
}

function ensureMonitor(ctx: ExtensionContext): void {
	monitorCtx = ctx;
	if (monitorStarted) return;
	monitorStarted = true;
	ctx.setInterval(() => {
		void monitorTick().catch(() => {});
	}, MONITOR_INTERVAL_MS);
	ctx.setInterval(() => {
		void refreshStatus(monitorCtx).catch(() => {});
	}, STATUS_REFRESH_MS);
	void monitorTick().catch(() => {});
	void refreshStatus(ctx).catch(() => {});
}

export default function ipGateExtension(pi: ExtensionAPI): void {
	pi.setLabel("IP Gate");

	pi.on("session_start", async (_event, ctx) => {
		ensureMonitor(ctx);
	});

	pi.on("before_provider_request", async (_event, ctx) => {
		const provider = ctx.model?.provider ? String(ctx.model.provider) : "";
		if (!provider) return;
		const agentDir = getAgentDir();
		try {
			const state = await readGateState(agentDir);
			if (!state?.enabled || !state.lock) {
				setStatus(ctx, statusForState(state));
				return;
			}
			if (!gatedProvidersOf(state).includes(provider)) return;
			const hosts = hostsForProvider(provider, state);
			const problems: string[] = [];
			for (const host of hosts) {
				const slow = state.slow?.hosts?.[host];
				// Trace changes are re-checked live below and that check is authoritative
				// for this request: a jump the slow loop saw and that already recovered
				// must not keep blocking. Risk flags are not re-checked per request, so a
				// fresh slow-loop risk mismatch still poisons the request.
				if (slow?.riskProblems?.length && isFresh(slow.riskAt, RISK_POISON_TTL_MS)) {
					problems.push(...slow.riskProblems.map(item => `[风险] ${host} ${item}`));
				}
			}
			const slowDns = state.slow?.dns;
			if (slowDns?.status === "mismatch" && isFresh(slowDns.at, DNS_POISON_TTL_MS)) {
				problems.push(...slowDns.problems.map(item => `[DNS] ${item}`));
			}
			if (state.purity?.problems.length && isFresh(state.purity.at, PURITY_POISON_TTL_MS)) {
				problems.push(...state.purity.problems.map(item => `[纯度] ${item}`));
			}
			const current = await checkHostsStrict(hosts);
			problems.push(...compareTraces(state.lock, hosts, current));
			if (problems.length > 0) return await blockRequest(pi, ctx, provider, problems);
			const ip = current[hosts[0]]?.ip ?? "";
			setStatus(ctx, `IP✓ ${ip}`);
			return;
		} catch (error) {
			// Fail closed only when the gate is armed for this provider; a broken
			// state read must not block domestic models.
			const state = await readGateState(agentDir).catch(() => null);
			if (state?.enabled && state.lock && gatedProvidersOf(state).includes(provider)) {
				const reason = error instanceof Error ? error.message : String(error);
				return await blockRequest(pi, ctx, provider, [`自检异常: ${reason}`]);
			}
			return;
		}
	});

	pi.registerCommand("ip-gate", {
		description: "IP 门控：锁定当前出口指标，拦截与锁定值不一致的 codex/claude 请求",
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			const command = (parts[0] ?? "status").toLowerCase();
			const agentDir = getAgentDir();
			try {
				await appendGateLog(agentDir, `COMMAND ${parts.join(" ") || "status"}`);
				if (command === "status") {
					report(pi, ctx, formatStatus(await readGateState(agentDir)));
					await refreshStatus(ctx);
					return;
				}
				if (command === "check") {
					ctx.ui.notify("正在检查出口指标（约 5 秒）…", "info");
					const check = await collectFullCheck();
					const { problems, warnings } = validateLock(check);
					report(pi, ctx, formatCheck(check, problems, warnings), problems.length > 0 ? "error" : "info");
					return;
				}
				if (command === "lock") {
					const noOpen = parts.includes("--no-open");
					ctx.ui.notify("正在检查出口指标（约 5 秒）…", "info");
					const check = await collectFullCheck();
					const { problems, warnings } = validateLock(check);
					if (problems.length > 0) {
						report(pi, ctx, formatCheck(check, problems, warnings), "error");
						return;
					}
					if (!ctx.hasUI) {
						ctx.ui.notify("无交互界面，无法确认锁定；请在 omp TUI 中运行 /ip-gate lock", "error");
						return;
					}
					if (!noOpen) {
						void pi.exec("xdg-open", [WEBUI_URL]).catch(() => {});
					}
					const result = await ctx.ui.custom<LockViewResult>(
						(ui, theme, _keybindings, done) =>
							createLockView({ initial: check, ui, theme, done, webuiUrl: WEBUI_URL }),
						{ overlay: true },
					);
					if (result.kind !== "locked") {
						ctx.ui.notify("已取消锁定", "warning");
						return;
					}
					const lockedCheck = result.check;
					const lockedAt = new Date().toISOString();
					const state = await updateGateState(agentDir, latest => {
						latest.enabled = true;
						latest.lock = {
							version: 1,
							lockedAt,
							traces: lockedCheck.traces,
							risks: lockedCheck.risks,
							dns: lockedCheck.dns,
							apiOpenai: lockedCheck.apiOpenai,
							gatedProviders: latest.config?.gatedProviders ?? DEFAULT_GATED_PROVIDERS,
						};
						latest.lastViolation = undefined;
						latest.slow = undefined;
					});
					report(pi, ctx, `已锁定并开启 IP 门控\n${formatLockSummary(state)}`);
					setStatus(ctx, statusForState(state));
					void pi.sendMessage(
						{
							customType: "ip-gate",
							content:
								"提示：本会话立即生效；其它已经开着的旧会话需要重新打开才会加载本扩展。" +
								`\n当前出口依据：${WEBUI_URL}`,
							display: true,
							attribution: "user",
						},
						{ triggerTurn: false },
					);
					return;
				}
				if (command === "on") {
					const state = await updateGateState(agentDir, latest => {
						if (!latest.lock) return;
						latest.enabled = true;
					});
					if (!state.lock) {
						report(pi, ctx, "尚未锁定出口，请先运行 /ip-gate lock", "warning");
						return;
					}
					report(pi, ctx, `IP 门控已开启\n${formatLockSummary(state)}`);
					setStatus(ctx, statusForState(state));
					return;
				}
				if (command === "off") {
					await updateGateState(agentDir, latest => {
						latest.enabled = false;
					});
					report(pi, ctx, "IP 门控已关闭（锁定保留）", "warning");
					setStatus(ctx, undefined);
					return;
				}
				if (command === "unlock") {
					const state = await readGateState(agentDir);
					if (!state?.lock) {
						report(pi, ctx, "当前没有锁定", "warning");
						return;
					}
					const ok = ctx.hasUI
						? await ctx.ui.confirm("解除 IP 门控锁定？", "将清除锁定值并关闭门控。之后不会再拦截请求。")
						: false;
					if (!ok) {
						ctx.ui.notify("已取消", "warning");
						return;
					}
					await updateGateState(agentDir, latest => {
						latest.enabled = false;
						latest.lock = null;
						latest.slow = undefined;
						latest.lastViolation = undefined;
					});
					report(pi, ctx, "已解除锁定并关闭 IP 门控", "warning");
					setStatus(ctx, undefined);
					return;
				}
				report(
					pi,
					ctx,
					"用法: /ip-gate [status|check|lock [--no-open]|on|off|unlock]\n" +
						"  status  查看门控与最近检查\n" +
						"  check   立即抓取出口指标（不锁定）\n" +
						"  lock    检查 → 打开 ip-check 页面 → 确认锁定并开启\n" +
						"  on/off  开启/关闭拦截（保留锁定值）\n" +
						"  unlock  清除锁定并关闭",
					"info",
				);
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				ctx.ui.notify(`IP Gate 命令失败: ${message}`, "error");
			}
		},
	});
}
