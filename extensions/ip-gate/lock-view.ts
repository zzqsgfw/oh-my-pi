/**
 * Live lock overlay for `/ip-gate lock`.
 *
 * The static confirm dialog froze one snapshot, which can drift from the live
 * ip-check page (or from the state a moment later). This view refreshes the
 * egress traces every 2 s, risk every 30 s and DNS every 60 s, and on confirm
 * refuses to lock unless the fresh check equals what is on screen and a second
 * trace pass 1 s later is identical.
 */
import type { ExtensionRows, ExtensionTheme, ExtensionUiHost } from "@oh-my-pi/pi-coding-agent";
import {
	collectDns,
	collectFullCheck,
	collectRisk,
	collectTrace,
	compareTraces,
	DEFAULT_GATED_PROVIDERS,
	type FullCheck,
	type HostKey,
	type LockSnapshot,
	TRACE_HOSTS,
	type TraceSnapshot,
	validateLock,
} from "./gate-core";

export type LockViewResult = { kind: "locked"; check: FullCheck } | { kind: "cancelled" };

const HOSTS: HostKey[] = ["chatgpt", "claude", "cloudflare"];
const TRACE_EVERY_MS = 2000;
const RISK_EVERY_TICKS = 15;
const DNS_EVERY_TICKS = 30;

interface ViewState {
	traces: Partial<Record<HostKey, TraceSnapshot | null>>;
	traceAt: string;
	check: FullCheck;
	riskAt: string;
	dnsAt: string;
	busy: boolean;
	busyLabel: string;
	message: { tone: "info" | "warn" | "error"; text: string } | undefined;
}

function nowIso(): string {
	return new Date().toISOString();
}

function clockOf(iso: string | undefined): string {
	if (!iso) return "--:--:--";
	const parsed = Date.parse(iso);
	if (!Number.isFinite(parsed)) return "--:--:--";
	return new Date(parsed).toTimeString().slice(0, 8);
}

function shortIsp(isp: string): string {
	const base = isp.split("(")[0]?.trim() || isp;
	return base.length > 28 ? `${base.slice(0, 27)}…` : base;
}

function sleep(ms: number): Promise<void> {
	return new Promise(resolve => setTimeout(resolve, ms));
}

async function checkAllTraces(): Promise<Partial<Record<HostKey, TraceSnapshot | null>>> {
	const current: Partial<Record<HostKey, TraceSnapshot | null>> = {};
	await Promise.all(
		HOSTS.map(async host => {
			current[host] = await collectTrace(host);
		}),
	);
	return current;
}

function traceLines(state: ViewState): string[] {
	return HOSTS.map(host => {
		const trace = state.traces[host];
		const label = TRACE_HOSTS[host].padEnd(14);
		if (!trace) return `    ${label} 获取失败`;
		const loc = trace.loc ? `${trace.loc} (${trace.colo || "-"})` : "-";
		const flags = `${trace.warp !== "off" ? ` warp=${trace.warp}` : ""}${trace.gateway !== "off" ? ` gateway=${trace.gateway}` : ""}`;
		return `    ${label} ${trace.ip}  ${loc}${flags}`;
	});
}

function riskLines(state: ViewState): string[] {
	const out: string[] = [];
	for (const host of ["chatgpt", "claude"] as const) {
		const risk = state.check.risks[host];
		const name = host.padEnd(8);
		if (!risk) {
			out.push(`    ${name} 无风险数据`);
			continue;
		}
		const flags = [
			risk.isResidential ? "住宅" : "",
			risk.isDatacenter ? "机房" : "",
			risk.isVpn ? "VPN" : "",
			risk.isProxy ? "代理" : "",
			risk.isTor ? "Tor" : "",
			risk.isAbuser ? "滥用" : "",
			risk.countryCode ? risk.countryCode.toUpperCase() : "",
		].filter(Boolean);
		const trust = risk.trustScore === null ? "?" : String(risk.trustScore);
		out.push(
			`    ${name} trust=${trust}  ASN ${risk.asn ?? "?"}  ${shortIsp(risk.isp)}${flags.length ? `  [${flags.join(",")}]` : ""}`,
		);
	}
	return out;
}

function dnsLine(state: ViewState): string {
	const dns = state.check.dns;
	if (!dns) return "DNS: 检测失败";
	if (dns.resolvers.length === 0) return "DNS: 未检测到明文解析器（可能 DoH/DoT）";
	const isps = dns.ispSet.length > 0 ? dns.ispSet.join("、") : "未知";
	return `DNS: ${dns.resolvers.length} 个解析器（${isps}${dns.hasChinaResolver ? "，⚠ 含中国大陆解析器" : "，无中国大陆"}）`;
}

function pseudoLock(traces: Partial<Record<HostKey, TraceSnapshot | null>>): LockSnapshot {
	return {
		version: 1,
		lockedAt: nowIso(),
		traces: traces as Partial<Record<HostKey, TraceSnapshot>>,
		risks: {},
		dns: null,
		apiOpenai: false,
		gatedProviders: DEFAULT_GATED_PROVIDERS,
	};
}

export function createLockView(opts: {
	initial: FullCheck;
	ui: ExtensionUiHost;
	theme: ExtensionTheme;
	done: (result: LockViewResult) => void;
	webuiUrl: string;
}): ExtensionRows {
	const { initial, ui, theme, done, webuiUrl } = opts;
	let closed = false;
	let finished = false;
	let ticks = 0;
	let tickBusy = false;
	let riskBusy = false;
	let dnsBusy = false;
	const state: ViewState = {
		traces: { ...initial.traces },
		traceAt: initial.at,
		check: initial,
		riskAt: initial.at,
		dnsAt: initial.at,
		busy: false,
		busyLabel: "",
		message: undefined,
	};

	let renderedTraces: Partial<Record<HostKey, TraceSnapshot | null>> = { ...state.traces };

	const repaint = () => {
		if (!closed) ui.requestRender();
	};

	const finish = (result: LockViewResult) => {
		if (finished || closed) return;
		finished = true;
		done(result);
	};

	const setMessage = (tone: "info" | "warn" | "error", text: string) => {
		state.message = { tone, text };
	};

	const refreshRisk = async () => {
		if (riskBusy || closed) return;
		riskBusy = true;
		try {
			const pairs = await Promise.all(
				(["chatgpt", "claude"] as const).map(async host => {
					const ip = state.traces[host]?.ip;
					return [host, ip ? await collectRisk(ip) : null] as const;
				}),
			);
			if (closed) return;
			for (const [host, risk] of pairs) {
				if (risk) state.check.risks[host] = risk;
			}
			state.riskAt = nowIso();
			repaint();
		} finally {
			riskBusy = false;
		}
	};

	const refreshDns = async () => {
		if (dnsBusy || closed) return;
		dnsBusy = true;
		try {
			const dns = await collectDns();
			if (closed) return;
			if (dns) state.check.dns = dns;
			state.dnsAt = nowIso();
			repaint();
		} finally {
			dnsBusy = false;
		}
	};

	const tick = async () => {
		if (closed || state.busy || tickBusy) return;
		tickBusy = true;
		ticks++;
		try {
			// Update each host as it resolves: one slow host must not freeze the
			// whole panel while the user is comparing it with the webui.
			await Promise.all(
				HOSTS.map(async host => {
					const trace = await collectTrace(host);
					if (closed) return;
					state.traces[host] = trace;
					state.traceAt = nowIso();
					repaint();
				}),
			);
			if (ticks % RISK_EVERY_TICKS === 0) void refreshRisk();
			if (ticks % DNS_EVERY_TICKS === 0) void refreshDns();
		} catch {
			// Keep the last good rows; the next tick retries.
		} finally {
			tickBusy = false;
		}
	};

	const confirmLock = async () => {
		if (state.busy || finished || closed) return;
		const missing = HOSTS.filter(host => !renderedTraces[host]);
		if (missing.length > 0) {
			setMessage("warn", `显示值不完整（${missing.join(", ")}），先按 r 刷新`);
			repaint();
			return;
		}
		state.busy = true;
		state.busyLabel = "二次校验中（约 5 秒）…";
		state.message = undefined;
		repaint();
		try {
			const fresh = await collectFullCheck();
			if (closed) return;
			const { problems } = validateLock(fresh);
			if (problems.length > 0) {
				setMessage("error", `不可锁定：${problems.join("；")}`);
				return;
			}
			// Compare against the snapshot the user last saw, not the mutable
			// state: a tick may have refreshed the state after that paint.
			const drift = compareTraces(pseudoLock(renderedTraces), HOSTS, fresh.traces);
			if (drift.length > 0) {
				state.check = fresh;
				state.traces = { ...fresh.traces };
				state.traceAt = fresh.at;
				state.riskAt = fresh.at;
				state.dnsAt = fresh.at;
				setMessage("warn", `出口已变化，显示已更新，请核对后再锁定：${drift.join("；")}`);
				return;
			}
			await sleep(1000);
			if (closed) return;
			const second = await checkAllTraces();
			if (closed) return;
			const drift2 = compareTraces(pseudoLock(fresh.traces), HOSTS, second);
			if (drift2.length > 0) {
				state.check = fresh;
				state.traces = second;
				state.traceAt = nowIso();
				setMessage("warn", `出口在变化，未锁定：${drift2.join("；")}`);
				return;
			}
			finish({ kind: "locked", check: fresh });
		} catch (error) {
			if (!closed) {
				setMessage("error", `校验失败：${error instanceof Error ? error.message : String(error)}`);
			}
		} finally {
			if (!closed && !finished) {
				state.busy = false;
				state.busyLabel = "";
				repaint();
			}
		}
	};

	const cancel = () => {
		finish({ kind: "cancelled" });
	};

	const timer = setInterval(() => {
		void tick();
	}, TRACE_EVERY_MS);

	return {
		render(width: number) {
			renderedTraces = { ...state.traces };
			const lines = [
				theme.bold("IP Gate · 锁定当前出口"),
				"─".repeat(Math.max(20, Math.min(width, 64))),
				`实时出口（${clockOf(state.traceAt)} 刷新，每 2 秒）`,
				...traceLines(state),
				"",
				`风险（${clockOf(state.riskAt)}）`,
				...riskLines(state),
				`${dnsLine(state)}（${clockOf(state.dnsAt)}）`,
				`api.openai.com: ${state.check.apiOpenai ? "可达" : "不可达"}`,
				"",
			];
			const validation = validateLock({ ...state.check, traces: state.traces as FullCheck["traces"] });
			if (validation.problems.length > 0) {
				lines.push("结论: 不可锁定");
				lines.push(...validation.problems.map(item => `  ✗ ${item}`));
			} else {
				lines.push("结论: 可用（可以锁定）");
			}
			if (validation.warnings.length > 0) {
				lines.push(...validation.warnings.slice(0, 3).map(item => `  ! ${item}`));
			}
			lines.push("");
			lines.push("锁定 = 以此刻、且连续 1 秒不变的出口为准。之后每次请求");
			lines.push("被门控请求前都会自检；不一致或自检失败会停止本次对话（不杀进程）。");
			lines.push(`浏览器对照: ${webuiUrl}`);
			lines.push("门控以本面板（Bun/omp 实际出口）为准；网页不同只说明浏览器走了别的出口。");
			if (state.message) {
				lines.push("");
				lines.push(state.message.text);
			}
			if (state.busy) {
				lines.push("");
				lines.push(`⏳ ${state.busyLabel}`);
			}
			lines.push("");
			lines.push("  [y/Enter] 锁定当前   [r] 立即刷新   [n/Esc] 取消");
			return lines;
		},
		handleInput(data: string) {
			if (closed || finished) return;
			if (data === "\x03") {
				cancel();
				return;
			}
			if (state.busy) return;
			if (data === "y" || data === "Y" || data === "\r" || data === "\n") {
				void confirmLock();
				return;
			}
			if (data === "n" || data === "N" || data === "q" || data === "Q" || data === "\x1b") {
				cancel();
				return;
			}
			if (data === "r" || data === "R") {
				void tick();
			}
		},
		dispose() {
			closed = true;
			clearInterval(timer);
		},
	};
}
