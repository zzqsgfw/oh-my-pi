import { useEffect, useState } from "react";
import "./net-coffee.css";

type SiteId = "ipnet" | "ip125" | "ippure" | "cdnping";

interface PuritySite {
	id: SiteId;
	label: string;
	src: string;
	proxied: boolean;
}
interface PuritySourceView {
	countryCode: string;
	classification: string;
	risk: number | null;
	flags: Record<string, boolean | null>;
}

interface GatePurityView {
	at: string;
	status: string;
	problems: string[];
	warnings: string[];
	cdnping: PuritySourceView | null;
	ip125: PuritySourceView | null;
}

interface GateView {
	enabled: boolean;
	lockedAt: string | null;
	egress: { ip: string; loc: string; at: string } | null;
	slow: { at: string; problems: string[] } | null;
	purity: GatePurityView | null;
	lastViolation: { at: string; provider: string; problems: string[] } | null;
}

/**
 * The Network page deliberately shows the three independent purity sites we
 * actually consult next to ip.net.coffee. ip.net.coffee goes through our local
 * pass-through (it refuses framing); the other sites have no X-Frame-Options
 * and are loaded by the browser directly, so their result reflects the
 * browser's egress, not omp's — the header says so.
 */
const SITES: readonly PuritySite[] = [
	{ id: "ipnet", label: "ip.net.coffee", src: "/net-coffee/", proxied: true },
	{ id: "ip125", label: "IP125", src: "https://ip125.com/ip-purity/", proxied: false },
	{ id: "ippure", label: "IPPure", src: "https://ippure.com/", proxied: false },
	{ id: "cdnping", label: "cdnping", src: "https://cdnping.org/ip", proxied: false },
];

export function NetCoffeeRoute() {
	const [active, setActive] = useState<SiteId>("ipnet");
	const [gate, setGate] = useState<GateView | null | undefined>(undefined);
	const site = SITES.find(item => item.id === active) ?? SITES[0];

	useEffect(() => {
		let alive = true;
		const load = async () => {
			try {
				const response = await fetch("/api/ip-gate", { cache: "no-store" });
				if (!response.ok) {
					if (alive) setGate(null);
					return;
				}
				const body = (await response.json()) as GateView | { unavailable?: boolean };
				if (!alive) return;
				setGate("unavailable" in body && body.unavailable ? null : (body as GateView));
			} catch {
				if (alive) setGate(null);
			}
		};
		void load();
		const timer = setInterval(() => void load(), 30_000);
		return () => {
			alive = false;
			clearInterval(timer);
		};
	}, []);

	const purity = gate?.purity;
	const gateProblems = [...(gate?.slow?.problems ?? []), ...(purity?.problems ?? [])];
	const purityTone = gateProblems.length ? "bad" : purity?.warnings.length ? "warn" : "ok";
	return (
		<div className="network-route">
			<div
				className={`network-gate network-gate-${gate === undefined ? "pending" : gate === null ? "unknown" : purityTone}`}
			>
				{gate === undefined ? (
					"读取 ip-gate…"
				) : gate === null ? (
					"ip-gate 状态不可用（omp 未运行，或旧版 dashboard 没有该接口）"
				) : (
					<>
						<span className="network-gate-title">
							ip-gate {gate.enabled ? "on" : "off"}
							{gate.egress ? ` · ${gate.egress.ip} ${gate.egress.loc}` : " · 未锁定"}
							{purity ? ` · 纯度 ${purity.status}` : " · 纯度待检查"}
						</span>
						{gateProblems.length ? (
							<span className="network-gate-detail">✗ {gateProblems.join("；")}</span>
						) : purity?.warnings.length ? (
							<span className="network-gate-detail">! {purity.warnings.slice(0, 3).join("；")}</span>
						) : gate.lastViolation ? (
							<span className="network-gate-detail">最近拦截 {gate.lastViolation.at}</span>
						) : null}
					</>
				)}
			</div>
			<div className="network-tabs" role="tablist" aria-label="IP purity sites">
				{SITES.map(item => (
					<button
						key={item.id}
						type="button"
						role="tab"
						aria-selected={item.id === active}
						className={`network-tab${item.id === active ? " network-tab-active" : ""}`}
						onClick={() => setActive(item.id)}
					>
						{item.label}
					</button>
				))}
				<a className="network-open" href={site.src} target="_blank" rel="noreferrer" title="Open in a new tab">
					Open
				</a>
			</div>
			<div className={`network-note${site.proxied ? "" : " network-note-direct"}`}>
				{site.proxied
					? "通过本地 pass-through 加载，检查走 omp 进程的出口。"
					: "浏览器直连检查；结果反映浏览器出口，不等同于 omp 经代理的出口。经代理的信号见 /ip-gate status。"}
			</div>
			<iframe
				key={site.id}
				className="net-coffee-frame"
				title={site.label}
				sandbox={
					site.proxied
						? "allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox"
						: "allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-same-origin"
				}
				referrerPolicy="no-referrer"
				src={site.src}
			/>
		</div>
	);
}
