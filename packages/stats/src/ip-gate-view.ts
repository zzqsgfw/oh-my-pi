/**
 * Read-only view of the ip-gate state for the Network dashboard. The gate owns
 * the lock and the online monitor; the dashboard only renders the latest
 * snapshot so a failed purity probe is visible even when the TUI is not focused.
 */
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { getAgentDir } from "@oh-my-pi/pi-utils";

export interface GatePurityView {
	at: string;
	status: string;
	problems: string[];
	warnings: string[];
	cdnping: {
		countryCode: string;
		classification: string;
		risk: number | null;
		flags: Record<string, boolean | null>;
	} | null;
	ip125: {
		countryCode: string;
		classification: string;
		risk: number | null;
		flags: Record<string, boolean | null>;
	} | null;
}

export interface GateView {
	enabled: boolean;
	lockedAt: string | null;
	egress: { ip: string; loc: string; at: string } | null;
	slow: { at: string; problems: string[] } | null;
	purity: GatePurityView | null;
	lastViolation: { at: string; provider: string; problems: string[] } | null;
}

function record(value: unknown): Record<string, unknown> | undefined {
	return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
}

function text(value: unknown): string {
	return typeof value === "string" ? value : "";
}

function strings(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function puritySource(value: unknown): GatePurityView["cdnping"] {
	const source = record(value);
	if (!source) return null;
	const flags = record(source.flags);
	return {
		countryCode: text(source.countryCode),
		classification: text(source.classification),
		risk: typeof source.risk === "number" ? source.risk : null,
		flags: flags ? (Object.fromEntries(Object.entries(flags)) as Record<string, boolean | null>) : {},
	};
}

function purityView(value: unknown): GatePurityView | null {
	const purity = record(value);
	if (!purity) return null;
	const snapshot = record(purity.snapshot) ?? {};
	return {
		at: text(purity.at),
		status: text(purity.status),
		problems: strings(purity.problems),
		warnings: strings(purity.warnings),
		cdnping: puritySource(snapshot.cdnping),
		ip125: puritySource(snapshot.ip125),
	};
}

export async function readGateView(): Promise<GateView | null> {
	try {
		const dir = process.env.PI_IP_GATE_DIR?.trim() || path.join(getAgentDir(), "ip-gate");
		const raw = await fs.readFile(path.join(dir, "state.json"), "utf8");
		const state = record(JSON.parse(raw));
		if (!state) return null;
		const lock = record(state.lock);
		const traces = record(lock?.traces);
		const trace = record(traces?.cloudflare) ?? record(traces?.chatgpt);
		const violation = record(state.lastViolation);
		const slow = record(state.slow);
		const slowHosts = record(slow?.hosts);
		const slowProblems = [
			...Object.values(slowHosts ?? {}).flatMap(host => strings(record(host)?.problems)),
			...strings(record(slow?.dns)?.problems),
		];
		return {
			enabled: state.enabled === true,
			lockedAt: text(lock?.lockedAt) || null,
			egress: trace ? { ip: text(trace.ip), loc: text(trace.loc), at: text(trace.at) } : null,
			slow: slow ? { at: text(slow.at), problems: [...new Set(slowProblems)] } : null,
			purity: purityView(state.purity),
			lastViolation: violation
				? {
						at: text(violation.at),
						provider: text(violation.provider),
						problems: strings(violation.problems),
					}
				: null,
		};
	} catch {
		return null;
	}
}
