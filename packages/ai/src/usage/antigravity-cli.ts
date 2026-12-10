import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { resolveAgyBinary } from "../providers/antigravity-cli/binary";
import type {
	UsageAmount,
	UsageCredential,
	UsageFetchContext,
	UsageFetchParams,
	UsageLimit,
	UsageProvider,
	UsageReport,
	UsageWindow,
} from "../usage";
import { isRecord } from "../utils";
import { parseIsoTimestamp, usageStatus, WEEK_MS, HOUR_MS } from "./shared";

const PROVIDER = "antigravity-cli";
const TOKEN_FILE = path.join(".gemini", "antigravity-cli", "antigravity-oauth-token");
const SPAWN_TIMEOUT_MS = 20_000;

interface AgyUsageBucket {
	id: string;
	name: string;
	description?: string;
	window?: string;
	/** Fraction of the window still available (0..1). */
	remaining_fraction: number;
	reset_time?: string;
}

interface AgyUsageGroup {
	name: string;
	description?: string;
	buckets: AgyUsageBucket[];
}

interface AgyUsageCommandData {
	groups?: AgyUsageGroup[];
}

interface AgyUsageEnvelope {
	status?: string;
	command?: { name?: string; data?: AgyUsageCommandData };
}

interface UsageToken {
	access: string;
	refresh?: string;
	expiresAt?: number;
	email?: string;
	accountId?: string;
}

/** Read the OAuth grant whether the auth store kept it as OAuth or a structured API key. */
function usageToken(credential: UsageCredential): UsageToken | null {
	if (credential.type === "oauth" && credential.accessToken) {
		return {
			access: credential.accessToken,
			refresh: credential.refreshToken,
			expiresAt: credential.expiresAt,
			email: credential.email,
			accountId: credential.accountId,
		};
	}
	if (credential.type === "api_key" && credential.apiKey) {
		try {
			const envelope = JSON.parse(credential.apiKey) as Record<string, unknown>;
			if (typeof envelope.token !== "string" || !envelope.token) return null;
			return {
				access: envelope.token,
				refresh: typeof envelope.refreshToken === "string" ? envelope.refreshToken : undefined,
				expiresAt: typeof envelope.expiresAt === "number" ? envelope.expiresAt : undefined,
				email: typeof envelope.email === "string" ? envelope.email : undefined,
				accountId: typeof envelope.accountId === "string" ? envelope.accountId : undefined,
			};
		} catch {
			return null;
		}
	}
	return null;
}

function bucketWindow(bucket: AgyUsageBucket): UsageWindow {
	const reset = parseIsoTimestamp(bucket.reset_time);
	const weekly = bucket.window === "weekly" || /week/i.test(bucket.name);
	return {
		id: bucket.id,
		label: bucket.name,
		...(weekly ? { durationMs: WEEK_MS } : { durationMs: HOUR_MS * 5 }),
		...(reset !== undefined ? { resetsAt: reset } : {}),
	};
}

function bucketAmount(bucket: AgyUsageBucket): UsageAmount {
	const remaining = Math.min(Math.max(bucket.remaining_fraction, 0), 1);
	const used = 1 - remaining;
	return {
		used: used * 100,
		limit: 100,
		remaining: remaining * 100,
		usedFraction: used,
		remainingFraction: remaining,
		unit: "percent",
	};
}

/** Parse `agy usage --json`; exposed for tests without spawning the CLI. */
export function parseAgyUsagePayload(payload: unknown, credential?: UsageCredential): UsageReport | null {
	if (!isRecord(payload)) return null;
	const envelope = payload as AgyUsageEnvelope;
	if (envelope.status !== undefined && envelope.status !== "SUCCESS") return null;
	const groups = envelope.command?.data?.groups;
	if (!Array.isArray(groups)) return null;
	const limits: UsageLimit[] = [];
	for (const group of groups) {
		if (!isRecord(group) || typeof group.name !== "string" || !Array.isArray(group.buckets)) continue;
		for (const bucket of group.buckets) {
			if (!isRecord(bucket) || typeof bucket.id !== "string" || typeof bucket.name !== "string") continue;
			const remaining = Number(bucket.remaining_fraction);
			if (!Number.isFinite(remaining)) continue;
			const amount = bucketAmount({ ...bucket, remaining_fraction: remaining });
			const usedFraction = amount.usedFraction ?? 0;
			limits.push({
				id: `${PROVIDER}:${group.name}:${bucket.id}`,
				label: group.name,
				scope: {
					provider: PROVIDER,
					...(credential?.accountId ? { accountId: credential.accountId } : {}),
					windowId: bucket.id,
					shared: true,
				},
				window: bucketWindow({ ...bucket, remaining_fraction: remaining }),
				amount,
				status: usageStatus(usedFraction),
				...(typeof bucket.description === "string" ? { notes: [bucket.description] } : {}),
			});
		}
	}
	if (limits.length === 0) return null;
	return {
		provider: PROVIDER,
		fetchedAt: Date.now(),
		limits,
		raw: payload,
	};
}

/**
 * Run `agy usage --json` against a private HOME containing only the account's
 * staged token. `agy` resolves its consumer credential under `$HOME/.gemini`;
 * the real profile is left untouched.
 */
async function fetchAgyUsage(token: UsageToken, signal?: AbortSignal): Promise<unknown> {
	const home = await mkdtemp(path.join(tmpdir(), "omp-agy-usage-"));
	const tokenPath = path.join(home, TOKEN_FILE);
	try {
		await mkdir(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
		const stored = {
			token: {
				access_token: token.access,
				token_type: "Bearer",
				...(token.refresh ? { refresh_token: token.refresh } : {}),
				...(token.expiresAt !== undefined ? { expiry: new Date(token.expiresAt).toISOString() } : {}),
			},
			auth_method: "consumer",
			...(token.email ? { id_token_email: token.email } : {}),
		};
		await writeFile(tokenPath, JSON.stringify(stored), { mode: 0o600 });
		const binary = await resolveAgyBinary();
		// `agy` is a terminal-aware binary: inheriting OMP's stdin tty made it
		// probe OSC 11/DA/DSR, and the pane's terminal replied into OMP's own
		// input stream. Run it in a detached session with no tty and a dumb
		// TERM; the JSON usage path never needs a terminal.
		const setsid = process.platform === "win32" ? undefined : Bun.which("setsid");
		const argv = setsid ? [setsid, "-w", binary, "usage", "--json"] : [binary, "usage", "--json"];
		const child = Bun.spawn(argv, {
			env: {
				...Bun.env,
				HOME: home,
				SSH_TTY: "omp-agy-file-auth",
				TERM: "dumb",
				NO_COLOR: "1",
				CLICOLOR: "0",
				COLORTERM: "",
			},
			stdin: "ignore",
			stdout: "pipe",
			stderr: "pipe",
		});
		const kill = () => child.kill();
		signal?.addEventListener("abort", kill, { once: true });
		const timeout = setTimeout(kill, SPAWN_TIMEOUT_MS);
		try {
			const [stdout, stderr, code] = await Promise.all([
				new Response(child.stdout).text(),
				new Response(child.stderr).text(),
				child.exited,
			]);
			if (code !== 0) {
				throw new Error(`agy usage exited ${code}${stderr.trim() ? `: ${stderr.trim().slice(0, 200)}` : ""}`);
			}
			return JSON.parse(stdout);
		} finally {
			clearTimeout(timeout);
			signal?.removeEventListener("abort", kill);
		}
	} finally {
		await rm(home, { recursive: true, force: true }).catch(() => {});
	}
}

/** Antigravity CLI plan quota from `agy usage`. */
export const antigravityCliUsageProvider: UsageProvider = {
	id: PROVIDER,
	cacheVersion: 1,
	validatesCredentials: true,
	async fetchUsage(params: UsageFetchParams, ctx: UsageFetchContext): Promise<UsageReport | null> {
		if (params.provider !== PROVIDER) return null;
		const token = usageToken(params.credential);
		if (!token) return null;
		if (token.expiresAt !== undefined && token.expiresAt <= Date.now() && !token.refresh) return null;
		try {
			const payload = await fetchAgyUsage(token, params.signal);
			return parseAgyUsagePayload(payload, params.credential);
		} catch (error) {
			ctx.logger?.warn("Antigravity usage request failed", { provider: PROVIDER, error: String(error) });
			return null;
		}
	},
};
