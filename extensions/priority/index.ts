import type { ExtensionAPI, ExtensionCommandContext } from "@oh-my-pi/pi-coding-agent";
import { lookup } from "@oh-my-pi/pi-coding-agent/config/registry";

type AccountSelector = {
	email?: string;
	accountId?: string;
	orgId?: string;
};

type AccountPolicy = {
	provider: string;
	account: AccountSelector;
	priority?: number;
	reservePct?: number;
	reclaimAbovePct?: number;
};

type CodexAccount = {
	email: string;
	orgId?: string;
	plan?: string;
};

const PROVIDER = "openai-codex";
const policiesSetting = lookup("auth.accountPolicies");

function requirePoliciesSetting() {
	if (!policiesSetting) {
		throw new Error("Setting auth.accountPolicies is unavailable in this omp build");
	}
	return policiesSetting;
}

function loadCodexAccounts(ctx: ExtensionCommandContext): CodexAccount[] {
	const snapshot = ctx.modelRegistry.authStorage.credentials.snapshot();
	const accounts: CodexAccount[] = [];
	for (const row of snapshot.credentials) {
		if (row.provider !== PROVIDER) continue;
		const credential = row.credential;
		if (!credential || credential.type !== "oauth") continue;
		const email = typeof credential.email === "string" ? credential.email.trim().toLowerCase() : "";
		if (!email) continue;
		accounts.push({
			email,
			orgId: typeof credential.orgId === "string" ? credential.orgId : undefined,
			plan: typeof credential.orgName === "string" ? credential.orgName : undefined,
		});
	}
	accounts.sort((a, b) => a.email.localeCompare(b.email));
	return accounts;
}

function loadPolicies(pi: ExtensionAPI): AccountPolicy[] {
	const value = requirePoliciesSetting().get(pi.pi.settings);
	return Array.isArray(value) ? (value as AccountPolicy[]) : [];
}

function savePolicies(pi: ExtensionAPI, policies: AccountPolicy[]): void {
	// Persists via settings' background save (~100ms debounce). Do not await
	// flush() here: in some hosts it can block on the config.yml write lock.
	requirePoliciesSetting().set(pi.pi.settings, policies);
}

function policyFor(policies: AccountPolicy[], account: CodexAccount): AccountPolicy | undefined {
	return policies.find(policy => {
		if (policy.provider !== PROVIDER) return false;
		const email = policy.account.email?.trim().toLowerCase();
		if (email && email === account.email) {
			if (!policy.account.orgId || !account.orgId) return true;
			return policy.account.orgId === account.orgId;
		}
		if (policy.account.accountId && account.orgId && policy.account.accountId === account.orgId) {
			return true;
		}
		return false;
	});
}

function formatList(accounts: CodexAccount[], policies: AccountPolicy[]): string {
	if (accounts.length === 0) {
		return "No openai-codex accounts logged in. Run: omp login openai-codex-device";
	}
	const lines = ["openai-codex account priorities:", ""];
	accounts.forEach((account, index) => {
		const policy = policyFor(policies, account);
		const configured = policy?.priority;
		const priority =
			configured === undefined ? "(default)" : configured < 0 ? `${configured} (never)` : String(configured);
		const plan = account.plan ? ` · ${account.plan}` : "";
		lines.push(`  ${index + 1}. ${account.email}${plan}`);
		lines.push(`     priority: ${priority}`);
	});
	lines.push("");
	lines.push("Usage:");
	lines.push("  /priority");
	lines.push("  /priority <n|email-prefix> <priority>");
	lines.push("  /priority even");
	lines.push("  Priority -1 parks that account: it is never called, even when the others are exhausted.");
	return lines.join("\n");
}

function resolveAccount(accounts: CodexAccount[], selector: string): CodexAccount | undefined {
	const trimmed = selector.trim();
	if (/^\d+$/.test(trimmed)) {
		return accounts[Number(trimmed) - 1];
	}
	const needle = trimmed.toLowerCase();
	const exact = accounts.filter(account => account.email === needle);
	if (exact.length === 1) return exact[0];
	const prefixed = accounts.filter(account => account.email.startsWith(needle) || account.email.includes(needle));
	if (prefixed.length === 1) return prefixed[0];
	if (prefixed.length > 1) {
		throw new Error(
			`Ambiguous account "${selector}". Matches:\n${prefixed.map(a => `  - ${a.email}`).join("\n")}`,
		);
	}
	return undefined;
}

function upsertPriority(policies: AccountPolicy[], account: CodexAccount, priority: number): AccountPolicy[] {
	const next = policies.filter(policy => {
		if (policy.provider !== PROVIDER) return true;
		const email = policy.account.email?.trim().toLowerCase();
		if (email && email === account.email) {
			if (!policy.account.orgId || !account.orgId) return false;
			return policy.account.orgId !== account.orgId;
		}
		if (policy.account.accountId && account.orgId && policy.account.accountId === account.orgId) {
			return false;
		}
		return true;
	});

	const existing = policyFor(policies, account);
	next.push({
		provider: PROVIDER,
		account: {
			email: account.email,
			...(account.orgId ? { orgId: account.orgId, accountId: account.orgId } : {}),
		},
		priority,
		...(existing?.reservePct !== undefined ? { reservePct: existing.reservePct } : {}),
		...(existing?.reclaimAbovePct !== undefined ? { reclaimAbovePct: existing.reclaimAbovePct } : {}),
	});
	return next;
}

function report(
	pi: ExtensionAPI,
	ctx: ExtensionCommandContext,
	text: string,
	type: "info" | "warning" | "error" = "info",
) {
	ctx.ui.notify(text, type);
	pi.sendMessage(
		{
			customType: "priority-status",
			content: text,
			display: true,
			attribution: "user",
		},
		{ triggerTurn: false },
	);
}

export default function priorityExtension(pi: ExtensionAPI) {
	pi.registerCommand("priority", {
		description: "List or set openai-codex account priority. -1 parks an account so it is never called",
		handler: async (args, ctx) => {
			try {
				const parts = args.trim().split(/\s+/).filter(Boolean);
				// The TUI keeps an in-memory credential cache. Accounts added
				// after startup stay in agent.db but are invisible here until reload.
				await ctx.modelRegistry.authStorage.credentials.reload();
				const accounts = loadCodexAccounts(ctx);

				if (parts.length === 0) {
					report(pi, ctx, formatList(accounts, loadPolicies(pi)));
					return;
				}

				if (parts.length === 1 && parts[0]!.toLowerCase() === "even") {
					if (accounts.length === 0) {
						report(pi, ctx, "No openai-codex accounts logged in.", "warning");
						return;
					}
					let policies = loadPolicies(pi);
					for (const account of accounts) {
						policies = upsertPriority(policies, account, 50);
					}
					savePolicies(pi, policies);
					report(pi, ctx, formatList(accounts, policies));
					return;
				}

				if (parts.length !== 2) {
					report(pi, ctx, "Usage: /priority [<n|email-prefix> <priority>|even]", "warning");
					return;
				}

				const [selector, priorityRaw] = parts;
				const priority = Number(priorityRaw);
				if (!Number.isFinite(priority) || !Number.isInteger(priority)) {
					report(pi, ctx, `Priority must be an integer, got "${priorityRaw}"`, "error");
					return;
				}

				const account = resolveAccount(accounts, selector!);
				if (!account) {
					report(
						pi,
						ctx,
						`No account matched "${selector}". Logged in:\n${accounts.map((a, i) => `  ${i + 1}. ${a.email}`).join("\n") || "  (none)"}`,
						"error",
					);
					return;
				}

				const policies = upsertPriority(loadPolicies(pi), account, priority);
				savePolicies(pi, policies);
				report(pi, ctx, formatList(accounts, policies));
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				ctx.ui.notify(message, "error");
			}
		},
	});
}
