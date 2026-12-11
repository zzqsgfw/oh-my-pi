import type { ExtensionAPI, ExtensionCommandContext, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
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

type OAuthAccount = {
	email: string;
	orgId?: string;
	plan?: string;
};

const policiesSetting = lookup("auth.accountPolicies");
const providerOrderSetting = lookup("modelProviderOrder");

function requirePoliciesSetting() {
	if (!policiesSetting) {
		throw new Error("Setting auth.accountPolicies is unavailable in this omp build");
	}
	return policiesSetting;
}

function requireProviderOrderSetting() {
	if (!providerOrderSetting) {
		throw new Error("Setting modelProviderOrder is unavailable in this omp build");
	}
	return providerOrderSetting;
}

function currentModel(ctx: ExtensionContext) {
	return ctx.model ?? ctx.models.current();
}

function loadOAuthAccounts(ctx: ExtensionContext, provider: string): OAuthAccount[] {
	const snapshot = ctx.modelRegistry.authStorage.credentials.snapshot();
	const accounts: OAuthAccount[] = [];
	for (const row of snapshot.credentials) {
		if (row.provider !== provider) continue;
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
	requirePoliciesSetting().set(pi.pi.settings, policies);
}

function policyFor(policies: AccountPolicy[], provider: string, account: OAuthAccount): AccountPolicy | undefined {
	return policies.find(policy => {
		if (policy.provider !== provider) return false;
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

function formatAccountList(provider: string, accounts: OAuthAccount[], policies: AccountPolicy[]): string {
	if (accounts.length === 0) {
		return `No ${provider} OAuth accounts logged in.`;
	}
	const lines = [`${provider} account priorities:`, ""];
	accounts.forEach((account, index) => {
		const policy = policyFor(policies, provider, account);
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

function resolveAccount(accounts: OAuthAccount[], selector: string): OAuthAccount | undefined {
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

function upsertPriority(
	policies: AccountPolicy[],
	provider: string,
	account: OAuthAccount,
	priority: number,
): AccountPolicy[] {
	const next = policies.filter(policy => {
		if (policy.provider !== provider) return true;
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

	const existing = policyFor(policies, provider, account);
	next.push({
		provider,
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

function loadProviderOrder(pi: ExtensionAPI): string[] {
	const value = requireProviderOrderSetting().get(pi.pi.settings);
	return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function saveProviderOrder(pi: ExtensionAPI, order: string[]): void {
	requireProviderOrderSetting().set(pi.pi.settings, order);
}

function providersForModel(ctx: ExtensionContext, modelId: string): string[] {
	const providers = new Set<string>();
	for (const model of ctx.models.list()) {
		if (model.id === modelId) providers.add(model.provider);
	}
	const current = currentModel(ctx);
	if (current) providers.add(current.provider);
	return [...providers].sort((a, b) => a.localeCompare(b));
}

function orderedProviders(providers: string[], order: string[]): string[] {
	const rank = new Map(order.map((provider, index) => [provider, index]));
	return [...providers].sort((a, b) => {
		const left = rank.get(a) ?? Number.MAX_SAFE_INTEGER;
		const right = rank.get(b) ?? Number.MAX_SAFE_INTEGER;
		return left - right || a.localeCompare(b);
	});
}

function formatProviderList(modelId: string, currentProvider: string, providers: string[], order: string[]): string {
	const ordered = orderedProviders(providers, order);
	const lines = [`Providers for model ${modelId}:`, ""];
	ordered.forEach((provider, index) => {
		const marker = provider === currentProvider ? " (current)" : "";
		lines.push(`  ${index + 1}. ${provider}${marker}`);
	});
	lines.push("");
	lines.push("Usage:");
	lines.push("  /priority");
	lines.push("  /priority <n|provider> <priority>   (higher priority comes first)");
	lines.push("  /priority even");
	lines.push("  The main session switches to the highest-priority provider that exposes the same model id.");
	return lines.join("\n");
}

function resolveProvider(providers: string[], selector: string, order: string[] = []): string | undefined {
	const trimmed = selector.trim().toLowerCase();
	if (/^\d+$/.test(trimmed)) {
		return orderedProviders(providers, order).at(Number(trimmed) - 1);
	}
	const exact = providers.find(provider => provider.toLowerCase() === trimmed);
	if (exact) return exact;
	const prefixed = providers.filter(provider => provider.toLowerCase().includes(trimmed));
	return prefixed.length === 1 ? prefixed[0] : undefined;
}

function report(
	pi: ExtensionAPI,
	ctx: ExtensionCommandContext,
	text: string,
	type: "info" | "warning" | "error" = "info",
) {
	if (ctx.hasUI) ctx.ui.notify(text, type);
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
	let completionContext: ExtensionContext | undefined;
	pi.on("session_start", async (_event, ctx) => {
		completionContext = ctx;
	});

	/** Argument completion for accounts, providers, and the even/priority values. */
	const priorityCompletions = (prefix: string) => {
		// The TUI replaces the full argument prefix with the selected value.
		// Every value must therefore include the earlier tokens: `even ` or
		// `<selector> 50 `, never a bare `50`.
		const text = prefix.replace(/^\s+/, "");
		const space = text.search(/\s/);
		const firstToken = space === -1 ? text : text.slice(0, space);
		const first = firstToken.toLowerCase();
		const priorities = [
			{ value: "100", label: "100", description: "Highest priority" },
			{ value: "50", label: "50", description: "Default-ish mid priority" },
			{ value: "0", label: "0", description: "Lowest non-parked priority" },
			{ value: "-1", label: "-1", description: "Park: never call this account/provider" },
		];

		if (space === -1) {
			const even = { value: "even ", label: "even", description: "Give every account/provider the same priority" };
			const ctx = completionContext;
			if (!ctx) return first.length === 0 || "even".startsWith(first) ? [even] : [];
			const model = currentModel(ctx);
			if (!model) return [];
			const provider = model.provider;
			const accounts = loadOAuthAccounts(ctx, provider);
			const providerNames = providersForModel(ctx, model.id);
			const selectors = accounts.length > 0
				? accounts.map((account, index) => ({
						value: `${account.email} `,
						label: `${index + 1}. ${account.email}`,
						description: account.plan ?? "OAuth account",
					}))
				: providerNames.map(name => ({ value: `${name} `, label: name, description: "provider for current model" }));
			return [even, ...selectors].filter(
				item =>
					item.label.toLowerCase().startsWith(first) ||
					(item.value.trim().toLowerCase().startsWith(first) && item.value !== "even "),
			);
		}

		const selector = firstToken.trim();
		if (selector.length === 0 || selector.toLowerCase() === "even") return null;
		const rest = text.slice(space + 1).toLowerCase();
		return priorities
			.filter(item => item.value.startsWith(rest) || rest.length === 0)
			.map(item => ({ ...item, value: `${selector} ${item.value} ` }));
	};

	pi.registerCommand("priority", {
		description:
			"List or set account priority for the current provider; for API-key providers, rank the providers that expose the current model",
		getArgumentCompletions: priorityCompletions,
		handler: async (args, ctx) => {
			try {
				const parts = args.trim().split(/\s+/).filter(Boolean);
				await ctx.modelRegistry.authStorage.credentials.reload();

				const model = currentModel(ctx);
				if (!model) {
					report(pi, ctx, "No active model in this session.", "warning");
					return;
				}
				const provider = model.provider;
				const accounts = loadOAuthAccounts(ctx, provider);

				if (accounts.length > 0) {
					if (parts.length === 0) {
						report(pi, ctx, formatAccountList(provider, accounts, loadPolicies(pi)));
						return;
					}

					if (parts.length === 1 && parts[0]!.toLowerCase() === "even") {
						let policies = loadPolicies(pi);
						for (const account of accounts) {
							policies = upsertPriority(policies, provider, account, 50);
						}
						savePolicies(pi, policies);
						report(pi, ctx, formatAccountList(provider, accounts, policies));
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
					const policies = upsertPriority(loadPolicies(pi), provider, account, priority);
					savePolicies(pi, policies);
					report(pi, ctx, formatAccountList(provider, accounts, policies));
					return;
				}

				const providers = providersForModel(ctx, model.id);
				if (providers.length < 2) {
					report(
						pi,
						ctx,
						`Only ${provider} exposes ${model.id}; there is no provider priority to set.`,
						"warning",
					);
					return;
				}

				const order = loadProviderOrder(pi);
				if (parts.length === 0) {
					report(pi, ctx, formatProviderList(model.id, provider, providers, order));
					return;
				}

				if (parts.length === 1 && parts[0]!.toLowerCase() === "even") {
					const others = order.filter(entry => !providers.includes(entry));
					saveProviderOrder(pi, [...providers.sort((a, b) => a.localeCompare(b)), ...others]);
					report(pi, ctx, formatProviderList(model.id, provider, providers, [...providers].sort()));
					return;
				}

				if (parts.length !== 2) {
					report(pi, ctx, "Usage: /priority [<n|provider> <priority>|even]", "warning");
					return;
				}

				const [selector, priorityRaw] = parts;
				const priority = Number(priorityRaw);
				if (!Number.isFinite(priority) || !Number.isInteger(priority)) {
					report(pi, ctx, `Priority must be an integer, got "${priorityRaw}"`, "error");
					return;
				}
				const target = resolveProvider(providers, selector!, order);
				if (!target) {
					report(
						pi,
						ctx,
						`No provider matched "${selector}". Providers for ${model.id}:\n${providers.map((p, i) => `  ${i + 1}. ${p}`).join("\n")}`,
						"error",
					);
					return;
				}

				const currentOrder = orderedProviders(providers, order);
				const scores = new Map(currentOrder.map((entry, index) => [entry, currentOrder.length - index]));
				scores.set(target, priority);
				const ranked = [...providers].sort((a, b) => {
					const left = scores.get(a) ?? 0;
					const right = scores.get(b) ?? 0;
					return right - left || a.localeCompare(b);
				});
				const others = order.filter(entry => !providers.includes(entry));
				saveProviderOrder(pi, [...ranked, ...others]);

				const top = ranked[0];
				let switched = false;
				if (top) {
					const resolved = ctx.models.resolve(`${top}/${model.id}`);
					if (resolved) switched = await pi.setModel(resolved);
				}
				const shownCurrent = switched && top ? top : (currentModel(ctx)?.provider ?? provider);
				report(
					pi,
					ctx,
					`${formatProviderList(model.id, shownCurrent, providers, ranked)}\n\n${switched ? `Switched to ${top}.` : `Set order; run /model ${model.id} to switch if needed.`}`,
				);
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				if (ctx.hasUI) ctx.ui.notify(message, "error");
				else console.error(message);
			}
		},
	});
}
