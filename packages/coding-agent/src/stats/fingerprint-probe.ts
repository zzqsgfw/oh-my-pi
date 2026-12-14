/**
 * One fingerprint round against a stored login and a model the page chose.
 *
 * The session's default model is not consulted. Sampling uses that login's
 * existing credential and an empty system prompt. Scoring uses lmfpd-sdk,
 * which downloads the reference bank from https://lm.ikale.io/data/ on first
 * use and caches it. The credential never goes there.
 */
import {
	getCustomApi,
	streamSimple,
	type AssistantMessage,
	type AuthAccountPolicy,
	type AuthCredentialSnapshot,
	type AuthSource,
	type Model,
} from "@oh-my-pi/pi-ai";
import type {
	FingerprintAccounts,
	FingerprintChallengeView,
	FingerprintLogin,
	FingerprintModelChoice,
	FingerprintProgress,
	FingerprintReport,
	FingerprintRunOptions,
	FingerprintTarget,
	StatsFingerprintProvider,
} from "@oh-my-pi/omp-stats/fingerprint";
import { generateChallenges, loadDetector, parseNumbers, type Detector, type Output } from "lmfpd-sdk";
import { cfgAuthAccountPolicies } from "../config/model-settings";
import type { ModelRegistry } from "../config/model-registry";
import type { Settings } from "../config/settings";
import { shapeFingerprintReport, type FingerprintObservation } from "./fingerprint-report";

const REPLY_TOKENS = 4096;

/** One stored credential row, without the secret. */
export interface FingerprintStoredRow {
	id: number;
	provider: string;
	kind: "oauth" | "api_key";
	email?: string;
	accountId?: string;
	plan?: string;
}

/** A provider that can authenticate without a stored account row (env or config). */
export interface FingerprintActiveProvider {
	provider: string;
	label: string;
}

interface ParsedLogin {
	kind: "oauth" | "api_key" | "active";
	provider: string;
	credentialId?: number;
}

/** Turn a page login id back into the stored row it names. */
export function parseFingerprintLogin(id: string): ParsedLogin | null {
	if (id.startsWith("active:")) {
		const provider = id.slice("active:".length);
		return provider ? { kind: "active", provider } : null;
	}
	const match = /^(oauth|api_key):(.+):(\d+)$/.exec(id);
	if (!match?.[1] || !match[2] || !match[3]) return null;
	return { kind: match[1] as "oauth" | "api_key", provider: match[2], credentialId: Number(match[3]) };
}

function priorityFor(
	policies: readonly AuthAccountPolicy[],
	provider: string,
	row: { email?: string; accountId?: string },
): number {
	const email = row.email?.trim().toLowerCase();
	for (const policy of policies) {
		if (policy.provider !== provider) continue;
		const policyEmail = policy.account.email?.trim().toLowerCase();
		if (policyEmail && email && policyEmail === email) {
			return typeof policy.priority === "number" && Number.isFinite(policy.priority) ? policy.priority : 0;
		}
		if (policy.account.accountId && row.accountId && policy.account.accountId === row.accountId) {
			return typeof policy.priority === "number" && Number.isFinite(policy.priority) ? policy.priority : 0;
		}
	}
	return 0;
}

/**
 * Providers whose credential is a remote gateway token rather than a local
 * login. The remote discovery tags each model with
 * `<provider>/<upstream>` in `inFlightKey` and streams it through a
 * runtime-registered custom API (`remote-models-pi-native`); local custom-API
 * providers have neither marker.
 */
export function remoteFingerprintProviders(
	models: readonly Pick<Model, "provider" | "api" | "inFlightKey">[],
): Set<string> {
	const providers = new Set<string>();
	for (const model of models) {
		const key = model.inFlightKey?.trim();
		if (!key || !key.startsWith(`${model.provider}/`) || !getCustomApi(model.api)) continue;
		providers.add(model.provider);
	}
	return providers;
}

/**
 * Logins the page can sample, and the models those providers offer.
 * A provider with no stored row still appears when `activeProviders` names it.
 */
export function collectFingerprintChoices(input: {
	rows: readonly FingerprintStoredRow[];
	models: readonly FingerprintModelChoice[];
	policies: readonly AuthAccountPolicy[];
	activeProviders: readonly FingerprintActiveProvider[];
}): FingerprintAccounts {
	const logins: FingerprintLogin[] = [];
	const apiKeyCount = new Map<string, number>();
	for (const row of input.rows) {
		if (row.kind === "api_key") apiKeyCount.set(row.provider, (apiKeyCount.get(row.provider) ?? 0) + 1);
	}
	const apiKeySeen = new Map<string, number>();
	for (const row of input.rows) {
		if (row.kind === "oauth") {
			const label = row.email?.trim() || row.accountId?.trim() || `account ${row.id}`;
			logins.push({
				id: `oauth:${row.provider}:${row.id}`,
				provider: row.provider,
				label,
				plan: row.plan?.trim() || null,
				priority: priorityFor(input.policies, row.provider, row),
			});
			continue;
		}
		const seen = (apiKeySeen.get(row.provider) ?? 0) + 1;
		apiKeySeen.set(row.provider, seen);
		const multiple = (apiKeyCount.get(row.provider) ?? 0) > 1;
		logins.push({
			id: `api_key:${row.provider}:${row.id}`,
			provider: row.provider,
			label: multiple ? `API key ${seen}` : "API key",
			plan: null,
			priority: 0,
		});
	}
	const covered = new Set(logins.map(login => login.provider));
	for (const active of input.activeProviders) {
		if (!active.provider || covered.has(active.provider)) continue;
		covered.add(active.provider);
		logins.push({
			id: `active:${active.provider}`,
			provider: active.provider,
			label: active.label,
			plan: null,
			priority: 0,
			managed: true,
		});
	}
	logins.sort((left, right) => left.provider.localeCompare(right.provider) || left.label.localeCompare(right.label));
	const providers = new Set(logins.map(login => login.provider));
	const models = input.models
		.filter(model => providers.has(model.provider))
		.filter(
			(model, index, all) =>
				all.findIndex(item => item.provider === model.provider && item.id === model.id) === index,
		)
		.sort((left, right) => left.provider.localeCompare(right.provider) || left.id.localeCompare(right.id));
	return { logins, models };
}

function rowsFromSnapshot(snapshot: AuthCredentialSnapshot): FingerprintStoredRow[] {
	const rows: FingerprintStoredRow[] = [];
	for (const row of snapshot.credentials) {
		const credential = row.credential;
		if (credential.type === "oauth") {
			rows.push({
				id: row.id,
				provider: row.provider,
				kind: "oauth",
				email: typeof credential.email === "string" ? credential.email : undefined,
				accountId: typeof credential.accountId === "string" ? credential.accountId : undefined,
				plan: typeof credential.orgName === "string" ? credential.orgName : undefined,
			});
			continue;
		}
		if (credential.type === "api_key" && credential.key) {
			rows.push({ id: row.id, provider: row.provider, kind: "api_key" });
		}
	}
	return rows;
}

function activeLabel(source: AuthSource): string {
	if (source.kind === "env") return source.envVar ? `env ${source.envVar}` : "env";
	if (source.kind === "config") return "config";
	if (source.kind === "runtime") return "runtime";
	if (source.kind === "oauth") return "OAuth";
	return "API key";
}

export interface FingerprintProbeDeps {
	settings: Settings;
	registry: ModelRegistry;
}

let detectorPromise: Promise<Detector> | undefined;

function detector(): Promise<Detector> {
	detectorPromise ??= loadDetector().catch(error => {
		detectorPromise = undefined;
		throw error;
	});
	return detectorPromise;
}

function messageText(message: AssistantMessage): string {
	return message.content.map(part => (part.type === "text" ? part.text : "")).join("");
}

function replyText(message: AssistantMessage): string {
	if (message.stopReason === "error" || message.stopReason === "aborted") {
		throw new Error(message.errorMessage ?? `model stopped: ${message.stopReason}`);
	}
	const text = messageText(message).trim();
	if (!text) throw new Error("The model returned an empty reply.");
	return text;
}

/**
 * The scorer numbers diagnostics by position in the reply list. Put each row back on the
 * challenge that produced it, so a refusal in the middle does not shift the later replies.
 */
export function alignScoredDiagnostics<T extends { index: number }>(
	diagnostics: readonly T[],
	settled: readonly PromiseSettledResult<unknown>[],
): T[] {
	const positions = settled.flatMap((result, index) => (result.status === "fulfilled" ? [index] : []));
	return diagnostics.map((row, position) => ({ ...row, index: positions[position] ?? row.index }));
}

/** Replies that finished, unchanged. A failed challenge does not shorten the others. */
export function repliesForScoring<T extends { text: string; expected_count: number }>(
	settled: readonly PromiseSettledResult<T>[],
): { replies: T[]; error: string | null } {
	const replies: T[] = [];
	let error: string | null = null;
	for (const result of settled) {
		if (result.status === "fulfilled") {
			replies.push(result.value);
			continue;
		}
		if (!error) error = result.reason instanceof Error ? result.reason.message : String(result.reason);
	}
	return { replies, error };
}

interface SampledReply {
	text: string;
	stopReason: string;
	outputTokens: number;
	reasoningTokens: number | null;
}

async function sampleOne(
	model: Model,
	apiKey: string,
	prompt: string,
	onText: (text: string, message: AssistantMessage) => void,
	signal?: AbortSignal,
): Promise<SampledReply> {
	const stream = streamSimple(
		model,
		{
			systemPrompt: [],
			tools: [],
			messages: [{ role: "user", content: prompt, timestamp: Date.now() }],
		},
		{ apiKey, disableReasoning: true, maxTokens: REPLY_TOKENS, signal },
	);
	let finalMessage: AssistantMessage | undefined;
	for await (const event of stream) {
		if (event.type === "error") {
			throw new Error(event.error.errorMessage ?? `model stopped: ${event.reason}`);
		}
		if (event.type === "text_delta" || event.type === "text_end") onText(messageText(event.partial), event.partial);
		if (event.type === "done") finalMessage = event.message;
	}
	if (!finalMessage) throw new Error("The model returned no reply.");
	return {
		text: replyText(finalMessage),
		stopReason: finalMessage.stopReason,
		outputTokens: finalMessage.usage.output,
		reasoningTokens: finalMessage.usage.reasoningTokens ?? null,
	};
}

function blankChallenge(index: number, id: string, prompt: string, expected: number): FingerprintChallengeView {
	return {
		index,
		id,
		prompt,
		expected,
		output: null,
		state: "waiting",
		elapsedMs: null,
		stopReason: null,
		outputTokens: null,
		reasoningTokens: null,
		parsed: null,
		chars: null,
		error: null,
		startedAt: null,
	};
}

async function credentialFor(
	deps: FingerprintProbeDeps,
	parsed: ParsedLogin,
	model: Model,
): Promise<{ apiKey: string; label: string }> {
	if (parsed.kind === "oauth") {
		const account = deps.registry.authStorage.oauth
			.accounts(parsed.provider)
			.find(row => row.credentialId === parsed.credentialId);
		const label = account?.email?.trim() || account?.accountId?.trim() || parsed.provider;
		if (!account) throw new Error(`No ${parsed.provider} login matches ${label}.`);
		const access = await deps.registry.authStorage.oauth.accessById(parsed.provider, account.credentialId, {
			modelId: model.id,
			baseUrl: model.baseUrl,
		});
		if (!access || !access.ok) throw new Error(access && !access.ok ? access.error : `Could not use ${label}.`);
		return { apiKey: access.apiKey, label };
	}
	if (parsed.kind === "api_key") {
		const row = deps.registry.authStorage.credentials
			.snapshot()
			.credentials.find(item => item.id === parsed.credentialId && item.provider === parsed.provider);
		const key = row?.credential.type === "api_key" ? row.credential.key : "";
		if (!key) throw new Error(`No API key is stored for ${parsed.provider}.`);
		return { apiKey: key, label: `${parsed.provider} API key` };
	}
	const apiKey = await deps.registry.getApiKey(model);
	if (!apiKey) throw new Error(`No credential is available for ${parsed.provider}.`);
	return { apiKey, label: parsed.provider };
}

export function createFingerprintProbe(deps: FingerprintProbeDeps): StatsFingerprintProvider {
	return {
		async list(): Promise<FingerprintAccounts> {
			await deps.registry.authStorage.credentials.reload();
			const rows = rowsFromSnapshot(deps.registry.authStorage.credentials.snapshot());
			const available = deps.registry.getAvailable();
			const models = available.map(model => ({ provider: model.provider, id: model.id }));
			const remoteProviders = remoteFingerprintProviders(available);
			const covered = new Set(rows.map(row => row.provider));
			const activeProviders: FingerprintActiveProvider[] = [];
			const seen = new Set<string>();
			for (const model of models) {
				if (covered.has(model.provider) || seen.has(model.provider)) continue;
				seen.add(model.provider);
				const source = deps.registry.authStorage.keys.source(model.provider);
				if (!source?.concrete) continue;
				activeProviders.push({
					provider: model.provider,
					label: remoteProviders.has(model.provider) ? "remote" : activeLabel(source),
				});
			}
			return collectFingerprintChoices({
				rows,
				models,
				policies: cfgAuthAccountPolicies.get(deps.settings),
				activeProviders,
			});
		},

		async run(target: FingerprintTarget, options?: FingerprintRunOptions): Promise<FingerprintReport> {
			const emit = (progress: FingerprintProgress) => options?.onProgress?.(progress);
			const parsed = parseFingerprintLogin(target.loginId);
			if (!parsed) throw new Error(`Unknown login "${target.loginId}".`);
			const model = deps.registry.find(parsed.provider, target.modelId);
			if (!model) throw new Error(`No model ${parsed.provider}/${target.modelId} is available.`);
			await deps.registry.authStorage.credentials.reload();
			const credential = await credentialFor(deps, parsed, model);
			emit({
				stage: "account",
				model: model.id,
				account: credential.label,
				note: "Using this login's existing credential. It stays on this machine.",
				challenges: [],
			});
			const { apiKey } = credential;
			const accountLabel = credential.label;

			const challenges = generateChallenges(3);
			const rows = challenges.map((challenge, index) =>
				blankChallenge(index, challenge.id, challenge.prompt, challenge.expected_count),
			);
			const publish = (stage: FingerprintProgress["stage"], note: string | null) =>
				emit({
					stage,
					model: model.id,
					account: accountLabel,
					note,
					challenges: rows.map(row => ({ ...row })),
				});
			publish("challenges", "Three official challenges. The prompt and the reply are shown as they arrive.");

			const observations: FingerprintObservation[] = [];
			const settled = await Promise.allSettled(
				challenges.map(async (challenge, index) => {
					if (options?.signal?.aborted) throw new Error("Cancelled.");
					rows[index] = { ...rows[index], state: "sampling", startedAt: Date.now() };
					const stillWaiting = rows.filter(row => row.state === "sampling").map(row => row.index + 1);
					publish(
						"sampling",
						`Waiting for ${model.id} to reply to challenge ${stillWaiting.join(", ")} on ${accountLabel}.`,
					);
					const started = Date.now();
					let streamed = false;
					let partialTimer: ReturnType<typeof setTimeout> | undefined;
					const flushPartial = () => {
						partialTimer = undefined;
						if (rows[index]?.state !== "sampling") return;
						publish("sampling", null);
					};
					try {
						const sampled = await sampleOne(
							model,
							apiKey,
							challenge.prompt,
							(text, partial) => {
								rows[index] = {
									...rows[index],
									output: text,
									parsed: parseNumbers(text).length,
									chars: text.length,
									outputTokens: partial.usage.output,
									reasoningTokens: partial.usage.reasoningTokens ?? null,
									stopReason: "streaming",
								};
								if (!streamed) {
									streamed = true;
									publish("sampling", null);
									return;
								}
								if (partialTimer) return;
								partialTimer = setTimeout(flushPartial, 200);
							},
							options?.signal,
						);
						if (partialTimer) clearTimeout(partialTimer);
						const parsed = parseNumbers(sampled.text).length;
						const observation: FingerprintObservation = {
							index,
							id: challenge.id,
							prompt: rows[index].prompt,
							expected: challenge.expected_count,
							elapsedMs: Date.now() - started,
							stopReason: sampled.stopReason,
							outputTokens: sampled.outputTokens,
							reasoningTokens: sampled.reasoningTokens,
							chars: sampled.text.length,
							output: sampled.text,
						};
						observations[index] = observation;
						rows[index] = {
							...rows[index],
							state: "done",
							elapsedMs: observation.elapsedMs,
							stopReason: observation.stopReason,
							outputTokens: observation.outputTokens,
							reasoningTokens: observation.reasoningTokens,
							parsed,
							chars: observation.chars,
							output: sampled.text,
							error: null,
						};
						publish("sampling", `Challenge ${index + 1} returned ${parsed} numbers.`);
						return { text: sampled.text, expected_count: challenge.expected_count } satisfies Output;
					} catch (error) {
						if (partialTimer) clearTimeout(partialTimer);
						const message = options?.signal?.aborted
							? "Stopped."
							: error instanceof Error && error.message
								? error.message
								: String(error);
						rows[index] = {
							...rows[index],
							state: "failed",
							elapsedMs: Date.now() - started,
							error: message,
						};
						publish("sampling", `Challenge ${index + 1} failed.`);
						throw error;
					}
				}),
			);
			if (options?.signal?.aborted) throw new Error("Stopped.");
			const scored = repliesForScoring(settled);
			if (scored.replies.length === 0) throw new Error(scored.error ?? "No reply was scored.");
			const replies = scored.replies;

			publish("detector", "Loading the reference bank. The first run downloads it; the login token is not sent.");
			const loaded = await detector();
			publish("scoring", "Scoring the three replies against the closed reference set.");
			const analysis = loaded.analyze(replies);
			const failures = rows.flatMap(row =>
				row.state === "failed" && row.error
					? [
							{
								index: row.index,
								id: row.id,
								prompt: row.prompt,
								expected: row.expected,
								elapsedMs: row.elapsedMs,
								error: row.error,
							},
						]
					: [],
			);
			return shapeFingerprintReport({
				modelId: model.id,
				account: accountLabel,
				analysis: { ...analysis, diagnostics: alignScoredDiagnostics(analysis.diagnostics, settled) },
				expected: challenges.map(challenge => challenge.expected_count),
				observations,
				failures,
			});
		},
	};
}
