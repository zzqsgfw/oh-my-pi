/**
 * Fingerprint page backing: the dashboard asks the host (the omp process that
 * opened it) to sample one stored login with one chosen model and score the replies.
 * The host owns auth and the detector download. This module only routes.
 * The session's default model is not an input.
 */

/** One stored login the page can sample. `id` is what a run request sends back. */
export interface FingerprintLogin {
	id: string;
	provider: string;
	/** Email, account id, or a non-secret label such as "API key". */
	label: string;
	plan: string | null;
	/** Unset policies are 0. Higher is preferred after the hard routing checks. */
	priority: number;
	/**
	 * The credential is managed by the provider (a runtime config or a remote
	 * gateway token), not a stored login row. There is no local account to
	 * choose, so the page hides the policy priority for these entries.
	 */
	managed?: boolean;
}

/** A model the chosen login's provider can be asked to run. */
export interface FingerprintModelChoice {
	provider: string;
	id: string;
}

export interface FingerprintAccounts {
	logins: FingerprintLogin[];
	models: FingerprintModelChoice[];
}

/** The login and the model for one round. Neither comes from the default model role. */
export interface FingerprintTarget {
	loginId: string;
	modelId: string;
}

export interface FingerprintCandidate {
	model: string;
	score: number;
	probability: number | null;
}

export interface FingerprintSample {
	index: number;
	id: string;
	/** The prompt sent to the model, uncut. */
	prompt: string;
	/** The reply text so far. Empty until the first token. */
	output: string | null;
	expected: number;
	parsed: number;
	minimum: number | null;
	outOfRange: number | null;
	accepted: boolean | null;
	elapsedMs: number | null;
	stopReason: string | null;
	outputTokens: number | null;
	reasoningTokens: number | null;
	chars: number | null;
	/** Set when this challenge never reached scoring. */
	error?: string | null;
}

export interface FingerprintSequence {
	autocorrelation: number;
	smallStepShare: number;
	modelLike: boolean;
}

export interface FingerprintReport {
	model: string;
	account: string;
	decision: "scored" | "partial" | "unscorable" | "not_model";
	prediction: string;
	score: number | null;
	probability: number | null;
	/** 1-based rank of `model` in the closed reference bank, or null when it is absent. */
	requestedRank: number | null;
	requestedScore: number | null;
	usedOutputs: number;
	evidence: string | null;
	sequence: FingerprintSequence | null;
	top: FingerprintCandidate[];
	samples: FingerprintSample[];
}

export type FingerprintStage = "account" | "challenges" | "sampling" | "detector" | "scoring";

export interface FingerprintChallengeView {
	index: number;
	id: string;
	prompt: string;
	expected: number;
	state: "waiting" | "sampling" | "done" | "failed";
	elapsedMs: number | null;
	stopReason: string | null;
	outputTokens: number | null;
	reasoningTokens: number | null;
	parsed: number | null;
	chars: number | null;
	error: string | null;
	/** Reply text received so far. */
	output: string | null;
	/** Epoch ms when this challenge's model call started. The page ticks the wait from this. */
	startedAt: number | null;
}

function challengeList(rows: { index: number }[]): string {
	const numbers = rows.map(row => String(row.index + 1));
	if (numbers.length <= 1) return `challenge ${numbers[0] ?? ""}`;
	if (numbers.length === 2) return `challenges ${numbers[0]} and ${numbers[1]}`;
	return `challenges ${numbers.slice(0, -1).join(", ")} and ${numbers[numbers.length - 1]}`;
}

function failureSentence(rows: FingerprintChallengeView[]): string {
	return rows
		.map(row => {
			const reason = row.error ? `: ${row.error}` : "";
			return `Challenge ${row.index + 1} failed${reason}.`;
		})
		.join(" ");
}

/** What the page should say while a round has not finished. */
export function fingerprintWaitText(progress: FingerprintProgress): string {
	if (progress.stage === "account") return `Checking the login for ${progress.account}.`;
	if (progress.stage === "detector") return "The replies are in. Waiting for the reference bank to load.";
	if (progress.stage === "scoring") return "The replies are in. Scoring them against the reference bank.";
	const pending = progress.challenges.filter(row => row.state === "sampling");
	const failed = progress.challenges.filter(row => row.state === "failed");
	const done = progress.challenges.filter(row => row.state === "done").length;
	const total = progress.challenges.length;
	const failedText = failed.length > 0 ? ` ${failureSentence(failed)}` : "";
	if (pending.length === 0) {
		if (failed.length > 0) return `${failureSentence(failed)} Account ${progress.account}.`;
		return progress.note ?? "Preparing the challenges.";
	}
	const writing = pending.filter(row => (row.parsed ?? 0) > 0 || (row.chars ?? 0) > 0);
	if (writing.length === 0) {
		return `Waiting for ${progress.model} on ${progress.account} to reply to ${challengeList(pending)}. ${done} of ${total} replies are back.${failedText}`;
	}
	const quiet = pending.filter(row => (row.parsed ?? 0) === 0 && (row.chars ?? 0) === 0);
	const past = writing.filter(row => row.parsed != null && row.parsed > row.expected);
	const quietText = quiet.length > 0 ? ` No text yet on ${challengeList(quiet)}.` : "";
	const pastText =
		past.length > 0
			? ` ${lead(challengeList(past))} already passed the requested count. Scoring starts when the model stops.`
			: " Scoring starts when the model stops.";
	return `${progress.model} on ${progress.account} is still writing ${challengeList(writing)}. ${done} of ${total} replies are back.${quietText}${pastText}${failedText}`;
}

function lead(text: string): string {
	return text ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

/** Snapshot the page can render before the round is scored. */
export interface FingerprintProgress {
	stage: FingerprintStage;
	model: string;
	account: string;
	note: string | null;
	challenges: FingerprintChallengeView[];
}

export type FingerprintEvent =
	| { type: "progress"; progress: FingerprintProgress }
	| { type: "report"; report: FingerprintReport }
	| { type: "error"; error: string };

export interface FingerprintRunOptions {
	signal?: AbortSignal;
	onProgress?: (progress: FingerprintProgress) => void;
}

export interface StatsFingerprintProvider {
	list(): Promise<FingerprintAccounts>;
	run(target: FingerprintTarget, options?: FingerprintRunOptions): Promise<FingerprintReport>;
}

const NO_PROVIDER = "This dashboard has no login to sample. Open it from omp with /stats or /trace.";

export interface FingerprintSnapshot {
	active: boolean;
	loginId: string | null;
	modelId: string | null;
	progress: FingerprintProgress | null;
	report: FingerprintReport | null;
	error: string | null;
}

/** What the accounts endpoint returns: the login list plus the run any session can see. */
export interface FingerprintPage extends FingerprintAccounts {
	run: FingerprintSnapshot;
}

interface LiveRun {
	loginId: string;
	modelId: string;
	active: boolean;
	progress: FingerprintProgress | null;
	report: FingerprintReport | null;
	error: string | null;
	listeners: Set<(event: FingerprintEvent) => void>;
	/** Stopped only by the Stop button. Closing the page does not abort it. */
	controller: AbortController;
}

let provider: StatsFingerprintProvider | undefined;
let live: LiveRun | null = null;
/** Bumped when the provider is replaced so a run already in flight cannot publish into the next one. */
let generation = 0;

export function setStatsFingerprintProvider(next: StatsFingerprintProvider | undefined): void {
	live?.controller.abort();
	provider = next;
	generation += 1;
	live = null;
}

export function fingerprintSnapshot(): FingerprintSnapshot {
	if (!live) return { active: false, loginId: null, modelId: null, progress: null, report: null, error: null };
	return {
		active: live.active,
		loginId: live.loginId,
		modelId: live.modelId,
		progress: live.progress,
		report: live.report,
		error: live.error,
	};
}

/**
 * Which login and model the two selects show.
 * A round already on this process wins over the first row in the login list,
 * so a refresh does not jump to whichever provider sorts first.
 */
export function fingerprintSelection(
	page: FingerprintPage,
	current: { loginId: string; modelId: string },
): { loginId: string; modelId: string } {
	const listed = (id: string) => page.logins.some(login => login.id === id);
	const loginId =
		(page.run.loginId && listed(page.run.loginId) ? page.run.loginId : "") ||
		(current.loginId && listed(current.loginId) ? current.loginId : "") ||
		page.logins[0]?.id ||
		"";
	const provider = page.logins.find(login => login.id === loginId)?.provider;
	const choices = page.models.filter(model => model.provider === provider);
	const known = (id: string) => choices.some(model => model.id === id);
	const fromRun = page.run.modelId || page.run.progress?.model || page.run.report?.model || "";
	const modelId =
		(page.run.loginId === loginId && known(fromRun) ? fromRun : "") ||
		(current.modelId && known(current.modelId) ? current.modelId : "") ||
		choices[0]?.id ||
		"";
	return { loginId, modelId };
}

function errorMessage(error: unknown): string {
	return error instanceof Error && error.message ? error.message : String(error);
}

export async function fingerprintAccountsResponse(): Promise<Response> {
	if (!provider) return Response.json({ error: NO_PROVIDER }, { status: 503 });
	try {
		const listed = await provider.list();
		const page: FingerprintPage = { ...listed, run: fingerprintSnapshot() };
		return Response.json(page);
	} catch (error) {
		return Response.json({ error: errorMessage(error) }, { status: 500 });
	}
}

/**
 * Start a round, or attach to the one already running.
 * The round is owned by this process: closing the page does not cancel it,
 * and a later session receives the same progress and the final report.
 */
export function fingerprintRunResponse(target: FingerprintTarget, signal: AbortSignal): Response {
	if (!provider) return Response.json({ error: NO_PROVIDER }, { status: 503 });
	const loginId = target.loginId.trim();
	const modelId = target.modelId.trim();
	if (!loginId) return Response.json({ error: "loginId is required" }, { status: 400 });
	if (!modelId) return Response.json({ error: "modelId is required" }, { status: 400 });
	if (!live?.active) startRun({ loginId, modelId });
	return fingerprintEventsResponse(signal);
}

/** End the round this process is sampling. A round that has already finished stays as it is. */
export function fingerprintStopResponse(): Response {
	if (!provider) return Response.json({ error: NO_PROVIDER }, { status: 503 });
	if (!live?.active) return Response.json({ stopped: false });
	live.controller.abort();
	return Response.json({ stopped: true });
}

/** Replay the current round, then follow it until it finishes. A finished round is replayed and the stream closes. */
export function fingerprintEventsResponse(signal: AbortSignal): Response {
	if (!provider) return Response.json({ error: NO_PROVIDER }, { status: 503 });
	const encoder = new TextEncoder();
	let closed = false;
	return new Response(
		new ReadableStream<Uint8Array>({
			start(controller) {
				const send = (event: FingerprintEvent) => {
					if (closed) return;
					try {
						controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
					} catch {
						closed = true;
					}
				};
				const close = () => {
					if (closed) return;
					closed = true;
					try {
						controller.close();
					} catch {
						// The client already went away.
					}
				};
				const run = live;
				let heartbeat: ReturnType<typeof setInterval> | undefined;
				const stop = () => {
					if (heartbeat) clearInterval(heartbeat);
					heartbeat = undefined;
					if (listener) run?.listeners.delete(listener);
					close();
				};
				const listener = (event: FingerprintEvent) => {
					send(event);
					if (event.type === "progress") return;
					stop();
				};
				if (signal.aborted) {
					close();
					return;
				}
				if (run?.progress) send({ type: "progress", progress: run.progress });
				if (run?.active) {
					run.listeners.add(listener);
					heartbeat = setInterval(() => {
						if (closed) return;
						try {
							controller.enqueue(encoder.encode(": keep-alive\n\n"));
						} catch {
							stop();
						}
					}, 5_000);
					signal.addEventListener("abort", stop, { once: true });
					return;
				}
				if (run?.report) send({ type: "report", report: run.report });
				else if (run?.error) send({ type: "error", error: run.error });
				close();
			},
		}),
		{
			headers: {
				"Content-Type": "text/event-stream",
				"Cache-Control": "no-cache",
			},
		},
	);
}

function startRun(target: FingerprintTarget): void {
	const host = provider;
	if (!host) return;
	const token = generation;
	const controller = new AbortController();
	const run: LiveRun = {
		loginId: target.loginId,
		modelId: target.modelId,
		active: true,
		progress: null,
		report: null,
		error: null,
		listeners: new Set(),
		controller,
	};
	live = run;
	// The page's request signal is not used. Stop is the only way to abort.
	void host
		.run(target, {
			signal: controller.signal,
			onProgress: progress => publish(run, token, { type: "progress", progress }),
		})
		.then(report => publish(run, token, { type: "report", report }))
		.catch(error => publish(run, token, { type: "error", error: errorMessage(error) }));
}

function publish(run: LiveRun, token: number, event: FingerprintEvent): void {
	if (generation !== token || live !== run) return;
	if (event.type === "progress") run.progress = event.progress;
	if (event.type === "report") {
		run.report = event.report;
		run.error = null;
		run.active = false;
	}
	if (event.type === "error") {
		run.error = event.error;
		run.active = false;
	}
	for (const listener of run.listeners) listener(event);
	if (!run.active) run.listeners.clear();
}
