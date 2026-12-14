import { useEffect, useRef, useState } from "react";
import "./fingerprint.css";
import {
	fingerprintSelection,
	fingerprintWaitText,
	type FingerprintAccounts,
	type FingerprintCandidate,
	type FingerprintLogin,
	type FingerprintChallengeView,
	type FingerprintEvent,
	type FingerprintPage,
	type FingerprintProgress,
	type FingerprintReport,
	type FingerprintSample,
} from "../../fingerprint";
import { getFingerprintAccounts, runFingerprint, stopFingerprint, watchFingerprint } from "../api";
import { Badge, type Tone } from "../ui/Badge";
import { Card, PageHeader } from "../ui/Card";
import { Stat, StatGrid } from "../ui/Stat";
import { EmptyState, ErrorState } from "../ui/States";
import { type Column, Table } from "../ui/Table";

type RankedCandidate = FingerprintCandidate & { rank: number };

const COLUMNS: Column<RankedCandidate>[] = [
	{
		key: "rank",
		header: "#",
		align: "right",
		width: 48,
		render: row => row.rank,
	},
	{
		key: "model",
		header: "Model",
		sort: row => row.model,
		render: row => row.model,
	},
	{
		key: "score",
		header: "Score",
		align: "right",
		sort: row => row.score,
		render: row => formatScore(row.score),
	},
	{
		key: "probability",
		header: "Probability",
		align: "right",
		sort: row => row.probability ?? -1,
		render: row => formatProbability(row.probability),
	},
];

export function FingerprintRoute({ active }: { active: boolean }) {
	const [accounts, setAccounts] = useState<FingerprintPage | null>(null);
	const [loadError, setLoadError] = useState<string | null>(null);
	const [loginId, setLoginId] = useState("");
	const [modelId, setModelId] = useState("");
	const [running, setRunning] = useState(false);
	const [stopping, setStopping] = useState(false);
	const [progress, setProgress] = useState<FingerprintProgress | null>(null);
	const [report, setReport] = useState<FingerprintReport | null>(null);
	const [runError, setRunError] = useState<string | null>(null);
	const followRef = useRef<AbortController | null>(null);
	const reattachRef = useRef(0);

	const applyEvent = (event: FingerprintEvent) => {
		if (event.type === "progress") setProgress(event.progress);
		if (event.type === "report") {
			reattachRef.current = 0;
			setReport(event.report);
		}
		if (event.type === "error") setRunError(event.error);
	};

	const follow = (start: (signal: AbortSignal) => Promise<void>) => {
		followRef.current?.abort();
		const ctrl = new AbortController();
		followRef.current = ctrl;
		setRunning(true);
		let reattaching = false;
		const stopThisFollow = () => {
			if (followRef.current !== ctrl) return;
			followRef.current = null;
			setRunning(false);
		};
		start(ctrl.signal)
			.catch((error: unknown) => {
				if (ctrl.signal.aborted) return;
				const message = error instanceof Error ? error.message : String(error);
				// The browser says this when the socket drops. The round is still on the server.
				if (isDroppedStream(message) && reattachRef.current < 2) {
					reattaching = true;
					reattachRef.current += 1;
					void getFingerprintAccounts()
						.then(page => {
							if (ctrl.signal.aborted) return;
							if (!page.run.active) {
								if (page.run.progress) setProgress(page.run.progress);
								if (page.run.report) setReport(page.run.report);
								setRunError(page.run.error);
								stopThisFollow();
								return;
							}
							setRunError(null);
							if (page.run.progress) setProgress(page.run.progress);
							follow(signal => watchFingerprint(applyEvent, signal));
						})
						.catch(() => {
							setRunError(message);
							stopThisFollow();
						});
					return;
				}
				setRunError(message);
			})
			.finally(() => {
				if (reattaching) return;
				stopThisFollow();
			});
	};

	useEffect(() => {
		if (!active) return;
		const ctrl = new AbortController();
		let cancelled = false;
		getFingerprintAccounts(ctrl.signal)
			.then(data => {
				if (cancelled) return;
				setAccounts(data);
				setLoadError(null);
				const next = fingerprintSelection(data, { loginId, modelId });
				setLoginId(next.loginId);
				setModelId(next.modelId);
				if (data.run.progress) setProgress(data.run.progress);
				if (data.run.report) setReport(data.run.report);
				if (data.run.error) setRunError(data.run.error);
				// A round started from an earlier session is still on this process. Follow it.
				if (data.run.active) follow(signal => watchFingerprint(applyEvent, signal));
			})
			.catch((error: unknown) => {
				if (cancelled || ctrl.signal.aborted) return;
				setLoadError(error instanceof Error ? error.message : String(error));
			});
		return () => {
			cancelled = true;
			ctrl.abort();
			followRef.current?.abort();
		};
	}, [active]);

	const modelChoices = modelsFor(accounts, loginId);
	useEffect(() => {
		if (!running) setStopping(false);
	}, [running]);
	const stop = () => {
		if (!running || stopping) return;
		setStopping(true);
		void stopFingerprint().catch((error: unknown) => {
			setStopping(false);
			setRunError(error instanceof Error ? error.message : String(error));
		});
	};
	const identify = () => {
		if (!loginId || !modelId || running) return;
		setRunError(null);
		setReport(null);
		setProgress(null);
		follow(signal => runFingerprint(loginId, modelId, applyEvent, signal));
	};

	const rows: RankedCandidate[] = (report?.top ?? []).map((row, index) => ({ ...row, rank: index + 1 }));
	const scored = report?.decision === "scored" || report?.decision === "partial";

	return (
		<div className="page">
			<PageHeader
				title="Fingerprint"
				description="One round on the public reference bank. The rank is the nearest model in that closed set."
			/>

			{loadError && <ErrorState error={loadError} />}
			{accounts && accounts.logins.length === 0 && (
				<Card>
					<EmptyState
						title="No login is stored"
						hint="Log in to the provider you want to sample, then reopen this page."
					/>
				</Card>
			)}
			{accounts && accounts.logins.length > 0 && (
				<Card
					title="Round"
					description="The login and the model are chosen here. The session default model is not used."
				>
					<div className="fingerprint-fields">
						<label className="fingerprint-field">
							<span className="micro dim">Login</span>
							<select
								className="input"
								value={loginId}
								disabled={accounts.logins.length === 0 || running}
								onChange={event => {
									const next = event.target.value;
									const choices = modelsFor(accounts, next);
									setLoginId(next);
									setModelId(current =>
										choices.some(model => model.id === current) ? current : (choices[0]?.id ?? ""),
									);
								}}
							>
								{(accounts.logins ?? []).map(login => (
									<option key={login.id} value={login.id}>
										{loginLabel(login)}
									</option>
								))}
							</select>
						</label>
						<label className="fingerprint-field">
							<span className="micro dim">Model</span>
							<select
								className="input"
								value={modelId}
								disabled={modelChoices.length === 0 || running}
								onChange={event => setModelId(event.target.value)}
							>
								{modelChoices.map(model => (
									<option key={`${model.provider}/${model.id}`} value={model.id}>
										{model.id}
									</option>
								))}
							</select>
						</label>
						<div className="fingerprint-actions">
							<button
								type="button"
								className="btn"
								data-variant="primary"
								disabled={!loginId || !modelId || running}
								onClick={identify}
							>
								Identify
							</button>
							<button
								type="button"
								className="btn"
								data-variant="danger"
								disabled={!running || stopping}
								onClick={stop}
							>
								Stop
							</button>
						</div>
					</div>
				</Card>
			)}
			{runError && <ErrorState error={runError} />}
			{report && (
				<>
					<StatGrid>
						<Stat label="Nearest" value={report.prediction} hint={report.account} />
						<Stat label="Score" value={formatScore(report.score)} hint={formatProbability(report.probability)} />
						<Stat
							label={report.model}
							value={report.requestedRank == null ? "absent" : `#${report.requestedRank}`}
							hint={
								report.requestedScore == null
									? "not in this bank"
									: `score ${formatScore(report.requestedScore)}`
							}
						/>
					</StatGrid>
					<StatGrid>
						<Stat
							label="Used replies"
							value={String(report.usedOutputs)}
							hint={report.evidence ?? report.decision}
						/>
						<Stat
							label="Autocorrelation"
							value={formatScore(report.sequence?.autocorrelation ?? null)}
							hint={
								report.sequence
									? report.sequence.modelLike
										? "sequence looks model-like"
										: "sequence does not look model-like"
									: "no sequence"
							}
						/>
						<Stat
							label="Small steps"
							value={report.sequence ? formatProbability(report.sequence.smallStepShare) : "—"}
							hint="Share of small steps in the parsed sequence"
						/>
					</StatGrid>
					{scored && (
						<Card title="Nearest models" flush>
							<Table
								columns={COLUMNS}
								rows={rows}
								rowKey={row => row.model}
								initialSort={{ key: "score", dir: "desc" }}
							/>
						</Card>
					)}
					{!scored && (
						<Card title="This round was not scored" description={`Decision: ${report.decision}.`}>
							<p className="micro dim">The challenge rows were not ranked.</p>
						</Card>
					)}
				</>
			)}
			{(progress || report) && <RoundView progress={progress} report={report} running={running} />}
		</div>
	);
}

function modelsFor(page: FingerprintPage | null, selectedLogin: string): FingerprintAccounts["models"] {
	const login = page?.logins.find(item => item.id === selectedLogin);
	if (!login) return [];
	return page?.models.filter(model => model.provider === login.provider) ?? [];
}

function loginLabel(login: FingerprintLogin): string {
	const plan = login.plan ? ` (${login.plan})` : "";
	const priority = login.managed ? "" : ` · priority ${login.priority}`;
	return `${login.provider} · ${login.label}${plan}${priority}`;
}

interface SampleRow {
	index: number;
	prompt: string;
	expected: number;
	state: string;
	parsed: number | null;
	minimum: number | null;
	outOfRange: number | null;
	accepted: boolean | null;
	outputTokens: number | null;
	reasoningTokens: number | null;
	chars: number | null;
	elapsedMs: number | null;
	stopReason: string | null;
	error: string | null;
	output: string | null;
}

function RoundView({
	progress,
	report,
	running,
}: {
	progress: FingerprintProgress | null;
	report: FingerprintReport | null;
	running: boolean;
}) {
	const [now, setNow] = useState(() => Date.now());
	const waiting = !report && (progress?.challenges.some(row => row.state === "sampling") ?? false);
	useEffect(() => {
		if (!waiting) return;
		const timer = setInterval(() => setNow(Date.now()), 1000);
		return () => clearInterval(timer);
	}, [waiting]);
	const rows = report
		? report.samples.map(sampleRow)
		: (progress?.challenges ?? []).map(row => challengeRow(row, now));
	const stage = report ? "done" : progress?.stage;
	return (
		<Card
			title={report ? "Challenges" : stageLabel(progress, stage)}
			description={
				progress && !report
					? fingerprintWaitText(progress)
					: "Each challenge keeps its own input and output."
			}
		>
			{rows.length === 0 ? (
				<p className="micro dim">{running ? "Starting the round." : "No challenges yet."}</p>
			) : (
				<div className="fp-challenges">
					{rows.map(row => (
						<ChallengePane key={row.index} row={row} />
					))}
				</div>
			)}
		</Card>
	);
}

function challengeRow(row: FingerprintChallengeView, now: number): SampleRow {
	const waitingForReply = row.state === "sampling";
	return {
		index: row.index,
		prompt: row.prompt,
		expected: row.expected,
		state: waitingForReply
			? (row.parsed ?? 0) > 0 || (row.chars ?? 0) > 0
				? "still writing"
				: "waiting for first token"
			: row.state === "waiting"
				? "not sent yet"
				: row.state,
		parsed: row.parsed,
		minimum: null,
		outOfRange: null,
		accepted: null,
		outputTokens: row.stopReason === "streaming" && (row.outputTokens ?? 0) === 0 ? null : row.outputTokens,
		reasoningTokens: row.reasoningTokens,
		chars: row.chars,
		elapsedMs: waitingForReply && row.startedAt != null ? Math.max(0, now - row.startedAt) : row.elapsedMs,
		stopReason: row.stopReason,
		error: row.error,
		output: row.output,
	};
}

function sampleRow(row: FingerprintSample): SampleRow {
	return {
		index: row.index,
		prompt: row.prompt,
		expected: row.expected,
		state: row.error ? "failed" : row.accepted === false ? "rejected" : "scored",
		parsed: row.parsed,
		minimum: row.minimum,
		outOfRange: row.outOfRange,
		accepted: row.accepted,
		outputTokens: row.outputTokens,
		reasoningTokens: row.reasoningTokens,
		chars: row.chars,
		elapsedMs: row.elapsedMs,
		stopReason: row.stopReason,
		error: row.error ?? null,
		output: row.output,
	};
}

function stageLabel(
	progress: FingerprintProgress | null,
	stage: FingerprintProgress["stage"] | "done" | undefined = progress?.stage,
): string {
	switch (stage) {
		case "account":
			return "Checking login…";
		case "challenges":
			return "Challenges ready…";
		case "sampling": {
			const open = progress?.challenges.filter(row => row.state === "sampling") ?? [];
			const writing = open.some(row => (row.parsed ?? 0) > 0 || (row.chars ?? 0) > 0);
			if (!progress) return "Waiting for replies…";
			return writing ? `Still writing ${progress.model} (${open.length})…` : `Waiting for ${progress.model} (${open.length})…`;
		}
		case "detector":
			return "Loading reference bank…";
		case "scoring":
			return "Scoring…";
		case "done":
			return "Scored";
		default:
			return "Starting…";
	}
}

function isDroppedStream(message: string): boolean {
	const text = message.toLowerCase();
	return text.includes("input stream") || text.includes("network") || text.includes("failed to fetch");
}

function stopLabel(row: SampleRow): string {
	if (row.error) return row.error;
	if (row.stopReason === "streaming") return "model still going";
	if (row.stopReason) return row.stopReason;
	if (row.state.startsWith("waiting")) return "waiting";
	return "—";
}

function stateTone(state: string): Tone {
	if (state === "failed" || state === "rejected") return "bad";
	if (state === "done" || state === "scored") return "ok";
	if (state === "still writing" || state.startsWith("waiting")) return "warn";
	return "neutral";
}

function stopTone(row: SampleRow): Tone {
	if (row.error || row.state === "failed") return "bad";
	if (row.stopReason === "streaming" || row.state === "still writing") return "warn";
	if (row.stopReason === "stop" || row.state === "done" || row.state === "scored") return "ok";
	return "neutral";
}

function ChallengePane({ row }: { row: SampleRow }) {
	return (
		<section className="fp-challenge" aria-label={`Challenge ${row.index + 1}`}>
			<header className="fp-challenge-head">
				<span className="fp-challenge-index">{row.index + 1}</span>
				<Badge tone={stateTone(row.state)}>{row.state}</Badge>
				<Badge tone={stopTone(row)}>{stopLabel(row)}</Badge>
			</header>
			<StatGrid min={112}>
				<Stat size="sm" label="Expected" value={String(row.expected)} />
				<Stat size="sm" label="Parsed" value={formatCount(row.parsed)} />
				<Stat size="sm" label="Minimum" value={formatCount(row.minimum)} />
				<Stat size="sm" label="Out of range" value={formatCount(row.outOfRange)} />
				<Stat size="sm" label="Accepted" value={formatAccepted(row.accepted)} />
				<Stat size="sm" label="Output tok" value={formatCount(row.outputTokens)} />
				<Stat size="sm" label="Reasoning tok" value={formatCount(row.reasoningTokens)} />
				<Stat size="sm" label="Chars" value={formatCount(row.chars)} />
				<Stat size="sm" label="Time" value={formatElapsed(row.elapsedMs)} />
			</StatGrid>
			<div className="fp-exchange">
				<Terminal label="Input" text={row.prompt} follow={false} />
				<Terminal label="Output" text={row.output ?? ""} follow />
			</div>
		</section>
	);
}

function Terminal({ label, text, follow }: { label: string; text: string; follow: boolean }) {
	const body = useRef<HTMLPreElement>(null);
	const pinned = useRef(true);
	useEffect(() => {
		const el = body.current;
		if (!el || !follow || !pinned.current) return;
		el.scrollTop = el.scrollHeight;
	}, [text, follow]);
	return (
		<section className="fp-term" aria-label={label}>
			<header className="fp-term-bar">{label}</header>
			<pre
				ref={body}
				className="fp-term-body mono"
				onScroll={event => {
					if (!follow) return;
					const el = event.currentTarget;
					pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 32;
				}}
			>
				{text}
			</pre>
		</section>
	);
}

function formatCount(value: number | null): string {
	return value == null || !Number.isFinite(value) ? "—" : String(value);
}

function formatElapsed(ms: number | null): string {
	return ms == null || !Number.isFinite(ms) ? "—" : `${(ms / 1000).toFixed(1)}s`;
}

function formatAccepted(accepted: boolean | null): string {
	if (accepted == null) return "—";
	return accepted ? "yes" : "no";
}

function formatScore(score: number | null): string {
	return score == null || !Number.isFinite(score) ? "—" : score.toFixed(3);
}

function formatProbability(probability: number | null): string {
	if (probability == null || !Number.isFinite(probability)) return "—";
	if (probability >= 0.0001) return `${(probability * 100).toFixed(2)}%`;
	return probability.toExponential(1);
}
