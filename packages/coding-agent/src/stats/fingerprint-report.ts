import type { Analysis } from "lmfpd-sdk";
import type { FingerprintReport, FingerprintSample } from "@oh-my-pi/omp-stats/fingerprint";

/** Timing and reply size captured while the challenge was in flight. */
export interface FingerprintObservation {
	index: number;
	id: string;
	prompt: string;
	expected: number;
	elapsedMs: number | null;
	stopReason: string | null;
	outputTokens: number | null;
	reasoningTokens: number | null;
	chars: number | null;
	output: string | null;
}

const TOP = 8;

/** A challenge that settled without a reply the scorer can use. */
export interface FingerprintFailure {
	index: number;
	id: string;
	prompt: string;
	expected: number;
	elapsedMs: number | null;
	error: string;
}

/** Closed-set rank of the model id the request asked for. */
export function shapeFingerprintReport(input: {
	modelId: string;
	account: string;
	analysis: Analysis;
	/** Challenge sizes, in the same order as `analysis.diagnostics`. */
	expected: readonly number[];
	observations?: readonly FingerprintObservation[];
	/** Challenges that never produced a reply. Kept on the report so a refusal stays visible after scoring. */
	failures?: readonly FingerprintFailure[];
}): FingerprintReport {
	const wanted = input.modelId.trim().toLowerCase();
	const index = input.analysis.results.findIndex(row => row.model.toLowerCase() === wanted);
	const requested = index === -1 ? undefined : input.analysis.results[index];
	const sequence = input.analysis.sequence;
	return {
		model: input.modelId,
		account: input.account,
		decision: input.analysis.decision,
		prediction: input.analysis.prediction,
		score: input.analysis.ranking_score,
		probability: input.analysis.probability,
		requestedRank: requested ? index + 1 : null,
		requestedScore: requested?.score ?? null,
		usedOutputs: input.analysis.used_outputs,
		evidence: input.analysis.evidence.label || null,
		sequence: sequence
			? {
					autocorrelation: sequence.autocorrelation,
					smallStepShare: sequence.small_step_share,
					modelLike: sequence.model_like,
				}
			: null,
		top: input.analysis.results.slice(0, TOP).map(row => ({
			model: row.model,
			score: row.score,
			probability: row.probability,
		})),
		samples: reportSamples(input),
	};
}

function reportSamples(input: {
	expected: readonly number[];
	observations?: readonly FingerprintObservation[];
	failures?: readonly FingerprintFailure[];
	analysis: Analysis;
}): FingerprintSample[] {
	const scored = input.analysis.diagnostics.map(row => sampleFromDiagnostic(row, input));
	const taken = new Set(scored.map(sample => sample.index));
	const failed = (input.failures ?? []).filter(row => !taken.has(row.index)).map(failureSample);
	return [...scored, ...failed].sort((left, right) => left.index - right.index);
}

function sampleFromDiagnostic(
	row: Analysis["diagnostics"][number],
	input: { expected: readonly number[]; observations?: readonly FingerprintObservation[] },
): FingerprintSample {
	const seen = input.observations?.find(observation => observation?.index === row.index);
	return {
		index: row.index,
		id: seen?.id ?? "",
		prompt: seen?.prompt ?? "",
		expected: input.expected[row.index] ?? seen?.expected ?? 0,
		parsed: row.parsed_numbers,
		minimum: row.minimum_numbers,
		outOfRange: row.raw_out_of_range_count,
		accepted: row.accepted,
		elapsedMs: seen?.elapsedMs ?? null,
		stopReason: seen?.stopReason ?? null,
		outputTokens: seen?.outputTokens ?? null,
		reasoningTokens: seen?.reasoningTokens ?? null,
		chars: seen?.chars ?? null,
		output: seen?.output ?? null,
		error: null,
	};
}

function failureSample(row: FingerprintFailure): FingerprintSample {
	return {
		index: row.index,
		id: row.id,
		prompt: row.prompt,
		output: null,
		expected: row.expected,
		parsed: 0,
		minimum: null,
		outOfRange: null,
		accepted: null,
		elapsedMs: row.elapsedMs,
		stopReason: null,
		outputTokens: null,
		reasoningTokens: null,
		chars: null,
		error: row.error,
	};
}
