/**
 * Session trace assembly for the Traces dashboard section.
 *
 * Builds a span tree (turns, model calls, tool calls, subagents, background
 * jobs) directly from raw session JSONL — the only source with tool start/end
 * times — while stats.db supplies the session-list rollups. Entry shapes are
 * mirrored structurally from the coding-agent journal (`tool_execution_start`,
 * `session_exit`, task results, async-result batches); stats never imports
 * coding-agent.
 */

import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { pricingPeerFor } from "@oh-my-pi/pi-catalog/compat/behavior";
import { getBundledModel, type GeneratedProvider } from "@oh-my-pi/pi-catalog/models";
import { getSessionsDir, isEnoent } from "@oh-my-pi/pi-utils";
import { initDb, isScheduledCatalogModel } from "./db";
import { extractFolderFromPath, parseAllSessionEntries, resolveUsageTotal } from "./parser";
import { getSessionRollups } from "./rollup";
import type {
	SessionEntry,
	SessionSummary,
	SessionTrace,
	TraceMarker,
	TraceProviderAccount,
	TraceProviderServer,
	TraceProviderUsage,
	TraceSpan,
	TraceSummary,
	TraceToolStat,
	TraceTrack,
} from "./types";

/** Client-supplied path escaped the sessions root or is not a transcript. Maps to HTTP 400. */
export class TracePathError extends Error {}
/**
 * Trace payload schema/assembly revision, folded into the HTTP ETag. Bump when
 * span assembly changes so browsers don't revalidate stale cached bodies
 * against an unchanged transcript mtime.
 */
export const TRACE_ETAG_VERSION = 8;

const MAX_TRACK_DEPTH = 6;
const LABEL_MAX = 80;
const DETAIL_MAX = 160;
const TITLE_SCAN_BYTES = 4096;
const LIST_FOLD_LIMIT = 300;

/** Async job statuses after which no async-result delivery follows a `wait` or cancel handover. */
const SETTLED_JOB_STATUSES: Record<string, true> = { completed: true, failed: true, cancelled: true };

// ---------------------------------------------------------------------------
// Structural entry views (journal shapes mirrored without importing coding-agent)

/**
 * Loose structural view of one journal entry. Session JSONL is
 * outside-controlled data (old versions, crash-truncated turns), so every
 * field is optional and reads are re-checked with `typeof` before use.
 */
interface EntryView {
	type?: string;
	id?: string;
	parentId?: string | null;
	timestamp?: string;
	customType?: string;
	data?: Record<string, unknown>;
	// custom_message
	details?: Record<string, unknown>;
	message?: MessageView;
	// session header
	cwd?: string;
	title?: string;
	// session_init
	agent?: string;
	resolvedModel?: string;
	// compaction
	tokensBefore?: number;
	tokensAfter?: number;
	// model_change / mode_change
	model?: string;
	mode?: string;
}

/** Loose structural view of a persisted message payload. */
interface MessageView {
	role?: string;
	synthetic?: boolean;
	content?: unknown;
	toolCallId?: string;
	toolName?: string;
	isError?: boolean;
	details?: Record<string, unknown>;
	timestamp?: number;
	completedAt?: number;
	duration?: number;
	ttft?: number;
	usage?: {
		input?: unknown;
		output?: unknown;
		cacheRead?: unknown;
		cacheWrite?: unknown;
		totalTokens?: unknown;
		orchestration?: { input?: unknown; output?: unknown; cacheRead?: unknown };
		cost?: { total?: unknown };
	};
	model?: string;
	provider?: string;
	/** Local idempotency key minted for this model call; keys the provider sidecar. */
	clientRequestId?: string;
	stopReason?: string;
	errorMessage?: string;
}

/** `tool_execution_start` marker facts joined to tool spans by call id. */
interface ToolStartFact {
	start: number;
	detail?: string;
}

/** Pending tool call recorded from an assistant turn's `toolCall` blocks. */
interface PendingToolCall {
	callId: string;
	name: string;
	argsPreview?: string;
	assistantEntryId: string;
	modelEnd: number;
}

/** Background job opened by an async-running tool result. */
interface PendingBackgroundJob {
	jobId: string;
	start: number;
	label: string;
	entryId?: string;
	end?: number;
}

/** Task tool result row, used to place subagent spans on the parent track. */
interface TaskResultFact {
	childId: string;
	agent?: string;
	task?: string;
	durationMs?: number;
	resultEntryId: string;
	toolSpanEnd: number;
}
/** Everything one transcript contributes before cross-track assembly. */
interface TrackScan {
	track: TraceTrack;
	taskResults: TaskResultFact[];
	requests: number;
	toolCalls: number;
	/** Model requests whose zero cost is unknown spend (mirrors db's unpriced predicate). */
	unpricedRequests: number;
	cwd: string | null;
	title: string | null;
	/** Session-header envelope timestamp (ms), for spanless traces. */
	headerTs: number | undefined;
	firstActivity: number | undefined;
	lastActivity: number | undefined;
}

// ---------------------------------------------------------------------------
// Path containment + transcript IO

/** Resolve a client-supplied transcript path, enforcing sessions-root containment. */
function resolveSessionPath(fileParam: string): string {
	const resolved = path.resolve(fileParam);
	const rel = path.relative(getSessionsDir(), resolved);
	if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
		throw new TracePathError(`Path is outside the sessions directory: ${fileParam}`);
	}
	const base = path.basename(resolved);
	if (!base.endsWith(".jsonl") && !base.endsWith(".jsonl.gz")) {
		throw new TracePathError(`Not a session transcript: ${fileParam}`);
	}
	return resolved;
}

/** Read a transcript, transparently gunzipping gc-compressed sessions. */
async function readTranscript(resolved: string): Promise<Uint8Array> {
	const bytes = await Bun.file(resolved).bytes();
	return resolved.endsWith(".gz") ? Bun.gunzipSync(bytes) : bytes;
}

// ---------------------------------------------------------------------------
// Small pure helpers

/** ISO string → ms epoch, undefined when absent/unparseable. */
function toMs(iso: string | undefined): number | undefined {
	if (typeof iso !== "string") return undefined;
	const ms = Date.parse(iso);
	return Number.isFinite(ms) ? ms : undefined;
}

/** Whitespace-collapsed head of a string, capped at `max` chars. */
function headText(value: string, max: number): string {
	const collapsed = value.replace(/\s+/g, " ").trim();
	return collapsed.length > max ? `${collapsed.slice(0, max - 1)}…` : collapsed;
}

/** First text-block head of a message content payload. */
function contentHead(content: unknown, max: number): string | undefined {
	if (typeof content === "string") return content.trim() ? headText(content, max) : undefined;
	if (!Array.isArray(content)) return undefined;
	for (const block of content) {
		if (!block || typeof block !== "object" || !("type" in block) || block.type !== "text") continue;
		if ("text" in block && typeof block.text === "string" && block.text.trim()) return headText(block.text, max);
	}
	return undefined;
}

/** Compact token count for marker labels (142_000 → "142k"). */
function compactTokens(value: unknown): string {
	if (typeof value !== "number" || !Number.isFinite(value)) return "?";
	return value >= 1000 ? `${Math.round(value / 1000)}k` : String(value);
}

/** Merge intervals and return covered length. Mutates (sorts) its input. */
function unionLength(intervals: Array<[number, number]>): number {
	if (intervals.length === 0) return 0;
	intervals.sort((a, b) => a[0] - b[0]);
	let total = 0;
	let [curStart, curEnd] = intervals[0];
	for (let i = 1; i < intervals.length; i++) {
		const [s, e] = intervals[i];
		if (s > curEnd) {
			total += curEnd - curStart;
			curStart = s;
			curEnd = e;
		} else if (e > curEnd) {
			curEnd = e;
		}
	}
	return total + (curEnd - curStart);
}

// ---------------------------------------------------------------------------
// Single-transcript scan

/** Keep only the active branch: the parentId chain walked back from the last entry. */
function activeChain(views: readonly EntryView[]): EntryView[] {
	const byId = new Map<string, EntryView>();
	let last: EntryView | undefined;
	for (const entry of views) {
		if (typeof entry.id === "string" && entry.id.length > 0) {
			byId.set(entry.id, entry);
			last = entry;
		}
	}
	if (!last) return [];
	const keep = new Set<string>();
	let cursor: EntryView | undefined = last;
	while (cursor) {
		if (typeof cursor.id !== "string" || keep.has(cursor.id)) break;
		keep.add(cursor.id);
		cursor = typeof cursor.parentId === "string" ? byId.get(cursor.parentId) : undefined;
	}
	return views.filter(entry => typeof entry.id === "string" && keep.has(entry.id));
}

/** Argument projection for tool-span details: command/path/intent, else nothing. */
function toolStartDetail(data: Record<string, unknown>): string | undefined {
	let candidate: unknown;
	const args = data.args;
	if (args && typeof args === "object") {
		if ("command" in args && typeof args.command === "string") candidate = args.command;
		else if ("path" in args && typeof args.path === "string") candidate = args.path;
	}
	candidate ??= data.intent;
	if (typeof candidate === "string" && candidate.trim()) return headText(candidate, DETAIL_MAX);
	return undefined;
}

/** Serialize tool-call arguments into a bounded preview. */
function argsPreview(args: unknown): string | undefined {
	if (args === undefined || args === null) return undefined;
	try {
		return headText(JSON.stringify(args), DETAIL_MAX);
	} catch {
		return undefined;
	}
}

/** End the open background job with `jobId` at `at`, never before it opened; a later job may reuse the id. */
function closeBackgroundJob(active: Map<string, PendingBackgroundJob>, jobId: string, at: number): void {
	const job = active.get(jobId);
	if (!job) return;
	job.end = Math.max(job.start, at);
	active.delete(jobId);
}

/**
 * Scan one transcript into a track: model/tool/turn/background spans plus
 * markers, and the cross-track facts (task results, request counts).
 */
function scanTranscript(
	entries: readonly SessionEntry[],
	trackId: string,
	parentTrackId: string | null,
	file: string,
	header?: TraceSnapshotHeader | null,
): TrackScan {
	// Boundary cast: persisted JSONL entries are re-validated field-by-field below.
	const views = entries as readonly EntryView[];
	const chain = activeChain(views);
	const spans: TraceSpan[] = [];
	const markers: TraceMarker[] = [];
	const pendingTools: PendingToolCall[] = [];
	const toolStarts = new Map<string, ToolStartFact>();
	const toolResults = new Map<string, { end: number; isError: boolean; entryId?: string; toolName: string }>();
	const backgroundJobs: PendingBackgroundJob[] = [];
	const activeBackgroundJobs = new Map<string, PendingBackgroundJob>();
	const turns: Array<{ time: number; label: string; entryId?: string }> = [];
	const taskResults: TaskResultFact[] = [];

	let sessionExit: { recordedAt: number; pendingIds: Set<string> } | undefined;
	let cwd = typeof header?.cwd === "string" ? header.cwd : null;
	let headerTitle = typeof header?.title === "string" ? header.title : null;
	let headerTs = toMs(header?.timestamp);
	let slotTitle: string | null = null;
	let initAgent: string | null = null;
	let initModel: string | null = null;
	let firstAssistantModel: string | null = null;
	let requests = 0;
	let unpricedRequests = 0;
	let lastChainTs = 0;

	// Title slot and session header may sit outside the id chain — scan all entries.
	for (const raw of views) {
		if (raw.type === "title" && typeof raw.title === "string") slotTitle = raw.title;
		else if (raw.type === "session") {
			if (typeof raw.cwd === "string") cwd = raw.cwd;
			if (typeof raw.title === "string") headerTitle = raw.title;
			headerTs = toMs(raw.timestamp);
		} else if (raw.type === "session_init") {
			if (typeof raw.agent === "string") initAgent = raw.agent;
			if (typeof raw.resolvedModel === "string") initModel = raw.resolvedModel;
		}
	}

	for (const entry of chain) {
		const envelopeTs = toMs(entry.timestamp);
		if (envelopeTs !== undefined && envelopeTs > lastChainTs) lastChainTs = envelopeTs;

		if (entry.type === "custom") {
			const data = entry.data ?? {};
			if (entry.customType === "tool_execution_start") {
				const callId = data.toolCallId;
				if (typeof callId === "string") {
					const start = (typeof data.startedAt === "string" ? toMs(data.startedAt) : undefined) ?? envelopeTs;
					if (start !== undefined) toolStarts.set(callId, { start, detail: toolStartDetail(data) });
				}
			} else if (entry.customType === "session_exit") {
				const recordedAt = (typeof data.recordedAt === "string" ? toMs(data.recordedAt) : undefined) ?? envelopeTs;
				const pendingIds = new Set<string>();
				if (Array.isArray(data.pendingToolCalls)) {
					for (const pending of data.pendingToolCalls) {
						if (!pending || typeof pending !== "object" || !("toolCallId" in pending)) continue;
						if (typeof pending.toolCallId === "string") pendingIds.add(pending.toolCallId);
					}
				}
				if (recordedAt !== undefined) {
					sessionExit = { recordedAt, pendingIds };
					markers.push({
						time: recordedAt,
						kind: "session_exit",
						label: typeof data.kind === "string" ? data.kind : "exit",
					});
				}
			}
			continue;
		}

		if (entry.type === "custom_message") {
			// Async-result deliveries persist as `custom_message` entries carrying `details.jobs[].jobId`.
			if (entry.customType === "async-result" && envelopeTs !== undefined && Array.isArray(entry.details?.jobs)) {
				for (const job of entry.details.jobs) {
					if (job && typeof job === "object" && "jobId" in job && typeof job.jobId === "string") {
						closeBackgroundJob(activeBackgroundJobs, job.jobId, envelopeTs);
					}
				}
			}
			continue;
		}

		if (entry.type === "compaction" && envelopeTs !== undefined) {
			markers.push({
				time: envelopeTs,
				kind: "compaction",
				label: `compaction ${compactTokens(entry.tokensBefore)}→${compactTokens(entry.tokensAfter)}`,
			});
			continue;
		}
		if (entry.type === "model_change" && envelopeTs !== undefined) {
			markers.push({ time: envelopeTs, kind: "model_change", label: String(entry.model ?? "model change") });
			continue;
		}
		if (entry.type === "mode_change" && envelopeTs !== undefined) {
			markers.push({ time: envelopeTs, kind: "mode_change", label: String(entry.mode ?? "mode change") });
			continue;
		}
		if (entry.type === "reset_boundary" && envelopeTs !== undefined) {
			markers.push({ time: envelopeTs, kind: "reset", label: "reset" });
			continue;
		}

		if (entry.type !== "message" || !entry.message) continue;
		const msg = entry.message;

		if (msg.role === "assistant") {
			requests++;
			// Mirror the db's unpriced predicate so the trace headline agrees
			// with Costs/Recent Requests: a zero that is unknown spend, not free.
			// Counted before the span-timing `continue` below so a fully
			// dateless entry still surfaces as N/A rather than vanishing.
			// Derive a missing total from the buckets via the shared ingest
			// helper, so a legacy entry with tokens but no total still
			// classifies as unpriced.
			const totalTokens = resolveUsageTotal(msg.usage);
			const costObj = msg.usage?.cost;
			const costTotal =
				typeof costObj?.total === "number" && Number.isFinite(costObj.total) ? costObj.total : undefined;
			if (totalTokens > 0 && (costTotal === undefined || costTotal === 0)) {
				const provider = typeof msg.provider === "string" ? msg.provider : "";
				const model = typeof msg.model === "string" ? msg.model : "";
				const peer = provider && model ? pricingPeerFor(provider, model) : undefined;
				if (peer) {
					const priced = peer.peers.some(peerProvider => {
						const ref = getBundledModel(peerProvider as GeneratedProvider, peer.peerId)?.cost;
						return ref && (ref.input !== 0 || ref.output !== 0 || ref.cacheRead !== 0 || ref.cacheWrite !== 0);
					});
					if (!priced) unpricedRequests++;
				} else if (costObj == null && provider && model) {
					const hasTimestamp =
						(typeof msg.timestamp === "number" && Number.isFinite(msg.timestamp) && msg.timestamp > 0) ||
						envelopeTs !== undefined;
					if (!hasTimestamp && isScheduledCatalogModel(provider, model)) unpricedRequests++;
				}
			}
			let start = typeof msg.timestamp === "number" && Number.isFinite(msg.timestamp) ? msg.timestamp : undefined;
			let end =
				typeof msg.completedAt === "number" && Number.isFinite(msg.completedAt)
					? msg.completedAt
					: start !== undefined && typeof msg.duration === "number"
						? start + msg.duration
						: undefined;
			if (start === undefined) {
				const fallbackEnd = end ?? envelopeTs;
				if (fallbackEnd === undefined) continue;
				end = fallbackEnd;
				start = end - (typeof msg.duration === "number" ? msg.duration : 0);
			}
			if (end === undefined) end = envelopeTs ?? start;
			end = Math.max(start, end);
			if (typeof msg.model === "string" && firstAssistantModel === null) firstAssistantModel = msg.model;

			const span: TraceSpan = {
				id: `${trackId}:${entry.id}`,
				kind: "model",
				start,
				end,
				label: headText(msg.model ?? "model", LABEL_MAX),
			};
			const detail = contentHead(msg.content, DETAIL_MAX);
			if (detail) span.detail = detail;
			if (entry.id) span.entryId = entry.id;
			if (typeof msg.model === "string") span.model = msg.model;
			// Bounded so an outside-controlled transcript cannot bloat the trace;
			// the sidecar path writer percent-encodes whatever id it gets.
			if (
				typeof msg.clientRequestId === "string" &&
				msg.clientRequestId.length > 0 &&
				msg.clientRequestId.length <= PROVIDER_EVENT_ID_MAX
			) {
				span.clientRequestId = msg.clientRequestId;
			}
			if (totalTokens > 0) span.tokens = totalTokens;

			if (costTotal !== undefined) span.cost = costTotal;
			if (typeof msg.ttft === "number") span.ttft = msg.ttft;
			if (msg.stopReason === "error" || msg.errorMessage) span.isError = true;
			spans.push(span);
			if (Array.isArray(msg.content)) {
				for (const block of msg.content) {
					if (!block || typeof block !== "object" || !("type" in block) || block.type !== "toolCall") continue;
					if (!("id" in block) || typeof block.id !== "string") continue;
					if (!("name" in block) || typeof block.name !== "string") continue;
					pendingTools.push({
						callId: block.id,
						name: block.name,
						argsPreview: argsPreview("arguments" in block ? block.arguments : undefined),
						assistantEntryId: entry.id ?? "",
						modelEnd: end,
					});
				}
			}
			continue;
		}

		if (msg.role === "toolResult") {
			if (typeof msg.toolCallId !== "string") continue;
			const end = typeof msg.timestamp === "number" && Number.isFinite(msg.timestamp) ? msg.timestamp : envelopeTs;
			if (end === undefined) continue;
			toolResults.set(msg.toolCallId, {
				end,
				isError: msg.isError === true,
				entryId: entry.id,
				toolName: msg.toolName ?? "tool",
			});

			const details = msg.details;
			const asyncInfo = details?.async;
			if (
				asyncInfo &&
				typeof asyncInfo === "object" &&
				"state" in asyncInfo &&
				asyncInfo.state === "running" &&
				"jobId" in asyncInfo &&
				typeof asyncInfo.jobId === "string"
			) {
				const job: PendingBackgroundJob = {
					jobId: asyncInfo.jobId,
					start: end,
					label: headText(`${msg.toolName ?? "tool"} job`, LABEL_MAX),
					entryId: entry.id,
				};
				backgroundJobs.push(job);
				activeBackgroundJobs.set(job.jobId, job);
			}
			// A `wait` (`details.jobs`) or proc:// cancel (`details.proc.jobs`) that reports a settled
			// job replaces its async-result delivery, so the job closes when it settled, or at this result.
			const proc = details?.proc;
			const reportedJobs =
				details?.op === "wait"
					? details.jobs
					: proc && typeof proc === "object" && "op" in proc && proc.op === "cancel" && "jobs" in proc
						? proc.jobs
						: undefined;
			if (Array.isArray(reportedJobs)) {
				for (const job of reportedJobs) {
					if (
						job &&
						typeof job === "object" &&
						"id" in job &&
						typeof job.id === "string" &&
						"status" in job &&
						typeof job.status === "string" &&
						SETTLED_JOB_STATUSES[job.status] === true
					) {
						const settledAt =
							"settledAtMs" in job && typeof job.settledAtMs === "number" && Number.isFinite(job.settledAtMs)
								? Math.min(job.settledAtMs, end)
								: end;
						closeBackgroundJob(activeBackgroundJobs, job.id, settledAt);
					}
				}
			}
			if (msg.toolName === "task" && Array.isArray(details?.results)) {
				for (const result of details.results) {
					if (!result || typeof result !== "object" || !("id" in result) || typeof result.id !== "string")
						continue;
					taskResults.push({
						childId: result.id,
						agent: "agent" in result && typeof result.agent === "string" ? result.agent : undefined,
						task: "task" in result && typeof result.task === "string" ? result.task : undefined,
						durationMs:
							"durationMs" in result && typeof result.durationMs === "number" ? result.durationMs : undefined,
						resultEntryId: entry.id ?? "",
						toolSpanEnd: end,
					});
				}
			}
			continue;
		}

		if (msg.role === "user" && msg.synthetic !== true) {
			const time = typeof msg.timestamp === "number" && Number.isFinite(msg.timestamp) ? msg.timestamp : envelopeTs;
			if (time === undefined) continue;
			turns.push({
				time,
				label: contentHead(msg.content, LABEL_MAX) ?? "user",
				entryId: entry.id,
			});
		}
	}

	// Tool spans: join call blocks with start markers and results.
	for (const pending of pendingTools) {
		const marker = toolStarts.get(pending.callId);
		const result = toolResults.get(pending.callId);
		const start = marker?.start ?? pending.modelEnd;
		let end: number;
		let unterminated = false;
		if (result) {
			end = result.end;
		} else if (sessionExit?.pendingIds.has(pending.callId)) {
			end = sessionExit.recordedAt;
			unterminated = true;
		} else {
			end = lastChainTs || start;
			unterminated = true;
		}
		const span: TraceSpan = {
			id: `${trackId}:${pending.assistantEntryId}:${pending.callId}`,
			kind: "tool",
			start,
			end: Math.max(start, end),
			label: headText(pending.name, LABEL_MAX),
			toolCallId: pending.callId,
		};
		const detail = marker?.detail ?? pending.argsPreview;
		if (detail) span.detail = detail;
		const entryId = result?.entryId ?? pending.assistantEntryId;
		if (entryId) span.entryId = entryId;
		if (result?.isError) span.isError = true;
		if (unterminated) span.unterminated = true;
		spans.push(span);
	}

	// Background spans: opened by an async-running tool result, closed by the async-result delivery.
	for (const [backgroundIndex, job] of backgroundJobs.entries()) {
		const end = job.end ?? (lastChainTs || job.start);
		const span: TraceSpan = {
			id: `${trackId}:bg:${backgroundIndex}:${job.jobId}`,
			kind: "background",
			start: job.start,
			end: Math.max(job.start, end),
			label: job.label,
		};
		if (job.entryId) span.entryId = job.entryId;
		if (job.end === undefined) span.unterminated = true;
		spans.push(span);
	}

	// Turn spans: user message → max end of spans starting before the next turn.
	turns.sort((a, b) => a.time - b.time);
	for (let i = 0; i < turns.length; i++) {
		const turn = turns[i];
		const nextTime = i + 1 < turns.length ? turns[i + 1].time : Number.POSITIVE_INFINITY;
		let end = turn.time;
		for (const span of spans) {
			if (span.start >= turn.time && span.start < nextTime && span.end > end) end = span.end;
		}
		const span: TraceSpan = {
			id: `${trackId}:${turn.entryId ?? `turn${i}`}`,
			kind: "turn",
			start: turn.time,
			end,
			label: turn.label,
		};
		if (turn.entryId) span.entryId = turn.entryId;
		spans.push(span);
	}

	spans.sort((a, b) => a.start - b.start || a.end - b.end);
	markers.sort((a, b) => a.time - b.time);

	let firstActivity: number | undefined;
	let lastActivity: number | undefined;
	for (const span of spans) {
		if (firstActivity === undefined || span.start < firstActivity) firstActivity = span.start;
		if (lastActivity === undefined || span.end > lastActivity) lastActivity = span.end;
	}

	return {
		track: {
			id: trackId,
			parentId: parentTrackId,
			label: "",
			agent: initAgent,
			model: initModel ?? firstAssistantModel,
			file,
			spans,
			markers,
		},
		taskResults,
		requests,
		toolCalls: pendingTools.length,
		unpricedRequests,
		cwd,
		title: slotTitle ?? headerTitle,
		headerTs,
		firstActivity,
		lastActivity,
	};
}

// ---------------------------------------------------------------------------
// Provider metadata sidecars (relay `provider-events`)

/**
 * Metadata annotation written by the local relay extension: one JSON object
 * per request under `<agentDir>/provider-events/<clientRequestId>.json`
 * (mode 600). The trace only ever copies whitelisted metadata out of it —
 * prompts, responses, message content and tool payloads are never read into
 * the trace, and a sidecar carrying them is ignored wholesale.
 */
interface ProviderSidecar {
	/** Composite relay-side provider (`host-uk/antigravity-cli`). */
	provider?: string;
	relayRequestId?: string;
	providerRequestId?: string;
	account?: TraceProviderAccount;
	server?: TraceProviderServer;
	serverUsage?: TraceProviderUsage;
}

const PROVIDER_EVENTS_DIRNAME = "provider-events";
/** The span payload stores the id verbatim; cap it so an outside-controlled transcript cannot bloat the trace. */
const PROVIDER_EVENT_ID_MAX = 200;
/** Sidecars are metadata-only; a bigger file is corrupt or not ours. */
const PROVIDER_SIDECAR_MAX_BYTES = 256 * 1024;

/**
 * `<PI_CODING_AGENT_DIR ?? $HOME/.omp/agent>/provider-events`, resolved per
 * call so tests/profiles can switch it. Mirrors the local relay extension's
 * writer (relative or `~`-prefixed agent dirs resolve against HOME).
 */
function providerEventsDir(): string {
	const home = process.env.HOME?.trim() || os.homedir();
	const agentDir = process.env.PI_CODING_AGENT_DIR?.trim();
	if (!agentDir) return path.join(home, ".omp", "agent", PROVIDER_EVENTS_DIRNAME);
	let expanded = agentDir;
	if (expanded === "~") expanded = home;
	else if (expanded.startsWith("~/")) expanded = path.join(home, expanded.slice(2));
	const absolute = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(home, expanded);
	return path.join(absolute, PROVIDER_EVENTS_DIRNAME);
}

/**
 * Sidecar file name for one clientRequestId. Ids are percent-encoded; a
 * pathological id that would be `.`/`..` or exceed the filesystem name limit
 * maps to a digest instead. This mirrors the local writer so ids containing
 * URL-significant characters still resolve to the file it wrote.
 */
function providerEventFileName(clientRequestId: string): string {
	const encoded = encodeURIComponent(clientRequestId);
	if (encoded !== "." && encoded !== ".." && encoded.length <= 200) return `${encoded}.json`;
	const digest = new Bun.CryptoHasher("sha256").update(clientRequestId).digest("hex");
	return `sha256-${digest}.json`;
}

/** Absolute sidecar path for an id, or undefined when the id cannot name a sidecar. */
function providerEventFilePath(clientRequestId: string): string | undefined {
	if (clientRequestId.length === 0 || clientRequestId.length > PROVIDER_EVENT_ID_MAX) return undefined;
	let name: string;
	try {
		name = providerEventFileName(clientRequestId);
	} catch {
		// encodeURIComponent throws on lone surrogates a corrupt transcript can carry.
		return undefined;
	}
	const dir = providerEventsDir();
	const file = path.resolve(dir, name);
	// Belt and braces beyond percent-encoding: never resolve outside the directory.
	return path.dirname(file) === dir ? file : undefined;
}

/**
 * Forbidden field detector, matching the writer's normalization: bodies, tool
 * payloads, auth headers and token/DPoP material in any spelling. A sidecar
 * that carries one is ignored wholesale rather than partially read.
 */
function isForbiddenSidecarKey(name: string): boolean {
	const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
	if (
		normalized === "prompt" ||
		normalized === "response" ||
		normalized === "content" ||
		normalized === "messages" ||
		normalized === "toolargs" ||
		normalized === "toolresult" ||
		normalized === "authorization" ||
		normalized === "body" ||
		normalized === "requestbody" ||
		normalized === "responsebody" ||
		normalized === "apikey" ||
		normalized === "token" ||
		normalized === "accesstoken" ||
		normalized === "credential"
	) {
		return true;
	}
	return normalized.startsWith("refresh") || normalized.startsWith("dpop");
}

/** Recursively reject a sidecar carrying a forbidden key (depth-bounded, like the writer's validator). */
function hasForbiddenSidecarFields(value: unknown, depth = 0): boolean {
	if (depth > 8) return false;
	if (Array.isArray(value)) return value.some(item => hasForbiddenSidecarFields(item, depth + 1));
	const record = sidecarRecord(value);
	if (!record) return false;
	for (const [key, item] of Object.entries(record)) {
		if (isForbiddenSidecarKey(key)) return true;
		if (hasForbiddenSidecarFields(item, depth + 1)) return true;
	}
	return false;
}

function sidecarString(value: unknown): string | undefined {
	return typeof value === "string" && value.length > 0 ? value : undefined;
}

function sidecarNumber(value: unknown): number | undefined {
	return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function sidecarCount(value: unknown): number | undefined {
	const count = sidecarNumber(value);
	return count !== undefined && count >= 0 ? count : undefined;
}

function sidecarRecord(value: unknown): Record<string, unknown> | undefined {
	return value !== null && typeof value === "object" && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: undefined;
}

function readSidecarAccount(value: unknown): TraceProviderAccount | undefined {
	const record = sidecarRecord(value);
	if (!record) return undefined;
	const account: TraceProviderAccount = {};
	const email = sidecarString(record.email);
	if (email) account.email = email;
	const accountId = sidecarString(record.accountId);
	if (accountId) account.accountId = accountId;
	const orgId = sidecarString(record.orgId);
	if (orgId) account.orgId = orgId;
	const credentialId = sidecarNumber(record.credentialId) ?? sidecarString(record.credentialId);
	if (credentialId !== undefined) account.credentialId = credentialId;
	return Object.keys(account).length > 0 ? account : undefined;
}

function readSidecarServer(record: Record<string, unknown>): TraceProviderServer | undefined {
	const server: TraceProviderServer = {};
	// The contract names the event fields `ttftMs`/`durationMs`; accept the
	// short `ttft`/`duration` aliases too so either writer spelling annotates.
	const ttft = sidecarCount(record.ttftMs) ?? sidecarCount(record.ttft);
	if (ttft !== undefined) server.ttft = ttft;
	const duration = sidecarCount(record.durationMs) ?? sidecarCount(record.duration);
	if (duration !== undefined) server.duration = duration;
	const status = sidecarNumber(record.status);
	if (status !== undefined) server.status = status;
	const stopReason = sidecarString(record.stopReason);
	if (stopReason) server.stopReason = stopReason;
	const errorClass = sidecarString(record.errorClass);
	if (errorClass) server.errorClass = errorClass;
	return Object.keys(server).length > 0 ? server : undefined;
}

function readSidecarUsage(value: unknown): TraceProviderUsage | undefined {
	const record = sidecarRecord(value);
	if (!record) return undefined;
	const input = sidecarCount(record.input);
	const output = sidecarCount(record.output);
	const cacheRead = sidecarCount(record.cacheRead);
	const cacheWrite = sidecarCount(record.cacheWrite);
	const totalTokens = sidecarCount(record.totalTokens);
	if (
		input === undefined ||
		output === undefined ||
		cacheRead === undefined ||
		cacheWrite === undefined ||
		totalTokens === undefined
	) {
		return undefined;
	}
	const usage: TraceProviderUsage = { input, output, cacheRead, cacheWrite, totalTokens };
	const cost = sidecarCount(record.costUsd);
	if (cost !== undefined) usage.cost = cost;
	return usage;
}

/**
 * Read and validate one sidecar. Undefined for a missing/unreadable file,
 * malformed JSON, a non-v1 event, a mismatched clientRequestId, or any
 * body/secret field. Only whitelisted metadata leaves this function; the
 * parsed object itself never reaches the trace.
 */
async function readProviderSidecar(clientRequestId: string): Promise<ProviderSidecar | undefined> {
	const file = providerEventFilePath(clientRequestId);
	if (!file) return undefined;
	let content: string;
	try {
		const stat = await fs.lstat(file);
		if (!stat.isFile() || stat.size <= 0 || stat.size > PROVIDER_SIDECAR_MAX_BYTES) return undefined;
		content = await fs.readFile(file, "utf8");
	} catch {
		return undefined;
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(content);
	} catch {
		return undefined;
	}
	const record = sidecarRecord(parsed);
	if (!record) return undefined;
	if (hasForbiddenSidecarFields(record)) return undefined;
	const version = record.v;
	if (version !== undefined && version !== 1) return undefined;
	const event = record.event;
	if (event !== undefined && event !== "request.start" && event !== "request.end") return undefined;
	if (record.clientRequestId !== undefined && record.clientRequestId !== clientRequestId) return undefined;

	const sidecar: ProviderSidecar = {};
	const provider = sidecarString(record.provider);
	if (provider) sidecar.provider = provider;
	const relayRequestId = sidecarString(record.relayRequestId);
	if (relayRequestId) sidecar.relayRequestId = relayRequestId;
	const providerRequestId = sidecarString(record.providerRequestId);
	if (providerRequestId) sidecar.providerRequestId = providerRequestId;
	sidecar.account = readSidecarAccount(record.account);
	sidecar.server = readSidecarServer(record);
	sidecar.serverUsage = readSidecarUsage(record.usage);
	const hasMetadata =
		sidecar.provider !== undefined ||
		sidecar.relayRequestId !== undefined ||
		sidecar.providerRequestId !== undefined ||
		sidecar.account !== undefined ||
		sidecar.server !== undefined ||
		sidecar.serverUsage !== undefined;
	return hasMetadata ? sidecar : undefined;
}

/** Unique client request ids carried by model spans, sorted (fingerprint input). */
function trackClientRequestIds(tracks: readonly TraceTrack[]): string[] {
	const ids = new Set<string>();
	for (const track of tracks) {
		for (const span of track.spans) {
			if (span.kind === "model" && span.clientRequestId) ids.add(span.clientRequestId);
		}
	}
	return [...ids].sort();
}

/**
 * Bounded freshness key of the provider sidecars that matter to one trace:
 * `(mtimeMs, size)` per unique clientRequestId, plus `gone`. Unrelated
 * sidecars in the directory don't churn the ETag, and no file contents are
 * read (a late write changes mtime/size and misses both memo and ETag).
 */
async function providerEventsFingerprintForIds(ids: readonly string[]): Promise<string> {
	if (ids.length === 0) return "n=0";
	const parts = await Promise.all(
		ids.map(async id => {
			const file = providerEventFilePath(id);
			if (!file) return `${id.length}@invalid`;
			try {
				const stat = await fs.lstat(file);
				return stat.isFile() ? `${id}@${stat.mtimeMs}:${stat.size}` : `${id}@not-file`;
			} catch {
				return `${id}@gone`;
			}
		}),
	);
	return `n=${ids.length};${parts.join(";")}`;
}

/** Copy validated sidecar metadata onto the model spans keyed by clientRequestId. */
async function annotateProviderSidecars(tracks: readonly TraceTrack[]): Promise<void> {
	const spansById = new Map<string, TraceSpan[]>();
	for (const track of tracks) {
		for (const span of track.spans) {
			if (span.kind !== "model" || !span.clientRequestId) continue;
			const group = spansById.get(span.clientRequestId);
			if (group) group.push(span);
			else spansById.set(span.clientRequestId, [span]);
		}
	}
	await Promise.all(
		[...spansById].map(async ([clientRequestId, spans]) => {
			const sidecar = await readProviderSidecar(clientRequestId);
			if (!sidecar) return;
			for (const span of spans) {
				if (sidecar.provider) span.provider = sidecar.provider;
				if (sidecar.relayRequestId) span.relayRequestId = sidecar.relayRequestId;
				if (sidecar.providerRequestId) span.providerRequestId = sidecar.providerRequestId;
				if (sidecar.account) span.account = sidecar.account;
				if (sidecar.server) span.server = sidecar.server;
				if (sidecar.serverUsage) span.serverUsage = sidecar.serverUsage;
			}
		}),
	);
}

// ---------------------------------------------------------------------------
// Recursive track tree

/** Strip the transcript extension (`.jsonl` / `.jsonl.gz`). */
function transcriptStem(file: string): string {
	return file.endsWith(".jsonl.gz") ? file.slice(0, -".jsonl.gz".length) : file.slice(0, -".jsonl".length);
}

/**
 * Build the track for one transcript and recurse into its artifacts directory.
 * Appends tracks to `out` in DFS order and places subagent spans on parents.
 */
async function buildTrackTree(
	file: string,
	trackId: string,
	parentTrackId: string | null,
	depth: number,
	visited: Set<string>,
	out: TraceTrack[],
	scans: TrackScan[],
): Promise<TrackScan | null> {
	if (visited.has(file)) return null;
	visited.add(file);

	let bytes: Uint8Array;
	try {
		bytes = await readTranscript(file);
	} catch (err) {
		if (isEnoent(err)) return null;
		throw err;
	}

	const scan = scanTranscript(parseAllSessionEntries(bytes), trackId, parentTrackId, file);
	out.push(scan.track);
	scans.push(scan);

	const childrenById = new Map<string, TrackScan>();
	if (depth < MAX_TRACK_DEPTH) {
		const artifactsDir = transcriptStem(file);
		let names: string[] = [];
		try {
			names = await fs.readdir(artifactsDir);
		} catch (err) {
			if (!isEnoent(err)) throw err;
		}
		names.sort();
		for (const name of names) {
			// `.jsonl.*.bak` backups fail both suffix checks and are skipped.
			if (!name.endsWith(".jsonl") && !name.endsWith(".jsonl.gz")) continue;
			const childFile = path.join(artifactsDir, name);
			const stem = path.basename(transcriptStem(childFile));
			const childTrackId = trackId === "main" ? stem : `${trackId}/${stem}`;
			const childScan = await buildTrackTree(childFile, childTrackId, trackId, depth + 1, visited, out, scans);
			if (!childScan) continue;
			const isAdvisor = stem === "__advisor" || stem.startsWith("__advisor.");
			childScan.track.label = isAdvisor
				? "Advisor"
				: headText(`${childScan.track.agent ?? "agent"} ${stem}`, LABEL_MAX);
			childrenById.set(stem, childScan);
		}
	}

	linkChildTracks(scan, childrenById);
	return scan;
}

/** Place child activity and structured task-result spans on their parent track. */
function linkChildTracks(scan: TrackScan, childrenById: ReadonlyMap<string, TrackScan>): void {
	const trackId = scan.track.id;
	// Subagent spans on this track, one per task SingleResult.
	const linkedChildren = new Set<string>();
	for (const result of scan.taskResults) {
		const child = childrenById.get(result.childId);
		if (child) linkedChildren.add(result.childId);
		let start: number;
		let end: number;
		if (child && child.firstActivity !== undefined && child.lastActivity !== undefined) {
			start = child.firstActivity;
			end = child.lastActivity;
		} else if (result.durationMs !== undefined) {
			start = result.toolSpanEnd - result.durationMs;
			end = result.toolSpanEnd;
		} else {
			continue;
		}
		const span: TraceSpan = {
			id: `${trackId}:${result.resultEntryId}:${result.childId}`,
			kind: "subagent",
			start,
			end: Math.max(start, end),
			label: headText(result.agent ?? result.childId, LABEL_MAX),
		};
		if (result.task) span.detail = headText(result.task, DETAIL_MAX);
		if (result.resultEntryId) span.entryId = result.resultEntryId;
		if (child) {
			span.childTrackId = child.track.id;
			if (child.track.model) span.model = child.track.model;
		}
		scan.track.spans.push(span);
	}
	// Children with no structured task result — async task jobs (results are
	// delivered as formatted text), crashed parents, advisors — still get a
	// parent span from their own activity bounds so the Agents lane shows them.
	for (const [stem, child] of childrenById) {
		if (linkedChildren.has(stem)) continue;
		if (child.firstActivity === undefined || child.lastActivity === undefined) continue;
		const span: TraceSpan = {
			id: `${trackId}:sub:${stem}`,
			kind: "subagent",
			start: child.firstActivity,
			end: Math.max(child.firstActivity, child.lastActivity),
			label: headText(child.track.agent ?? child.track.label, LABEL_MAX),
			childTrackId: child.track.id,
		};
		if (child.track.model) span.model = child.track.model;
		scan.track.spans.push(span);
	}
	scan.track.spans.sort((a, b) => a.start - b.start || a.end - b.end);
}

// ---------------------------------------------------------------------------
// Public surface

// Single-entry memo: the dashboard polls one open trace every 15s. Keyed on
// the root file's mtime PLUS a fingerprint of the child-transcript SET under
// the root's artifacts tree (one cheap readdir+stat walk, no parse) and the
// provider sidecars of the trace's own client request ids. A high-water mark
// alone is blind to deletions and to older-mtime replacements, so the
// fingerprint encodes every child's (name, mtimeMs) pair: any append, delete,
// rename, or content swap changes the key and the memo misses. Membership
// diffs are bounded (depth + file count caps) so a pathological artifacts
// tree cannot blow the key; the sidecar fingerprint is bounded by the trace's
// request count, so an ever-growing provider-events directory costs nothing.
interface TraceMemoEntry {
	mtimeMs: number;
	childFingerprint: string;
	/** Sidecar (mtimeMs, size) state at build time; `n=0` for traces without ids. */
	providerFingerprint: string;
	trace: SessionTrace;
}

let traceMemo: { file: string; entry: TraceMemoEntry } | undefined;

/**
 * Fingerprint of the child-transcript set: per-directory file COUNT plus
 * sorted `name@mtimeMs` pairs, mirroring buildTrackTree's discovery (stats
 * only, no parse). The count makes an empty directory distinguishable from a
 * missing one and keeps renames visible. The walk is depth-capped; the raw
 * string still grows with child count, but the wire ETag hashes it, so a large
 * tree cannot inflate the request header. Best-effort: a raced gc deletion is
 * recorded as `name@gone` (which itself changes the fingerprint and misses the
 * memo — the safe direction).
 */
async function childTranscriptsFingerprint(rootFile: string, depth = 0): Promise<string> {
	if (depth > MAX_TRACK_DEPTH) return "";
	let names: string[] = [];
	try {
		names = await fs.readdir(transcriptStem(rootFile));
	} catch {
		return "";
	}
	names.sort();
	const dir = transcriptStem(rootFile);
	const transcriptNames = names.filter(name => name.endsWith(".jsonl") || name.endsWith(".jsonl.gz"));
	const childParts = await Promise.all(
		transcriptNames.map(async name => {
			const childFile = path.join(dir, name);
			try {
				const stat = await fs.stat(childFile);
				// Recurse like the builder (nested subagents), without parsing.
				const nested = await childTranscriptsFingerprint(childFile, depth + 1);
				return nested ? `${name}@${stat.mtimeMs},${name}/{${nested}}` : `${name}@${stat.mtimeMs}`;
			} catch {
				return `${name}@gone`;
			}
		}),
	);
	return [`n=${transcriptNames.length}`, ...childParts].join(",");
}

/**
 * Freshness of a root trace: root mtime+size, the child-transcript set
 * fingerprint, and the provider metadata sidecars of its requests.
 */
export interface TraceFingerprint {
	rootMtimeMs: number;
	rootSize: number;
	childFingerprint: string;
	/**
	 * Sidecar state for the trace's client request ids. Empty when the ids are
	 * not known yet (a pre-build check with no memoized trace); the builder
	 * then recomputes it from the ids it parses.
	 */
	providerFingerprint: string;
}

/**
 * Compact wire ETag key. The raw child fingerprint is unbounded — a
 * subagent-heavy session can produce tens of kilobytes of `name@mtime` pairs.
 * Sending that string back in `If-None-Match` exceeds Bun's 16 KiB request
 * header limit (HTTP 431), so hash it (with the sidecar state) to a
 * fixed-size key first. Root size is part of the key because a coarse mtime
 * can miss an append.
 */
function traceEtagKey(
	rootMtimeMs: number,
	rootSize: number,
	childFingerprint: string,
	providerFingerprint: string,
): string {
	const hasher = new Bun.CryptoHasher("sha256");
	hasher.update(childFingerprint);
	hasher.update("\u0000");
	hasher.update(providerFingerprint);
	return `${rootMtimeMs}:${rootSize}:${hasher.digest("hex")}`;
}

/** Build the wire ETag from a fingerprint already computed by the caller. */
export function traceEtagForFingerprint(fingerprint: TraceFingerprint): string {
	return traceEtagKey(
		fingerprint.rootMtimeMs,
		fingerprint.rootSize,
		fingerprint.childFingerprint,
		fingerprint.providerFingerprint,
	);
}

/** Stat the root and walk its child transcripts (readdir+stat, no parse). */
async function readTraceFingerprint(resolved: string): Promise<TraceFingerprint> {
	const stat = await fs.stat(resolved);
	const childFingerprint = await childTranscriptsFingerprint(resolved);
	return { rootMtimeMs: stat.mtimeMs, rootSize: stat.size, childFingerprint, providerFingerprint: "" };
}

/**
 * Freshness fingerprint for the trace ETag pre-check; `SessionTrace.etag` is
 * the compact `${rootMtimeMs}:${rootSize}:${digest}` key for an unraced build.
 * Returns undefined when the path is rejected or missing (the caller falls
 * through to the full build, which maps those to 400/404).
 */
export async function traceFingerprintForEtag(fileParam: string): Promise<TraceFingerprint | undefined> {
	try {
		const resolved = resolveSessionPath(fileParam);
		const fingerprint = await readTraceFingerprint(resolved);
		// Client request ids are only knowable before parsing through the
		// memoized trace; without one, a conditional poll revalidates by
		// rebuilding (safe, just not free).
		const memo = traceMemo?.file === resolved ? traceMemo.entry : undefined;
		if (memo) {
			fingerprint.providerFingerprint = await providerEventsFingerprintForIds(
				trackClientRequestIds(memo.trace.tracks),
			);
		}
		return fingerprint;
	} catch {
		return undefined;
	}
}

/**
 * Assemble the full span tree for one root session transcript.
 * Throws {@link TracePathError} for paths outside the sessions root; ENOENT
 * passes through for the caller's 404 mapping. `fingerprint` may carry the
 * {@link traceFingerprintForEtag} value the caller just computed for the same
 * file (its ETag pre-check), sparing a second walk.
 */
export async function buildSessionTrace(fileParam: string, fingerprint?: TraceFingerprint): Promise<SessionTrace> {
	const resolved = resolveSessionPath(fileParam);
	const memo = traceMemo?.file === resolved ? traceMemo.entry : undefined;
	// Pre-build child fingerprint on EVERY path (hit check and rebuild
	// alike): the post-build race guard compares against this, so a child
	// append landing mid-parse is detected even on first builds and
	// memo-less rebuilds, where no prior fingerprint exists to compare.
	const preFingerprint = fingerprint ?? (await readTraceFingerprint(resolved));
	const { rootMtimeMs, rootSize, childFingerprint: preChildFingerprint } = preFingerprint;
	// The caller's pre-build check cannot know the request ids without the
	// memo, so when it left the sidecar state empty, derive it from the
	// memoized trace for this reuse decision only.
	const preProviderFingerprint =
		preFingerprint.providerFingerprint ||
		(memo ? await providerEventsFingerprintForIds(trackClientRequestIds(memo.trace.tracks)) : "");
	if (memo && memo.mtimeMs === rootMtimeMs) {
		// Equality, not <=: a LOWER mark (delete/older-mtime replace) is
		// also stale — only an identical child set may reuse the trace. The
		// sidecar key covers a late provider-metadata write that leaves the
		// transcripts untouched.
		if (preChildFingerprint === memo.childFingerprint && preProviderFingerprint === memo.providerFingerprint) {
			return memo.trace;
		}
	}

	const tracks: TraceTrack[] = [];
	const scans: TrackScan[] = [];
	const rootScan = await buildTrackTree(resolved, "main", null, 0, new Set(), tracks, scans);
	if (!rootScan) {
		throw Object.assign(new Error(`ENOENT: session not found: ${resolved}`), { code: "ENOENT" });
	}
	// Provider metadata: fingerprint the sidecars BEFORE reading them. A
	// sidecar landing mid-read then changes the post-read fingerprint, so the
	// ETag below deliberately describes the pre-read state and the next poll
	// rebuilds instead of 304ing an under-annotated trace.
	const clientRequestIds = trackClientRequestIds(tracks);
	const providerFingerprintBefore = await providerEventsFingerprintForIds(clientRequestIds);
	await annotateProviderSidecars(tracks);
	const providerRaced = (await providerEventsFingerprintForIds(clientRequestIds)) !== providerFingerprintBefore;
	// Re-collect the fingerprint AFTER the parse: a child append landing
	// between the pre-build check and now would otherwise be baked into
	// neither the trace nor the key.
	const childFingerprint = await childTranscriptsFingerprint(resolved);
	// Root rewritten mid-build: same no-cache rule as the child race below.
	const rootChanged = (await fs.stat(resolved).catch(() => null))?.mtimeMs !== rootMtimeMs;
	const raced = childFingerprint !== preChildFingerprint;
	// Raced builds keep the PRE-build fingerprint as their ETag: the parsed
	// bytes predate the racy write, so claiming the post-write state would
	// 304 stale forever when that write was the child's last. The pre-build
	// key guarantees the next conditional poll misses (filesystem moved on)
	// and rebuilds — at most one stale response per race, never an
	// indefinitely cached one. Unraced builds use the post-build key, which
	// equals the pre-build key by construction. The provider key is the
	// pre-read state for the same reason; a mid-read sidecar write is exactly
	// what makes providerRaced force a rebuild next poll.
	const etagFingerprint = raced || rootChanged ? preChildFingerprint : childFingerprint;
	const trace = assembleSessionTrace(
		rootScan,
		tracks,
		scans,
		rootMtimeMs,
		traceEtagKey(rootMtimeMs, rootSize, etagFingerprint, providerFingerprintBefore),
	);
	if (!raced && !rootChanged && !providerRaced) {
		traceMemo = {
			file: resolved,
			entry: { mtimeMs: rootMtimeMs, childFingerprint, providerFingerprint: providerFingerprintBefore, trace },
		};
	}
	return trace;
}

/** Header metadata used by snapshot traces, including journals without a schema version. */
export interface TraceSnapshotHeader {
	timestamp?: string;
	cwd?: string;
	title?: string;
}

/** The journal data for one embedded transcript; its header may be stored separately. */
export interface SessionTraceSnapshot {
	header?: TraceSnapshotHeader | null;
	entries: readonly SessionEntry[];
}

/** A collected child transcript, keyed by its slash-joined path from the root. */
export interface SubSessionTraceSnapshot extends SessionTraceSnapshot {
	parent: string | null;
}

/**
 * Assemble an offline trace using the same timing joins and rollups as the live
 * filesystem builder. Only supplied snapshots participate: no filesystem, DB,
 * network, or wall-clock reads. Track files are snapshot keys, never disk paths.
 *
 * Missing parent transcripts attach their readable descendants to main. Unlike
 * filesystem discovery, already-collected snapshots need no depth limit.
 * `mtimeMs` is the root's last activity (or header time, then 0); the constant
 * `etag` identifies a snapshot, not a conditional HTTP response.
 */
export function buildSessionTraceFromSnapshots(
	root: SessionTraceSnapshot,
	subSessions?: Readonly<Record<string, SubSessionTraceSnapshot>>,
): SessionTrace {
	const children = new Map<string | null, Array<[string, SubSessionTraceSnapshot]>>();
	if (subSessions) {
		for (const key of Object.keys(subSessions).sort()) {
			const snapshot = subSessions[key];
			const parent =
				snapshot.parent !== null && Object.hasOwn(subSessions, snapshot.parent) ? snapshot.parent : null;
			const siblings = children.get(parent);
			if (siblings) siblings.push([key, snapshot]);
			else children.set(parent, [[key, snapshot]]);
		}
	}

	const tracks: TraceTrack[] = [];
	const scans: TrackScan[] = [];
	const visit = (snapshot: SessionTraceSnapshot, key: string, parentId: string | null): TrackScan => {
		const scan = scanTranscript(snapshot.entries, key, parentId, key, snapshot.header);
		tracks.push(scan.track);
		scans.push(scan);
		const childrenById = new Map<string, TrackScan>();
		for (const [childKey, childSnapshot] of children.get(parentId === null ? null : key) ?? []) {
			const child = visit(childSnapshot, childKey, key);
			const stem = childKey.slice(childKey.lastIndexOf("/") + 1);
			child.track.label =
				stem === "__advisor" || stem.startsWith("__advisor.")
					? "Advisor"
					: headText(`${child.track.agent ?? "agent"} ${stem}`, LABEL_MAX);
			childrenById.set(stem, child);
		}
		linkChildTracks(scan, childrenById);
		return scan;
	};
	const rootScan = visit(root, "main", null);
	return assembleSessionTrace(rootScan, tracks, scans, rootScan.lastActivity ?? rootScan.headerTs ?? 0, "snapshot");
}

/** Shared aggregation after either filesystem discovery or snapshot traversal. */
function assembleSessionTrace(
	rootScan: TrackScan,
	tracks: TraceTrack[],
	scans: TrackScan[],
	rootMtimeMs: number,
	etag: string,
): SessionTrace {
	rootScan.track.label = "Main";

	let startedAt: number | undefined;
	let endedAt: number | undefined;
	const intervals: Array<[number, number]> = [];
	let toolCalls = 0;
	let requests = 0;
	let totalTokens = 0;
	let costTotal = 0;
	let unpricedRequests = 0;
	const toolStats = new Map<string, TraceToolStat>();

	for (const scan of scans) {
		requests += scan.requests;
		toolCalls += scan.toolCalls;
		unpricedRequests += scan.unpricedRequests;
		for (const span of scan.track.spans) {
			intervals.push([span.start, span.end]);
			if (startedAt === undefined || span.start < startedAt) startedAt = span.start;
			if (endedAt === undefined || span.end > endedAt) endedAt = span.end;
			if (span.kind === "model") {
				if (span.tokens) totalTokens += span.tokens;
				if (span.cost) costTotal += span.cost;
			} else if (span.kind === "tool") {
				const duration = span.end - span.start;
				const agg = toolStats.get(span.label);
				if (agg) {
					agg.calls++;
					if (span.isError) agg.errors++;
					agg.totalMs += duration;
					if (duration > agg.maxMs) agg.maxMs = duration;
				} else {
					toolStats.set(span.label, {
						tool: span.label,
						calls: 1,
						errors: span.isError ? 1 : 0,
						totalMs: duration,
						maxMs: duration,
					});
				}
			}
		}
	}

	let modelMs = 0;
	let toolMs = 0;
	let turns = 0;
	for (const span of rootScan.track.spans) {
		if (span.kind === "model") modelMs += span.end - span.start;
		else if (span.kind === "tool") toolMs += span.end - span.start;
		else if (span.kind === "turn") turns++;
	}

	const start = startedAt ?? rootScan.headerTs ?? rootMtimeMs;
	const end = endedAt ?? start;
	const wallMs = end - start;

	const summary: TraceSummary = {
		wallMs,
		modelMs,
		toolMs,
		idleMs: Math.max(0, wallMs - unionLength(intervals)),
		turns,
		requests,
		toolCalls,
		subagents: tracks.length - 1,
		totalTokens,
		costTotal,
		unpricedRequests,
		toolStats: [...toolStats.values()].sort((a, b) => b.totalMs - a.totalMs),
	};

	return {
		file: rootScan.track.file,
		title: rootScan.title,
		cwd: rootScan.cwd,
		startedAt: start,
		endedAt: end,
		mtimeMs: rootMtimeMs,
		etag,
		tracks,
		summary,
	};
}

/** Fetch one full journal entry by id from a transcript, for the span drawer. */
export async function getTraceEntry(fileParam: string, entryId: string): Promise<SessionEntry | null> {
	const resolved = resolveSessionPath(fileParam);
	let bytes: Uint8Array;
	try {
		bytes = await readTranscript(resolved);
	} catch (err) {
		if (isEnoent(err)) return null;
		throw err;
	}
	for (const entry of parseAllSessionEntries(bytes)) {
		if ("id" in entry && entry.id === entryId) return entry;
	}
	return null;
}

// ---------------------------------------------------------------------------
// Session list

interface SessionMetadata {
	title: string | null;
	cwd: string | null;
}

const metadataCache = new Map<string, SessionMetadata & { mtimeMs: number }>();

/** Read enough decompressed transcript bytes to cover the title slot and session header. */
async function readSessionMetadataHead(file: string): Promise<string> {
	if (!file.endsWith(".gz")) return Bun.file(file).slice(0, TITLE_SCAN_BYTES).text();

	const reader = Bun.file(file).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
	const decoder = new TextDecoder();
	let remaining = TITLE_SCAN_BYTES;
	let head = "";
	try {
		while (remaining > 0) {
			const { done, value } = await reader.read();
			if (done) {
				head += decoder.decode();
				break;
			}
			const chunk = value.subarray(0, remaining);
			remaining -= chunk.byteLength;
			head += decoder.decode(chunk, { stream: remaining > 0 && chunk.byteLength === value.byteLength });
			if (chunk.byteLength < value.byteLength) break;
		}
	} finally {
		await reader.cancel();
	}
	return head;
}

/** Read list metadata from the fixed title slot and session header. */
async function readSessionMetadata(file: string): Promise<SessionMetadata> {
	let mtimeMs: number;
	try {
		mtimeMs = (await fs.stat(file)).mtimeMs;
	} catch {
		return { title: null, cwd: null };
	}
	const cached = metadataCache.get(file);
	if (cached && cached.mtimeMs === mtimeMs) return cached;

	let title: string | null = null;
	let cwd: string | null = null;
	try {
		const head = await readSessionMetadataHead(file);
		for (const line of head.split("\n")) {
			if (!line.trim()) continue;
			let parsed: EntryView;
			try {
				// Boundary cast: fields re-checked with typeof below.
				parsed = JSON.parse(line) as EntryView;
			} catch {
				continue;
			}
			if (parsed.type === "title" && typeof parsed.title === "string") {
				title = parsed.title;
				continue;
			}
			if (parsed.type === "session") {
				if (title === null && typeof parsed.title === "string") title = parsed.title;
				if (typeof parsed.cwd === "string") cwd = parsed.cwd;
				break;
			}
		}
	} catch {
		// Unreadable head (gc'd, gz, permission) → keep the row with path-derived metadata.
	}
	const metadata = { mtimeMs, title, cwd };
	metadataCache.set(file, metadata);
	return metadata;
}

interface SummaryFold extends SessionSummary {
	modelSet: Set<string>;
}
/** Parse the ms timestamp from a session basename (`2026-09-01T10-24-49-741Z_<uuid>.jsonl`). */
function basenameTimestamp(base: string): number | undefined {
	const match = /^(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z_/.exec(base);
	if (!match) return undefined;
	const ms = Date.parse(`${match[1]}T${match[2]}:${match[3]}:${match[4]}.${match[5]}Z`);
	return Number.isFinite(ms) ? ms : undefined;
}

/**
 * Root session transcripts found on disk, newest-first by mtime. Lets the
 * Traces list include sessions the sync pass hasn't indexed yet (most
 * importantly the currently running one).
 */
// Short-TTL memo for the disk sweep behind /api/sessions (30s poll): the
// session list changes only on create/edit, so readdir+stat of every file per
// poll is pure syscall churn. TTL is deliberately short so a just-created
// session appears within seconds. Only the newest `limit` roots are kept, so
// the memo stays small however many sessions exist.
let diskRootsMemo:
	| {
			atMs: number;
			sessionsDir: string;
			limit: number;
			roots: Array<{ file: string; mtimeMs: number; startedAt: number }>;
	  }
	| undefined;
const DISK_ROOTS_TTL_MS = 5_000;

async function scanDiskRoots(limit: number): Promise<Array<{ file: string; mtimeMs: number; startedAt: number }>> {
	const now = Date.now();
	const sessionsDir = getSessionsDir();
	const memo = diskRootsMemo;
	if (memo && memo.sessionsDir === sessionsDir && memo.limit >= limit && now - memo.atMs < DISK_ROOTS_TTL_MS) {
		return memo.roots.slice(0, limit);
	}
	let projects: string[] = [];
	try {
		projects = await fs.readdir(sessionsDir);
	} catch (err) {
		if (isEnoent(err)) return [];
		throw err;
	}
	const roots: Array<{ file: string; mtimeMs: number; startedAt: number }> = [];
	await Promise.all(
		projects.map(async project => {
			let names: string[] = [];
			try {
				names = await fs.readdir(path.join(sessionsDir, project));
			} catch {
				return; // Not a directory or unreadable — skip.
			}
			await Promise.all(
				names.map(async name => {
					if (!name.endsWith(".jsonl") && !name.endsWith(".jsonl.gz")) return;
					const file = path.join(sessionsDir, project, name);
					try {
						const stat = await fs.stat(file);
						roots.push({ file, mtimeMs: stat.mtimeMs, startedAt: basenameTimestamp(name) ?? stat.mtimeMs });
					} catch {
						// Raced with gc — skip.
					}
				}),
			);
		}),
	);
	roots.sort((a, b) => b.mtimeMs - a.mtimeMs);
	const newest = roots.slice(0, limit);
	diskRootsMemo = { atMs: Date.now(), sessionsDir, limit, roots: newest };
	return newest.slice();
}

/**
 * List root sessions for the Traces section, folding every synced child
 * transcript (subagents, advisors) into its root row.
 */
export async function listSessionSummaries(limit = 100, q?: string): Promise<SessionSummary[]> {
	// The Traces page may be the first thing a dashboard serves.
	await initDb();
	const sessionsDir = getSessionsDir();
	const byRoot = new Map<string, SummaryFold>();

	for (const row of getSessionRollups()) {
		const rel = path.relative(sessionsDir, row.sessionFile);
		if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
		const segments = rel.split(path.sep);
		if (segments.length < 2) continue;
		const isChild = segments.length > 2;
		const rootFile = isChild ? path.join(sessionsDir, segments[0], `${segments[1]}.jsonl`) : row.sessionFile;

		let fold = byRoot.get(rootFile);
		if (!fold) {
			fold = {
				file: rootFile,
				folder: extractFolderFromPath(rootFile),
				title: null,
				startedAt: row.startedAt,
				endedAt: row.endedAt,
				requests: 0,
				toolCalls: 0,
				subagents: 0,
				totalTokens: 0,
				costTotal: 0,
				unpricedRequests: 0,
				models: [],
				modelSet: new Set(),
			};
			byRoot.set(rootFile, fold);
		}
		fold.requests += row.requests;
		fold.toolCalls += row.toolCalls;
		if (isChild) fold.subagents++;
		if (row.startedAt < fold.startedAt) fold.startedAt = row.startedAt;
		if (row.endedAt > fold.endedAt) fold.endedAt = row.endedAt;
		fold.totalTokens += row.totalTokens ?? 0;
		fold.costTotal += row.costTotal ?? 0;
		fold.unpricedRequests += row.unpricedRequests ?? 0;
		if (row.models) {
			for (const model of row.models.split(",")) {
				if (model) fold.modelSet.add(model);
			}
		}
	}

	// Fold in on-disk roots the sync pass hasn't indexed yet, so the currently
	// running session shows up without a manual Sync.
	for (const root of await scanDiskRoots(LIST_FOLD_LIMIT)) {
		const existing = byRoot.get(root.file);
		if (existing) {
			// Live sessions keep writing after the last sync; sort by real recency.
			if (root.mtimeMs > existing.endedAt) existing.endedAt = root.mtimeMs;
			continue;
		}
		byRoot.set(root.file, {
			file: root.file,
			folder: extractFolderFromPath(root.file),
			title: null,
			startedAt: root.startedAt,
			endedAt: root.mtimeMs,
			requests: 0,
			toolCalls: 0,
			subagents: 0,
			totalTokens: 0,
			costTotal: 0,
			unpricedRequests: 0,
			models: [],
			modelSet: new Set(),
		});
	}

	const folds = [...byRoot.values()].sort((a, b) => b.endedAt - a.endedAt).slice(0, LIST_FOLD_LIMIT);
	await Promise.all(
		folds.map(async fold => {
			const metadata = await readSessionMetadata(fold.file);
			fold.title = metadata.title;
			fold.folder = metadata.cwd ?? extractFolderFromPath(fold.file);
			fold.models = [...fold.modelSet].sort();
		}),
	);

	let rows: SessionSummary[] = folds.map(({ modelSet: _modelSet, ...summary }) => summary);
	if (q?.trim()) {
		const needle = q.trim().toLowerCase();
		rows = rows.filter(
			row =>
				(row.title ?? "").toLowerCase().includes(needle) ||
				row.folder.toLowerCase().includes(needle) ||
				path.basename(row.file).toLowerCase().includes(needle),
		);
	}
	return rows.slice(0, limit);
}
