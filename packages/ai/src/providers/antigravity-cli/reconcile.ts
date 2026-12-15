/** Maps omp's per-step transcript onto one stateful agy turn. */
import { prompt, stableStringifyJson } from "@oh-my-pi/pi-utils";
import type { ContentBlock } from "@oh-my-pi/pi-utils/acp";
import { matchesShakenText } from "@oh-my-pi/pi-utils/shake-text";
import { PROVIDER_IMAGE_OMISSION_TEXT, parseProviderImageOmission } from "../../images/shared";
import type {
	AntigravityCliCheckpoint,
	DeveloperMessage,
	ImageContent,
	Message,
	ToolResultMessage,
	UserContentBlock,
	UserMessage,
} from "../../types";
import { flattenFallbackMediaBlocks } from "../vision-guard";
import type { McpContent, McpToolOutput } from "./mcp-bridge";
import currentRequestTemplate from "./current-request.md" with { type: "text" };
import lateToolResultTemplate from "./late-tool-result.md" with { type: "text" };
import resumeTurnTemplate from "./resume-turn.md" with { type: "text" };
import toolResultBlockTemplate from "./tool-result-block.md" with { type: "text" };
import toolResultReferenceTemplate from "./tool-result-reference.md" with { type: "text" };
import transcriptTemplate from "./transcript.md" with { type: "text" };

type LedgerPart = { type: "text"; text: string } | { type: "thinking" | "image" | "toolCall"; value: string };

// agy 1.5.30 truncates a submitted prompt at 192,000 bytes; 1.5.25 truncated replay at 152,227
// characters. Budget history in bytes and leave room for the outer system-context prefix and framing.
const REPLAY_TEXT_LIMIT = 150_000;
const PROMPT_BYTE_LIMIT = 190_000;

/** What the live conversation received for one transcript message. */
export interface LedgerEntry {
	digest: string;
	role: Message["role"];
	parts?: LedgerPart[];
	/** Agy's native turn identity also survives local elision of the message's content. */
	turnDigest?: string;
	/** Tool results may be pruned locally while agy keeps the original. */
	toolResult?: { id: string; name: string; isError: boolean };
}
/** The leading transcript represented by the live conversation, one entry per message. */
export interface Ledger {
	entries: LedgerEntry[];
	pendingToolCallId?: string;
}

/** New user-side input for agy. */
export type InputMessage = UserMessage | DeveloperMessage;

export type TurnPlan =
	| { kind: "resume"; toolResult?: ToolResultMessage; input: InputMessage[] }
	| {
			kind: "restore";
			conversationId: string;
			digest: string;
			checkpoint: AntigravityCliCheckpoint;
			replay: Message[];
	  }
	| { kind: "fresh"; replay: Message[] };

/** Reuse only a visible prefix the live conversation holds; otherwise fork a recorded turn end or reseed. */
export function planTurn(messages: readonly Message[], ledger: Ledger | undefined): TurnPlan {
	if (
		ledger &&
		messages.length > ledger.entries.length &&
		ledger.entries.every((entry, index) => holds(entry, messages[index]!))
	) {
		const tail = messages.slice(ledger.entries.length);
		const first = tail[0];
		const toolResult =
			ledger.pendingToolCallId !== undefined &&
			first?.role === "toolResult" &&
			first.toolCallId === ledger.pendingToolCallId
				? first
				: undefined;
		const input = toolResult ? tail.slice(1) : tail;
		if ((ledger.pendingToolCallId === undefined || toolResult) && input.every(isInputMessage)) {
			return { kind: "resume", toolResult, input };
		}
	}
	for (let index = messages.length - 1; index >= 0; index--) {
		const message = messages[index];
		if (message?.role !== "assistant") continue;
		const payload = message.providerPayload;
		if (payload?.type !== "antigravityCli" || !payload.checkpoint) continue;
		if (transcriptDigest(messages.slice(0, index + 1)) !== payload.digest) continue;
		return {
			kind: "restore",
			conversationId: payload.conversationId,
			digest: payload.digest,
			checkpoint: payload.checkpoint,
			replay: messages.slice(index + 1),
		};
	}
	return { kind: "fresh", replay: [...messages] };
}

/** Fingerprint model-visible ordered content, excluding timestamps, usage and presentation metadata. */
export function transcriptDigest(messages: readonly Message[]): string {
	const hash = new Bun.SHA256();
	for (const message of messages) {
		hash.update(stableStringifyJson(messageContent(message)));
		hash.update("\n");
	}
	return hash.digest("hex");
}

/** Record `messages` as the transcript the live conversation now holds. */
export function ledgerEntries(messages: readonly Message[]): LedgerEntry[] {
	return messages.map(message => ({
		digest: transcriptDigest([message]),
		role: message.role,
		parts:
			message.role !== "toolResult" || message.content.some(part => part.type === "image")
				? ledgerParts(message)
				: undefined,
		turnDigest:
			message.role === "assistant" && message.providerPayload?.type === "antigravityCli"
				? message.providerPayload.digest
				: undefined,
		toolResult:
			message.role === "toolResult"
				? { id: message.toolCallId, name: message.toolName, isError: message.isError }
				: undefined,
	}));
}

/** Local elisions keep the live conversation intact only when agy still holds the retained content. */
function holds(entry: LedgerEntry, message: Message): boolean {
	if (entry.role !== message.role) return false;
	if (message.role === "toolResult") {
		const result = entry.toolResult;
		if (!result || message.toolCallId !== result.id) return false;
		if (message.prunedAt !== undefined) return true;
		if (message.toolName !== result.name || message.isError !== result.isError) return false;
	}
	if (entry.digest === transcriptDigest([message])) return true;
	if (!entry.parts) return false;
	const parts = ledgerParts(message);
	const allowTextElision = message.role !== "toolResult";
	if (matchesParts(parts, entry.parts, { allowTextElision }) === 0) return true;
	if (!entry.parts.some(part => part.type === "image")) return false;

	const prior = imageOmissions(entry.parts);
	const current = imageOmissions(parts);
	const dropped = matchesParts(current.parts, prior.parts, { allowTextElision, allowImageOmission: true });
	if (dropped === undefined || dropped === 0) return false;
	if (current.omitted === "all") return !current.parts.some(part => part.type === "image");
	return typeof prior.omitted === "number" && current.omitted === prior.omitted + dropped;
}

/** One labelled history message in a replay checkpoint. */
interface ReplayHistoryEntry {
	tag: string;
	attrs: string;
	parts: ContentBlock[];
	/** Rendered compaction summary: keep its core text ahead of every other message. */
	summary?: boolean;
}

const REPLAY_ELISION_TOOL = "[tool output elided to fit the Antigravity CLI replay budget]";
const REPLAY_MARKER_RESERVE = 256;
const REPLAY_ELISION_THINKING = "[thinking elided to fit the Antigravity CLI replay budget]";
const REPLAY_TRUNCATION_SUFFIX = "\n… [truncated to fit the Antigravity CLI replay budget]";

function textBytes(blocks: readonly ContentBlock[]): number {
	let bytes = 0;
	for (const block of blocks) if (block.type === "text") bytes += Buffer.byteLength(block.text, "utf8") + 2;
	return bytes;
}

function entryBytes(entry: ReplayHistoryEntry): number {
	// Opening/closing tags are separate text blocks; account for their framing
	// exactly as the emitted replay does (textBytes adds +2 per text block).
	return (
		Buffer.byteLength(`<${entry.tag}${entry.attrs}>`, "utf8") +
		Buffer.byteLength(`</${entry.tag}>`, "utf8") +
		textBytes(entry.parts) +
		4
	);
}

function historyBytes(entries: readonly ReplayHistoryEntry[]): number {
	let bytes = 0;
	for (const entry of entries) bytes += entryBytes(entry);
	return bytes;
}

/** Content blocks for one history message, without its enclosing tag. */
function replayMessageParts(message: Message): ContentBlock[] {
	if (typeof message.content === "string") return [{ type: "text", text: message.content }];
	const parts: ContentBlock[] = [];
	for (const part of message.content) {
		switch (part.type) {
			case "text":
				parts.push({ type: "text", text: part.text });
				break;
			case "image":
				parts.push({ type: "image", data: part.data, mimeType: part.mimeType });
				break;
			case "thinking":
				parts.push({ type: "text", text: `<thinking>${part.thinking}</thinking>` });
				break;
			case "toolCall":
				parts.push({
					type: "text",
					text: `<tool_call id=${JSON.stringify(part.id)} name=${JSON.stringify(part.name)}>${stableStringifyJson(part.arguments)}</tool_call>`,
				});
				break;
		}
	}
	return parts;
}

/**
 * Shrink history until the text budget fits. Tool results and thinking go
 * first (oldest first), then oversized text is truncated, then the oldest
 * messages are dropped wholesale. The trailing input is never touched.
 */
function shrinkReplayHistory(entries: ReplayHistoryEntry[], budget: number): { dropped: number; elided: boolean } {
	let bytes = historyBytes(entries);
	let elided = false;
	if (bytes <= budget) return { dropped: 0, elided };

	// The rendered compaction summary is the compressed form of everything
	// before it. Keep its core text; archived retained prompts/frames are the
	// first thing to go when the replay budget is tight.
	for (const entry of entries) {
		if (bytes <= budget) break;
		if (!entry.summary) continue;
		const core = entry.parts.find((part): part is Extract<ContentBlock, { type: "text" }> => part.type === "text");
		if (entry.parts.length <= 1 && core !== undefined) continue;
		const before = entryBytes(entry);
		entry.parts = core === undefined ? [] : [core];
		bytes -= before - entryBytes(entry);
		elided = true;
	}

	// 1. Tool results: their bodies dominate a long coding transcript and the
	//    model rarely needs old command output verbatim.
	for (const entry of entries) {
		if (bytes <= budget) break;
		if (entry.summary || entry.tag !== "tool_result") continue;
		const before = entryBytes(entry);
		const keptImages = entry.parts.filter(
			(part): part is Extract<ContentBlock, { type: "image" }> => part.type === "image",
		);
		entry.parts = [{ type: "text", text: REPLAY_ELISION_TOOL }, ...keptImages];
		bytes -= before - entryBytes(entry);
		elided = true;
	}

	// 2. Reasoning text is history, not a required instruction.
	for (const entry of entries) {
		if (bytes <= budget) break;
		if (entry.summary) continue;
		for (let index = 0; index < entry.parts.length; index++) {
			const part = entry.parts[index];
			if (part?.type !== "text" || !part.text.startsWith("<thinking>")) continue;
			const before = entryBytes(entry);
			entry.parts[index] = { type: "text", text: REPLAY_ELISION_THINKING };
			bytes -= before - entryBytes(entry);
			elided = true;
			if (bytes <= budget) break;
		}
	}

	// 3. Old tool-call arguments and long text messages. The summary core is
	//    truncated only after every ordinary message has been trimmed.
	for (const summaryPass of [false, true]) {
		for (const limit of [16_384, 4_096, 1_024]) {
			for (const entry of entries) {
				if (bytes <= budget) break;
				if ((entry.summary === true) !== summaryPass) continue;
				for (let index = 0; index < entry.parts.length; index++) {
					const part = entry.parts[index];
					if (part?.type !== "text") continue;
					const partBytes = Buffer.byteLength(part.text, "utf8");
					if (partBytes <= limit) continue;
					const before = entryBytes(entry);
					const cut = Math.max(0, limit - Buffer.byteLength(REPLAY_TRUNCATION_SUFFIX, "utf8"));
					entry.parts[index] = { type: "text", text: `${part.text.slice(0, cut)}${REPLAY_TRUNCATION_SUFFIX}` };
					bytes -= before - entryBytes(entry);
					elided = true;
					if (bytes <= budget) break;
				}
			}
		}
	}

	// 4. Last resort: drop the oldest ordinary messages first; the summary is
	//    the final thing removed, because it is the only compressed context.
	let dropped = 0;
	for (const keepSummary of [true, false]) {
		while (bytes > budget) {
			const index = entries.findIndex(entry => (entry.summary === true) !== keepSummary);
			if (index < 0) break;
			const removed = entries.splice(index, 1)[0]!;
			bytes -= entryBytes(removed);
			dropped++;
			elided = true;
		}
	}
	return { dropped, elided };
}

/**
 * Replay earlier turns as labelled history, then send trailing input directly. A replay without
 * trailing input was rebuilt mid-turn (e.g. by compaction), so it asks agy to resume that turn.
 * Oversized history is elided/truncated inside the 150 KB budget instead of being rejected, so an
 * existing omp session keeps running without an agy-side restart; the trailing input is never cut.
 */
export interface ReplayPromptOptions {
	/** Bytes prepended to the replay blocks in the same prompt (the first-turn system context). */
	prefixBytes?: number;
}

export function replayPrompt(replay: readonly Message[], options?: ReplayPromptOptions): ContentBlock[] {
	let split = replay.length;
	while (split > 0 && isInputMessage(replay[split - 1]!)) split--;
	const blocks: ContentBlock[] = [];
	if (split > 0) {
		const header = prompt.render(transcriptTemplate, {});
		const footer = "</conversation-checkpoint>";
		const resume = split === replay.length ? prompt.render(resumeTurnTemplate, {}) : undefined;
		const trailing: ContentBlock[] = [];
		for (const message of replay.slice(split)) {
			if (isInputMessage(message)) trailing.push(...inputBlocks(message));
		}
		const currentRequest = trailing.length > 0 ? prompt.render(currentRequestTemplate, {}) : undefined;
		const fixedBytes =
			textBytes([
				{ type: "text", text: header },
				{ type: "text", text: footer },
			]) +
			(resume === undefined ? 0 : Buffer.byteLength(resume, "utf8") + 2) +
			(currentRequest === undefined ? 0 : Buffer.byteLength(currentRequest, "utf8") + 2) +
			(trailing.length === 0 ? 0 : Buffer.byteLength("<user></user>", "utf8")) +
			textBytes(trailing);
		const entries: ReplayHistoryEntry[] = replay.slice(0, split).map(message => ({
			tag: message.role === "toolResult" ? "tool_result" : message.role,
			attrs:
				message.role === "toolResult"
					? ` id=${JSON.stringify(message.toolCallId)} name=${JSON.stringify(message.toolName)} error=${message.isError}`
					: "",
			parts: replayMessageParts(message),
			...(message.role === "user" && message.compactionSummary === true ? { summary: true } : {}),
		}));
		const prefixBytes = options?.prefixBytes ?? 0;
		const limit = Math.min(REPLAY_TEXT_LIMIT, PROMPT_BYTE_LIMIT - prefixBytes);
		// Reserve room for the elision marker prepended after shrinking.
		const budget = limit - fixedBytes - REPLAY_MARKER_RESERVE;
		const shrink = budget > 0 ? shrinkReplayHistory(entries, budget) : { dropped: entries.length, elided: true };
		if (shrink.dropped > 0)
			entries.unshift({
				tag: "history",
				attrs: "",
				parts: [
					{
						type: "text",
						text: `[${shrink.dropped} earlier messages elided to fit the Antigravity CLI replay budget]`,
					},
				],
			});
		else if (shrink.elided)
			entries.unshift({
				tag: "history",
				attrs: "",
				parts: [
					{ type: "text", text: "[earlier history elided or truncated to fit the Antigravity CLI replay budget]" },
				],
			});
		const bytes = fixedBytes + historyBytes(entries);
		if (bytes > limit || bytes + prefixBytes > PROMPT_BYTE_LIMIT) {
			throw new Error(
				`Antigravity CLI conversation replay is ${bytes + prefixBytes} bytes (${bytes} replay + ${prefixBytes} prefix), above the ${limit}-byte limit even after eliding history; the prompt was not sent.`,
			);
		}
		blocks.push({ type: "text", text: header });
		for (const entry of entries) {
			blocks.push({ type: "text", text: `<${entry.tag}${entry.attrs}>` });
			blocks.push(...entry.parts);
			blocks.push({ type: "text", text: `</${entry.tag}>` });
		}
		blocks.push({ type: "text", text: footer });
		if (resume !== undefined) blocks.push({ type: "text", text: resume });
		if (currentRequest !== undefined) {
			blocks.push({ type: "text", text: currentRequest });
			blocks.push({ type: "text", text: "<user>" });
			blocks.push(...trailing);
			blocks.push({ type: "text", text: "</user>" });
		} else {
			blocks.push(...trailing);
		}
	} else {
		for (const message of replay) {
			if (isInputMessage(message)) blocks.push(...inputBlocks(message));
		}
	}
	return blocks;
}

/** Supply the actual delayed result only after agy's old prompt has confirmed cancellation. */
export function lateToolResultPrompt(result: ToolResultMessage): ContentBlock[] {
	return [
		{
			type: "text",
			text: prompt.render(lateToolResultTemplate, {
				toolName: result.toolName,
				toolCallId: result.toolCallId,
				isError: result.isError,
			}),
		},
		...contentBlocks(result.content),
		{ type: "text", text: "</tool_result>" },
	];
}

/**
 * Largest UTF-8 text payload a tool result sends inline in its MCP reply. agy offloads MCP results
 * over 10,240 bytes to a file; the margin covers its per-part framing.
 */
const MCP_INLINE_TEXT_BYTES = 8 * 1024;

/** How one tool result reaches agy: the MCP reply plus ACP prompt blocks sent ahead of it. */
export interface ToolResultDelivery {
	mcp: McpToolOutput;
	prompt: ContentBlock[];
}

/**
 * Split a tool result between its MCP reply and ACP prompt blocks. agy offloads MCP images and
 * oversized MCP text to files the tool-less bridge agent cannot open, so that content travels
 * as a `<tool_result>` prompt block and the MCP reply points at it.
 */
export function toolResultDelivery(result: ToolResultMessage): ToolResultDelivery {
	const texts: McpContent[] = [];
	const images: ImageContent[] = [];
	let textBytes = 0;
	for (const part of flattenFallbackMediaBlocks(result.content)) {
		if (part.type === "image") {
			images.push(part);
		} else {
			texts.push({ type: "text", text: part.text });
			textBytes += Buffer.byteLength(part.text, "utf8");
		}
	}
	const whole = textBytes > MCP_INLINE_TEXT_BYTES;
	if (!whole && images.length === 0) return { mcp: { content: texts, isError: result.isError }, prompt: [] };
	const attrs = { toolCallId: result.toolCallId, toolName: result.toolName, isError: result.isError };
	const reference: McpContent = {
		type: "text",
		text: prompt.render(toolResultReferenceTemplate, { ...attrs, whole }),
	};
	return {
		mcp: { content: whole ? [reference] : [...texts, reference], isError: result.isError },
		prompt: [
			{ type: "text", text: prompt.render(toolResultBlockTemplate, attrs) },
			...contentBlocks(whole ? result.content : images),
			{ type: "text", text: "</tool_result>" },
		],
	};
}

/** ACP input preserves text/image ordering and the complete image bytes. */
export function inputBlocks(message: InputMessage): ContentBlock[] {
	return contentBlocks(message.content);
}

/** Whether a transcript message can be sent directly as ACP user input. */
export function isInputMessage(message: Message): message is InputMessage {
	return message.role === "user" || message.role === "developer";
}

function contentBlocks(content: string | readonly UserContentBlock[]): ContentBlock[] {
	if (typeof content === "string") return [{ type: "text", text: content }];
	return flattenFallbackMediaBlocks(content).map(part =>
		part.type === "text"
			? { type: "text", text: part.text }
			: { type: "image", data: part.data, mimeType: part.mimeType },
	);
}

function messageContent(message: Message): unknown {
	const content =
		typeof message.content === "string"
			? [{ type: "text", text: message.content }]
			: message.content.flatMap((part): unknown[] => {
					switch (part.type) {
						case "text":
							return [{ type: part.type, text: part.text }];
						case "image":
							return [{ type: part.type, data: part.data, mimeType: part.mimeType }];
						case "thinking":
							return [{ type: part.type, thinking: part.thinking }];
						case "toolCall":
							return [{ type: part.type, id: part.id, name: part.name, arguments: part.arguments }];
						// Opaque blocks from other providers are not sent to agy.
						default:
							return [];
					}
				});
	return message.role === "toolResult"
		? {
				role: message.role,
				toolCallId: message.toolCallId,
				toolName: message.toolName,
				isError: message.isError,
				content,
			}
		: { role: message.role, content };
}

function ledgerParts(message: Message): LedgerPart[] {
	if (typeof message.content === "string") return [{ type: "text", text: message.content }];
	const parts: LedgerPart[] = [];
	for (const part of message.content) {
		switch (part.type) {
			case "text":
				parts.push({ type: "text", text: part.text });
				break;
			case "thinking":
				parts.push({ type: "thinking", value: part.thinking });
				break;
			case "image":
				parts.push({
					type: "image",
					value: new Bun.SHA256().update(part.mimeType).update("\n").update(part.data).digest("hex"),
				});
				break;
			case "toolCall":
				parts.push({
					type: "toolCall",
					value: stableStringifyJson({ id: part.id, name: part.name, arguments: part.arguments }),
				});
				break;
		}
	}
	return parts;
}

function imageOmissions(parts: LedgerPart[]): { parts: LedgerPart[]; omitted: number | "all" } {
	let start = 0;
	let end = parts.length;
	const last = parts[end - 1];
	if (
		last?.type === "text" &&
		last.text === PROVIDER_IMAGE_OMISSION_TEXT &&
		!parts.some(part => part.type === "image")
	) {
		return { parts: parts.slice(0, -1), omitted: "all" };
	}
	let omitted = 0;
	while (end > start) {
		const tail = parts[end - 1]!;
		const count = tail.type === "text" ? parseProviderImageOmission(tail.text) : undefined;
		if (count === undefined) break;
		omitted += count;
		end--;
	}
	while (start < end) {
		const head = parts[start]!;
		const count = head.type === "text" ? parseProviderImageOmission(head.text) : undefined;
		if (count === undefined) break;
		omitted += count;
		start++;
	}
	return { parts: start === 0 && end === parts.length ? parts : parts.slice(start, end), omitted };
}

/** Match retained parts in order; an image may disappear only when accompanied by a clamp marker. */
function matchesParts(
	candidate: readonly LedgerPart[],
	original: readonly LedgerPart[],
	{ allowTextElision, allowImageOmission }: { allowTextElision: boolean; allowImageOmission?: boolean },
): number | undefined {
	const dropThinking = !candidate.some(part => part.type === "thinking");
	let cursor = 0;
	let dropped = 0;
	for (const prior of original) {
		const current = candidate[cursor];
		if (prior.type === "text") {
			if (current?.type !== "text") return undefined;
			if (current.text !== prior.text && (!allowTextElision || !matchesShakenText(prior.text, current.text))) {
				return undefined;
			}
		} else if (current?.type !== prior.type || current.value !== prior.value) {
			if (prior.type === "thinking" && dropThinking) continue;
			if (prior.type !== "image" || !allowImageOmission) return undefined;
			dropped++;
			continue;
		}
		cursor++;
	}
	return cursor === candidate.length ? dropped : undefined;
}
