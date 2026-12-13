/**
 * Provider metadata channel, local side.
 *
 * The edge exposes `GET <baseUrl>/v1/provider-events` as an mTLS-authenticated
 * SSE stream that carries request *metadata* only (provider/model ids,
 * account identity, server timings, status and usage). Prompt, response,
 * context, tool payloads and credentials never belong in an event; the
 * validator rejects such fields instead of stripping them.
 *
 * Two pieces live here:
 *
 * - {@link startProviderEventStream} subscribes to the relay stream with the
 *   edge model token and the remote's CA/client certificate/pin files. It
 *   reconnects with bounded exponential backoff and never logs the token or an
 *   event body.
 * - {@link ProviderEventStore} merges the `request.start`/`request.end`
 *   events for one `clientRequestId` into a single local sidecar file under
 *   `<agent dir>/provider-events/`; validated `usage.snapshot` events are
 *   stored under `provider-events/usage/`. Files are local-only (mode 600,
 *   atomic temp+rename, 7-day retention, 64 KiB cap) and are never written
 *   to the session JSONL.
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { buildCertPinCheck, readPinFileSync } from "./cert-pin";
import type { RemoteTlsConfig } from "./config";

/** Stream path appended to the remote's external base URL. */
export const PROVIDER_EVENTS_PATH = "/v1/provider-events";
/** Sidecar file mode (owner read/write only). */
export const PROVIDER_EVENT_FILE_MODE = 0o600;
/** Sidecar directory mode (owner only). */
export const PROVIDER_EVENT_DIR_MODE = 0o700;
/** Hard cap for one local sidecar file. */
export const PROVIDER_EVENT_MAX_BYTES = 64 * 1024;
/** Sidecar retention: older files are removed on startup. */
export const PROVIDER_EVENT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
/** Upper bound for one SSE `data:` frame; metadata events are tiny. */
export const PROVIDER_EVENT_MAX_FRAME_BYTES = 128 * 1024;

// ---------------------------------------------------------------------------
// Event schema (v1)
// ---------------------------------------------------------------------------

export interface ProviderMetadataAccount {
	email?: string;
	accountId?: string;
	orgId?: string;
	credentialId?: number;
}

export interface ProviderMetadataUsage {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
	totalTokens: number;
	costUsd?: number;
}

export interface ProviderUsageLimitWindow {
	id: string;
	label: string;
	resetsAt?: number;
}

export type ProviderUsageLimitStatus = "ok" | "warning" | "exhausted" | "unknown";

export interface ProviderUsageLimit {
	id: string;
	label: string;
	window?: ProviderUsageLimitWindow;
	usedFraction?: number;
	status?: ProviderUsageLimitStatus;
}

export interface ProviderUsageSnapshotV1 {
	v: 1;
	event: "usage.snapshot";
	provider: string;
	fetchedAt: number;
	account: ProviderMetadataAccount;
	limits: ProviderUsageLimit[];
}

export interface ProviderMetadataEventV1 {
	v: 1;
	event: "request.start" | "request.end";
	eventId: string;
	clientRequestId: string;
	relayRequestId: string;
	provider: string;
	model: string;
	clientId?: string;
	account?: ProviderMetadataAccount;
	startedAt?: number;
	endedAt?: number;
	ttftMs?: number;
	durationMs?: number;
	status?: number;
	stopReason?: string;
	errorClass?: string;
	errorCode?: string;
	providerRequestId?: string;
	usage?: ProviderMetadataUsage;
	requestBytes?: number;
	responseBytes?: number;
}

/** Thrown for an event that violates the v1 metadata contract. */
export class ProviderEventValidationError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ProviderEventValidationError";
	}
}

const REQUEST_EVENTS = new Set(["request.start", "request.end"]);

const TOP_LEVEL_FIELDS = new Set([
	"v",
	"event",
	"eventId",
	"clientRequestId",
	"relayRequestId",
	"provider",
	"model",
	"clientId",
	"account",
	"startedAt",
	"endedAt",
	"ttftMs",
	"durationMs",
	"status",
	"stopReason",
	"errorClass",
	"errorCode",
	"providerRequestId",
	"usage",
	"requestBytes",
	"responseBytes",
]);

const ACCOUNT_FIELDS = new Set(["email", "accountId", "orgId", "credentialId"]);

const USAGE_FIELDS = new Set(["input", "output", "cacheRead", "cacheWrite", "totalTokens", "costUsd"]);

const USAGE_SNAPSHOT_FIELDS = new Set(["v", "event", "provider", "fetchedAt", "account", "limits"]);

const USAGE_LIMIT_FIELDS = new Set(["id", "label", "window", "usedFraction", "status"]);

const USAGE_WINDOW_FIELDS = new Set(["id", "label", "resetsAt"]);

const USAGE_LIMIT_STATUSES = new Set(["ok", "warning", "exhausted", "unknown"]);

/** Maximum length of a free-form metadata string; longer events are rejected. */
const MAX_FIELD_TEXT = 1024;
/** Maximum length of the identifier strings (also keeps sidecar names sane). */
const MAX_IDENTIFIER_TEXT = 512;
/** Maximum `clientRequestId` length; it becomes part of a file name. */
const MAX_CLIENT_REQUEST_ID = 128;

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Forbidden field detector. Names are normalized to lowercase letters/digits
 * so `toolArgs`, `tool_args`, `toolResult`, `tool_result`, `Authorization`,
 * `refreshToken`, `refresh_token` and any `DPoP*` spelling are all caught.
 * `responseBytes`/`requestBytes` are explicitly not `response`.
 */
export function isForbiddenProviderEventField(name: string): boolean {
	const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
	if (
		normalized === "prompt" ||
		normalized === "response" ||
		normalized === "content" ||
		normalized === "messages" ||
		normalized === "toolargs" ||
		normalized === "toolresult" ||
		normalized === "authorization"
	) {
		return true;
	}
	return normalized.startsWith("refresh") || normalized.startsWith("dpop");
}

/** Usage snapshots additionally never carry a request/response body. */
function isForbiddenUsageSnapshotField(name: string): boolean {
	const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
	return normalized === "body" || isForbiddenProviderEventField(name);
}

function assertNoForbiddenFields(
	value: unknown,
	isForbidden: (name: string) => boolean = isForbiddenProviderEventField,
	depth = 0,
): void {
	if (depth > 8) return;
	if (Array.isArray(value)) {
		for (const item of value) assertNoForbiddenFields(item, isForbidden, depth + 1);
		return;
	}
	if (!isRecord(value)) return;
	for (const [key, item] of Object.entries(value)) {
		if (isForbidden(key)) {
			// Never echo the field value (or an attacker-controlled key) here.
			throw new ProviderEventValidationError("provider event contains a forbidden field");
		}
		assertNoForbiddenFields(item, isForbidden, depth + 1);
	}
}

function assertOnlyFields(record: Record<string, unknown>, allowed: Set<string>): void {
	for (const key of Object.keys(record)) {
		if (!allowed.has(key)) {
			throw new ProviderEventValidationError("provider event has an unsupported field");
		}
	}
}

function requireString(record: Record<string, unknown>, key: string, maxLength: number): string {
	const value = record[key];
	if (typeof value !== "string" || value.trim().length === 0) {
		throw new ProviderEventValidationError("provider event is missing a required string field");
	}
	if (value.length > maxLength) {
		throw new ProviderEventValidationError("provider event field is too long");
	}
	return value;
}

function optionalString(record: Record<string, unknown>, key: string, maxLength = MAX_FIELD_TEXT): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.length > maxLength) {
		throw new ProviderEventValidationError("provider event has an invalid string field");
	}
	return value;
}

/** Finite, non-negative number helper for timings, sizes and usage counters. */
function optionalCount(record: Record<string, unknown>, key: string): number | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
		throw new ProviderEventValidationError("provider event has an invalid numeric field");
	}
	return value;
}

function requireCount(record: Record<string, unknown>, key: string): number {
	const value = optionalCount(record, key);
	if (value === undefined) {
		throw new ProviderEventValidationError("provider event is missing a required numeric field");
	}
	return value;
}

function optionalStatus(record: Record<string, unknown>): number | undefined {
	const value = record.status;
	if (value === undefined) return undefined;
	if (typeof value !== "number" || !Number.isFinite(value)) {
		throw new ProviderEventValidationError("provider event has an invalid status field");
	}
	return value;
}

function validateAccount(raw: unknown): ProviderMetadataAccount {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event account is not an object");
	}
	assertNoForbiddenFields(raw);
	assertOnlyFields(raw, ACCOUNT_FIELDS);
	const account: ProviderMetadataAccount = {};
	const email = optionalString(raw, "email", MAX_FIELD_TEXT);
	if (email !== undefined) account.email = email;
	const accountId = optionalString(raw, "accountId", MAX_IDENTIFIER_TEXT);
	if (accountId !== undefined) account.accountId = accountId;
	const orgId = optionalString(raw, "orgId", MAX_IDENTIFIER_TEXT);
	if (orgId !== undefined) account.orgId = orgId;
	const credentialId = raw.credentialId;
	if (credentialId !== undefined) {
		if (typeof credentialId !== "number" || !Number.isInteger(credentialId)) {
			throw new ProviderEventValidationError("provider event has an invalid account field");
		}
		account.credentialId = credentialId;
	}
	return account;
}

function validateUsage(raw: unknown): ProviderMetadataUsage {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event usage is not an object");
	}
	assertNoForbiddenFields(raw);
	assertOnlyFields(raw, USAGE_FIELDS);
	const usage: ProviderMetadataUsage = {
		input: requireCount(raw, "input"),
		output: requireCount(raw, "output"),
		cacheRead: requireCount(raw, "cacheRead"),
		cacheWrite: requireCount(raw, "cacheWrite"),
		totalTokens: requireCount(raw, "totalTokens"),
	};
	const costUsd = optionalCount(raw, "costUsd");
	if (costUsd !== undefined) usage.costUsd = costUsd;
	return usage;
}

function validateUsageLimitWindow(raw: unknown): ProviderUsageLimitWindow {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event usage window is not an object");
	}
	assertNoForbiddenFields(raw, isForbiddenUsageSnapshotField);
	assertOnlyFields(raw, USAGE_WINDOW_FIELDS);
	const window: ProviderUsageLimitWindow = {
		id: requireString(raw, "id", MAX_IDENTIFIER_TEXT),
		label: requireString(raw, "label", MAX_FIELD_TEXT),
	};
	const resetsAt = optionalCount(raw, "resetsAt");
	if (resetsAt !== undefined) window.resetsAt = resetsAt;
	return window;
}

function validateUsageLimit(raw: unknown): ProviderUsageLimit {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event usage limit is not an object");
	}
	assertNoForbiddenFields(raw, isForbiddenUsageSnapshotField);
	assertOnlyFields(raw, USAGE_LIMIT_FIELDS);
	if (raw.status !== undefined && (typeof raw.status !== "string" || !USAGE_LIMIT_STATUSES.has(raw.status))) {
		throw new ProviderEventValidationError("provider event usage limit status is not supported");
	}
	const limit: ProviderUsageLimit = {
		id: requireString(raw, "id", MAX_IDENTIFIER_TEXT),
		label: requireString(raw, "label", MAX_FIELD_TEXT),
	};
	if (raw.window !== undefined) limit.window = validateUsageLimitWindow(raw.window);
	const usedFraction = optionalCount(raw, "usedFraction");
	if (usedFraction !== undefined) limit.usedFraction = usedFraction;
	if (raw.status !== undefined) limit.status = raw.status as ProviderUsageLimitStatus;
	return limit;
}

/**
 * Validate one decoded `usage.snapshot`. Account identity and window labels
 * are metadata only: unknown fields, forbidden content fields, wrong types
 * and negative fractions/timestamps are rejected. Error messages name the
 * schema category only and never echo a field name or value.
 */
export function validateProviderUsageSnapshot(raw: unknown): ProviderUsageSnapshotV1 {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event is not an object");
	}
	assertNoForbiddenFields(raw, isForbiddenUsageSnapshotField);
	assertOnlyFields(raw, USAGE_SNAPSHOT_FIELDS);
	if (raw.v !== 1) {
		throw new ProviderEventValidationError("provider event version is not 1");
	}
	if (raw.event !== "usage.snapshot") {
		throw new ProviderEventValidationError("provider event type is not supported");
	}
	if (!Array.isArray(raw.limits)) {
		throw new ProviderEventValidationError("provider event usage limits is not an array");
	}
	if (raw.account === undefined) {
		throw new ProviderEventValidationError("provider event is missing a required object field");
	}
	return {
		v: 1,
		event: "usage.snapshot",
		provider: requireString(raw, "provider", MAX_IDENTIFIER_TEXT),
		fetchedAt: requireCount(raw, "fetchedAt"),
		account: validateAccount(raw.account),
		limits: raw.limits.map(item => validateUsageLimit(item)),
	};
}

/**
 * Validate one decoded event against the v1 metadata contract. The error
 * messages name the schema category only; raw field names/values (which could
 * carry content or credentials) are never echoed.
 */
export function validateProviderMetadataEvent(raw: unknown): ProviderMetadataEventV1 {
	if (!isRecord(raw)) {
		throw new ProviderEventValidationError("provider event is not an object");
	}
	assertNoForbiddenFields(raw);
	assertOnlyFields(raw, TOP_LEVEL_FIELDS);
	if (raw.v !== 1) {
		throw new ProviderEventValidationError("provider event version is not 1");
	}
	if (typeof raw.event !== "string" || !REQUEST_EVENTS.has(raw.event)) {
		throw new ProviderEventValidationError("provider event type is not supported");
	}
	const event: ProviderMetadataEventV1 = {
		v: 1,
		event: raw.event as ProviderMetadataEventV1["event"],
		eventId: requireString(raw, "eventId", MAX_IDENTIFIER_TEXT),
		clientRequestId: requireString(raw, "clientRequestId", MAX_CLIENT_REQUEST_ID),
		relayRequestId: requireString(raw, "relayRequestId", MAX_IDENTIFIER_TEXT),
		provider: requireString(raw, "provider", MAX_IDENTIFIER_TEXT),
		model: requireString(raw, "model", MAX_IDENTIFIER_TEXT),
	};
	const clientId = optionalString(raw, "clientId", MAX_IDENTIFIER_TEXT);
	if (clientId !== undefined) event.clientId = clientId;
	if (raw.account !== undefined) event.account = validateAccount(raw.account);
	const startedAt = optionalCount(raw, "startedAt");
	if (startedAt !== undefined) event.startedAt = startedAt;
	const endedAt = optionalCount(raw, "endedAt");
	if (endedAt !== undefined) event.endedAt = endedAt;
	const ttftMs = optionalCount(raw, "ttftMs");
	if (ttftMs !== undefined) event.ttftMs = ttftMs;
	const durationMs = optionalCount(raw, "durationMs");
	if (durationMs !== undefined) event.durationMs = durationMs;
	const status = optionalStatus(raw);
	if (status !== undefined) event.status = status;
	const stopReason = optionalString(raw, "stopReason");
	if (stopReason !== undefined) event.stopReason = stopReason;
	const errorClass = optionalString(raw, "errorClass");
	if (errorClass !== undefined) event.errorClass = errorClass;
	const errorCode = optionalString(raw, "errorCode");
	if (errorCode !== undefined) event.errorCode = errorCode;
	const providerRequestId = optionalString(raw, "providerRequestId", MAX_IDENTIFIER_TEXT);
	if (providerRequestId !== undefined) event.providerRequestId = providerRequestId;
	if (raw.usage !== undefined) event.usage = validateUsage(raw.usage);
	const requestBytes = optionalCount(raw, "requestBytes");
	if (requestBytes !== undefined) event.requestBytes = requestBytes;
	const responseBytes = optionalCount(raw, "responseBytes");
	if (responseBytes !== undefined) event.responseBytes = responseBytes;
	return event;
}

/**
 * Merge a later event into the sidecar record for the same request. Account
 * and usage fields are retained from either half; all other fields take the
 * latest value (so `endedAt`/`status` from `request.end` are kept alongside
 * `startedAt` from `request.start`).
 */
export function mergeProviderEvents(
	existing: ProviderMetadataEventV1 | undefined,
	incoming: ProviderMetadataEventV1,
): ProviderMetadataEventV1 {
	if (existing === undefined || existing.clientRequestId !== incoming.clientRequestId) {
		return { ...incoming };
	}
	const merged: ProviderMetadataEventV1 = { ...existing, ...incoming };
	if (existing.account !== undefined || incoming.account !== undefined) {
		merged.account = { ...(existing.account ?? {}), ...(incoming.account ?? {}) };
	}
	if (existing.usage !== undefined || incoming.usage !== undefined) {
		merged.usage = { ...(existing.usage ?? {}), ...(incoming.usage ?? {}) } as ProviderMetadataUsage;
	}
	return merged;
}

// ---------------------------------------------------------------------------
// Local sidecar
// ---------------------------------------------------------------------------

/** Thrown when the sidecar cannot accept an event. Messages are body-free. */
export class ProviderEventStoreError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ProviderEventStoreError";
	}
}

export interface ProviderEventStoreOptions {
	/** Environment used for the default path (`PI_CODING_AGENT_DIR`, `HOME`). */
	env?: Record<string, string | undefined>;
	/** Explicit sidecar directory (tests/embedders). */
	dir?: string;
	/** Per-file cap; defaults to {@link PROVIDER_EVENT_MAX_BYTES}. */
	maxBytes?: number;
	/** Retention window; defaults to {@link PROVIDER_EVENT_RETENTION_MS}. */
	retentionMs?: number;
	/** Clock seam; defaults to `Date.now`. */
	now?: () => number;
}

function homeFromEnv(env: Record<string, string | undefined>): string {
	const home = env.HOME?.trim();
	return home && home.length > 0 ? home : os.homedir();
}

/**
 * `${PI_CODING_AGENT_DIR ?? ~/.omp/agent}/provider-events`. A relative agent
 * dir is resolved against the home directory.
 */
export function providerEventsDir(env: Record<string, string | undefined> = process.env): string {
	const home = homeFromEnv(env);
	const agentDir = env.PI_CODING_AGENT_DIR?.trim();
	if (!agentDir) return path.join(home, ".omp", "agent", "provider-events");
	let expanded = agentDir;
	if (expanded === "~") expanded = home;
	else if (expanded.startsWith("~/")) expanded = path.join(home, expanded.slice(2));
	const absolute = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(home, expanded);
	return path.join(absolute, "provider-events");
}

/**
 * File stem for one `clientRequestId`. Normal ids (UUIDs, tool-request ids)
 * map to their percent-encoded form; pathological ids that would exceed the
 * filesystem name limit (or be `.`/`..`) map to a digest instead.
 */
export function providerEventFileName(clientRequestId: string): string {
	const encoded = encodeURIComponent(clientRequestId);
	if (encoded !== "." && encoded !== ".." && encoded.length <= 200) return `${encoded}.json`;
	return `sha256-${createHash("sha256").update(clientRequestId).digest("hex")}.json`;
}

/**
 * Deterministic file name for one usage snapshot. The digest covers the
 * identity that defines a fetch (provider, fetch time, account and window
 * ids), so duplicate deliveries from several OMP processes/deployments
 * replace the same file instead of accumulating.
 */
export function providerUsageFileName(event: ProviderUsageSnapshotV1): string {
	const identity = JSON.stringify([
		event.provider,
		event.fetchedAt,
		event.account.accountId ?? null,
		event.account.email ?? null,
		event.limits.map(limit => limit.id),
	]);
	return `usage-${createHash("sha256").update(identity).digest("hex")}.json`;
}

/**
 * One local sidecar directory. Request writes are serialized and atomic so a
 * reader (the `/trace` integration) never sees a partial file and two halves
 * of the same request cannot lose each other's fields. Usage snapshots are
 * content-addressed under `usage/` and also replaced atomically.
 */
export class ProviderEventStore {
	readonly #dir: string;
	readonly #maxBytes: number;
	readonly #retentionMs: number;
	readonly #now: () => number;
	#started: Promise<void> | undefined;
	#chain: Promise<void> = Promise.resolve();
	#usageChain: Promise<void> = Promise.resolve();

	constructor(options: ProviderEventStoreOptions = {}) {
		this.#dir = options.dir ?? providerEventsDir(options.env ?? process.env);
		this.#maxBytes = options.maxBytes ?? PROVIDER_EVENT_MAX_BYTES;
		this.#retentionMs = options.retentionMs ?? PROVIDER_EVENT_RETENTION_MS;
		this.#now = options.now ?? (() => Date.now());
	}

	get dir(): string {
		return this.#dir;
	}

	/** `<sidecar dir>/usage`; stats reads usage snapshots from here. */
	get usageDir(): string {
		return path.join(this.#dir, "usage");
	}

	/** Create the directory and apply retention; idempotent. */
	start(): Promise<void> {
		if (this.#started === undefined) {
			this.#started = this.#initialize().catch((error: unknown) => {
				// Allow a later event to retry after a transient filesystem error.
				this.#started = undefined;
				throw error;
			});
		}
		return this.#started;
	}

	/** Validate, merge and atomically write one event. Never logs the body. */
	write(event: ProviderMetadataEventV1): Promise<void> {
		const run = this.#chain.then(
			() => this.#writeNow(event),
			() => this.#writeNow(event),
		);
		this.#chain = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	/** Validate and atomically persist one usage snapshot under `usage/`. */
	writeUsage(event: ProviderUsageSnapshotV1): Promise<void> {
		const run = this.#usageChain.then(
			() => this.#writeUsageNow(event),
			() => this.#writeUsageNow(event),
		);
		this.#usageChain = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	async #initialize(): Promise<void> {
		await fs.mkdir(this.#dir, { recursive: true, mode: PROVIDER_EVENT_DIR_MODE });
		try {
			await fs.chmod(this.#dir, PROVIDER_EVENT_DIR_MODE);
		} catch {
			// Best-effort: a pre-existing directory may be owned by another user.
		}
		await this.#cleanDir(this.#dir);
		await this.#initializeUsageDir();
	}

	/**
	 * Usage snapshots are advisory. A broken usage directory must never keep
	 * request sidecars from starting; the first write retries and reports its
	 * own failure to the caller.
	 */
	async #initializeUsageDir(): Promise<void> {
		const dir = this.usageDir;
		try {
			await fs.mkdir(dir, { recursive: true, mode: PROVIDER_EVENT_DIR_MODE });
			try {
				await fs.chmod(dir, PROVIDER_EVENT_DIR_MODE);
			} catch {
				// Best-effort, same as the sidecar directory.
			}
			await this.#cleanDir(dir);
		} catch {
			// Advisory only.
		}
	}

	async #cleanDir(dir: string): Promise<void> {
		const cutoff = this.#now() - this.#retentionMs;
		let entries: import("node:fs").Dirent[];
		try {
			entries = await fs.readdir(dir, { withFileTypes: true });
		} catch {
			return;
		}
		for (const entry of entries) {
			if (!entry.isFile()) continue;
			if (!entry.name.endsWith(".json") && !entry.name.endsWith(".tmp")) continue;
			const file = path.join(dir, entry.name);
			try {
				const stat = await fs.stat(file);
				if (stat.mtimeMs < cutoff) await fs.unlink(file);
			} catch {
				// Raced with a writer or already gone.
			}
		}
	}

	async #readExisting(file: string, clientRequestId: string): Promise<ProviderMetadataEventV1 | undefined> {
		let text: string;
		try {
			text = await fs.readFile(file, "utf8");
		} catch {
			return undefined;
		}
		if (Buffer.byteLength(text, "utf8") > this.#maxBytes) return undefined;
		try {
			const candidate = validateProviderMetadataEvent(JSON.parse(text));
			return candidate.clientRequestId === clientRequestId ? candidate : undefined;
		} catch {
			// A corrupt/tampered sidecar is replaced by a clean merged event.
			return undefined;
		}
	}

	async #writeNow(event: ProviderMetadataEventV1): Promise<void> {
		// Defense in depth: callers normally pass an already-validated event,
		// but the sidecar must never persist a forbidden field.
		const incoming = validateProviderMetadataEvent(event);
		await this.start();
		const name = providerEventFileName(incoming.clientRequestId);
		const file = path.join(this.#dir, name);
		const existing = await this.#readExisting(file, incoming.clientRequestId);
		const merged = mergeProviderEvents(existing, incoming);
		const text = `${JSON.stringify(merged)}\n`;
		if (Buffer.byteLength(text, "utf8") > this.#maxBytes) {
			throw new ProviderEventStoreError("provider event sidecar would exceed the size cap");
		}
		const temp = path.join(this.#dir, `.${name}.${process.pid.toString(36)}.${randomBytes(6).toString("hex")}.tmp`);
		try {
			const handle = await fs.open(temp, "wx", PROVIDER_EVENT_FILE_MODE);
			try {
				await handle.writeFile(text, { encoding: "utf8" });
				try {
					await handle.chmod(PROVIDER_EVENT_FILE_MODE);
				} catch {
					// Created with 0600; chmod is a belt-and-braces normalization.
				}
			} finally {
				await handle.close();
			}
			await fs.rename(temp, file);
		} catch (error) {
			await fs.unlink(temp).catch(() => {});
			throw error;
		}
	}

	/**
	 * Rewrite legacy request sidecars whose `provider` is a bare upstream id
	 * (`antigravity-cli`) to the composite relay label
	 * (`host-uk/antigravity-cli`). Request sidecars only ever come from a
	 * relay, so with a single configured remote every bare provider is
	 * unambiguous. Files are derived metadata (7-day retention); this keeps
	 * `/trace` attribution correct for requests recorded before the label
	 * change. Usage snapshots are untouched: their legacy bare rows are hidden
	 * by stats once composite rows exist.
	 */
	async qualifyBareProviders(remoteProvider: string): Promise<void> {
		const prefix = `${remoteProvider}/`;
		if (prefix === "/") return;
		let entries: import("node:fs").Dirent[];
		try {
			entries = await fs.readdir(this.#dir, { withFileTypes: true });
		} catch {
			return;
		}
		for (const entry of entries) {
			if (!entry.isFile() || !entry.name.endsWith(".json") || entry.name.includes(".tmp")) continue;
			const file = path.join(this.#dir, entry.name);
			let text: string;
			try {
				text = await fs.readFile(file, "utf8");
			} catch {
				continue;
			}
			if (Buffer.byteLength(text, "utf8") > this.#maxBytes) continue;
			let raw: unknown;
			try {
				raw = JSON.parse(text);
			} catch {
				continue;
			}
			if (!isRecord(raw) || typeof raw.provider !== "string") continue;
			const provider = raw.provider;
			if (provider.length === 0 || provider.includes("/")) continue;
			const next = { ...raw, provider: `${prefix}${provider}` };
			await this.#replaceFile(file, `${JSON.stringify(next)}\n`);
		}
	}

	async #replaceFile(file: string, text: string): Promise<void> {
		const name = path.basename(file);
		const temp = path.join(this.#dir, `.${name}.${process.pid.toString(36)}.${randomBytes(6).toString("hex")}.tmp`);
		try {
			const handle = await fs.open(temp, "wx", PROVIDER_EVENT_FILE_MODE);
			try {
				await handle.writeFile(text, { encoding: "utf8" });
				try {
					await handle.chmod(PROVIDER_EVENT_FILE_MODE);
				} catch {
					// Created 0600; normalize best-effort like every writer.
				}
			} finally {
				await handle.close();
			}
			await fs.rename(temp, file);
		} catch {
			await fs.unlink(temp).catch(() => {});
		}
	}

	async #writeUsageNow(event: ProviderUsageSnapshotV1): Promise<void> {
		// Defense in depth: the subscriber already validated this snapshot,
		// but the store must never persist forbidden content either.
		const incoming = validateProviderUsageSnapshot(event);
		const text = `${JSON.stringify(incoming)}\n`;
		if (Buffer.byteLength(text, "utf8") > this.#maxBytes) {
			throw new ProviderEventStoreError("provider usage snapshot would exceed the size cap");
		}
		const dir = this.usageDir;
		await fs.mkdir(dir, { recursive: true, mode: PROVIDER_EVENT_DIR_MODE });
		try {
			await fs.chmod(dir, PROVIDER_EVENT_DIR_MODE);
		} catch {
			// Best-effort normalization.
		}
		const name = providerUsageFileName(incoming);
		const file = path.join(dir, name);
		const temp = path.join(dir, `.${name}.${process.pid.toString(36)}.${randomBytes(6).toString("hex")}.tmp`);
		try {
			const handle = await fs.open(temp, "wx", PROVIDER_EVENT_FILE_MODE);
			try {
				await handle.writeFile(text, { encoding: "utf8" });
				try {
					await handle.chmod(PROVIDER_EVENT_FILE_MODE);
				} catch {
					// Created with 0600; chmod is a belt-and-braces normalization.
				}
			} finally {
				await handle.close();
			}
			await fs.rename(temp, file);
		} catch (error) {
			await fs.unlink(temp).catch(() => {});
			throw error;
		}
	}
}

// ---------------------------------------------------------------------------
// SSE subscriber
// ---------------------------------------------------------------------------

export interface ProviderEventStreamError {
	/** Coarse reason, e.g. `HTTP 502` or `connection failed`; never a body. */
	message: string;
	/** HTTP status when the failure was a non-2xx response. */
	status?: number;
	retryable: boolean;
}

export interface ProviderEventStreamStatus {
	state: "connecting" | "open" | "retrying" | "stopped";
	/** Successfully opened streams so far. */
	connections: number;
	lastError?: string;
	lastStatus?: number;
}

export interface ProviderEventStreamOptions {
	/** External remote base URL; `/v1/provider-events` is appended. */
	remote: string;
	/** Edge model token; used only in the Authorization header. */
	token: string;
	/** CA/client certificate/pin files for the mTLS hop. */
	tls?: RemoteTlsConfig;
	/** Stop the subscriber (runtime shutdown, remote removal). */
	signal?: AbortSignal;
	onEvent(event: ProviderMetadataEventV1): void;
	/** Validated usage snapshots; absent means they are dropped silently. */
	onUsageSnapshot?(event: ProviderUsageSnapshotV1): void;
	onError?(error: ProviderEventStreamError): void;
	/** Test seam; defaults to Bun's global fetch. */
	fetch?: (input: string, init: BunFetchRequestInit) => Promise<Response>;
	initialBackoffMs?: number;
	maxBackoffMs?: number;
	maxFrameBytes?: number;
}

export interface ProviderEventStreamHandle {
	readonly url: string;
	/** Resolves once the reconnect loop has stopped (never rejects). */
	readonly done: Promise<void>;
	stop(): void;
	status(): ProviderEventStreamStatus;
}

const DEFAULT_INITIAL_BACKOFF_MS = 500;
const DEFAULT_MAX_BACKOFF_MS = 30_000;

/** `GET <external baseUrl>/v1/provider-events`. */
export function providerEventsUrl(remote: string): string {
	let url: URL;
	try {
		url = new URL(remote);
	} catch {
		throw new Error("provider-events base URL is not an absolute URL");
	}
	url.pathname = `${url.pathname.replace(/\/+$/, "")}${PROVIDER_EVENTS_PATH}`;
	url.search = "";
	url.hash = "";
	return url.toString();
}

function providerEventTlsOptions(tls: RemoteTlsConfig | undefined): BunFetchRequestInitTLS {
	const options: BunFetchRequestInitTLS = {};
	if (tls?.caFile !== undefined) options.ca = Bun.file(tls.caFile);
	if (tls?.certFile !== undefined && tls.keyFile !== undefined) {
		options.cert = Bun.file(tls.certFile);
		options.key = Bun.file(tls.keyFile);
	}
	if (tls?.pinFile !== undefined) {
		// A missing/malformed pin fails the start instead of degrading to
		// CA-only trust, matching the model proxy and tools bridge.
		options.checkServerIdentity = buildCertPinCheck(readPinFileSync(tls.pinFile));
	}
	return options;
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
	if (ms <= 0 || signal.aborted) return Promise.resolve();
	return new Promise(resolve => {
		const finish = (): void => {
			clearTimeout(timer);
			signal.removeEventListener("abort", onAbort);
			resolve();
		};
		const onAbort = (): void => finish();
		const timer = setTimeout(finish, ms);
		signal.addEventListener("abort", onAbort, { once: true });
	});
}

/**
 * Subscribe to the edge metadata stream. Returns immediately; connection and
 * reconnection happen in the background. Frames containing forbidden content
 * are rejected and reported as a coarse error; the token and the raw event
 * body are never logged.
 */
export function startProviderEventStream(options: ProviderEventStreamOptions): ProviderEventStreamHandle {
	const url = providerEventsUrl(options.remote);
	const token = options.token.trim();
	if (token.length === 0) throw new Error("provider-events token is required");
	const tls = providerEventTlsOptions(options.tls);
	const fetchImpl =
		options.fetch ??
		(((input: string, init: BunFetchRequestInit) => fetch(input, init)) as (
			input: string,
			init: BunFetchRequestInit,
		) => Promise<Response>);
	const initialBackoff = Math.max(1, options.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS);
	const maxBackoff = Math.max(initialBackoff, options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS);
	const maxFrameBytes = Math.max(1024, options.maxFrameBytes ?? PROVIDER_EVENT_MAX_FRAME_BYTES);

	const controller = new AbortController();
	const external = options.signal;
	let detachExternal: (() => void) | undefined;
	if (external !== undefined) {
		if (external.aborted) controller.abort();
		else {
			const forward = (): void => controller.abort();
			external.addEventListener("abort", forward, { once: true });
			detachExternal = () => external.removeEventListener("abort", forward);
		}
	}

	const status: ProviderEventStreamStatus = { state: "connecting", connections: 0 };

	const report = (message: string, httpStatus?: number): void => {
		status.lastError = message;
		if (httpStatus !== undefined) status.lastStatus = httpStatus;
		const error: ProviderEventStreamError = { message, retryable: true };
		if (httpStatus !== undefined) error.status = httpStatus;
		try {
			options.onError?.(error);
		} catch {
			// An observer must not break the reconnect loop.
		}
	};

	const dispatch = (payload: string): void => {
		let parsed: unknown;
		try {
			parsed = JSON.parse(payload);
		} catch {
			report("invalid event payload");
			return;
		}
		if (isRecord(parsed) && parsed.event === "usage.snapshot") {
			// Low-frequency account usage snapshots share the channel. They are
			// validated with the same no-body rule and handed to the optional
			// observer; without one they are dropped without an error.
			let snapshot: ProviderUsageSnapshotV1;
			try {
				snapshot = validateProviderUsageSnapshot(parsed);
			} catch (error) {
				report(error instanceof Error ? error.message : "event rejected");
				return;
			}
			if (options.onUsageSnapshot === undefined) return;
			try {
				options.onUsageSnapshot(snapshot);
			} catch {
				report("event handler failed");
			}
			return;
		}
		let event: ProviderMetadataEventV1;
		try {
			event = validateProviderMetadataEvent(parsed);
		} catch (error) {
			report(error instanceof Error ? error.message : "event rejected");
			return;
		}
		try {
			options.onEvent(event);
		} catch {
			report("event handler failed");
		}
	};

	const consume = async (response: Response): Promise<void> => {
		if (response.body === null) {
			report("stream has no body");
			return;
		}
		const reader = response.body.getReader();
		const decoder = new TextDecoder();
		let buffer = "";
		let dataLines: string[] = [];
		let frameBytes = 0;

		const handleLine = (rawLine: string): void => {
			const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
			if (line === "") {
				if (dataLines.length > 0) {
					const payload = dataLines.join("\n");
					dataLines = [];
					frameBytes = 0;
					dispatch(payload);
				}
				return;
			}
			if (line.startsWith(":")) return; // comment / keepalive
			if (!line.startsWith("data:")) return; // event:/id:/retry: are ignored
			let value = line.slice(5);
			if (value.startsWith(" ")) value = value.slice(1);
			frameBytes += Buffer.byteLength(value, "utf8");
			if (frameBytes > maxFrameBytes) {
				dataLines = [];
				frameBytes = 0;
				report("event payload too large");
				return;
			}
			dataLines.push(value);
		};

		try {
			while (!controller.signal.aborted) {
				const chunk = await reader.read();
				if (chunk.done) break;
				buffer += decoder.decode(chunk.value, { stream: true });
				if (buffer.length > maxFrameBytes * 4) {
					buffer = "";
					dataLines = [];
					frameBytes = 0;
					report("event payload too large");
					continue;
				}
				let index = buffer.indexOf("\n");
				while (index >= 0) {
					handleLine(buffer.slice(0, index));
					buffer = buffer.slice(index + 1);
					index = buffer.indexOf("\n");
				}
			}
			buffer += decoder.decode();
			if (buffer.length > 0) handleLine(buffer);
			if (dataLines.length > 0) {
				const payload = dataLines.join("\n");
				dataLines = [];
				dispatch(payload);
			}
		} finally {
			try {
				await reader.cancel();
			} catch {
				// Already closed/aborted.
			}
		}
	};

	const pump = async (): Promise<void> => {
		let backoff = initialBackoff;
		try {
			while (!controller.signal.aborted) {
				try {
					status.state = "connecting";
					const response = await fetchImpl(url, {
						method: "GET",
						headers: {
							accept: "text/event-stream",
							authorization: `Bearer ${token}`,
						},
						signal: controller.signal,
						tls,
						// The relay hop must never go through OMP's global proxy.
						proxy: "",
						// SSE streams are long-lived; Bun's default fetch timeout would cut them.
						timeout: false,
					} satisfies BunFetchRequestInit);
					if (!response.ok) {
						const httpStatus = response.status;
						try {
							await response.body?.cancel();
						} catch {
							// Ignore.
						}
						status.state = "retrying";
						report(`HTTP ${httpStatus}`, httpStatus);
					} else {
						status.connections++;
						status.state = "open";
						// A successful connect resets the backoff; individual frames
						// can still be rejected without tearing the stream down.
						backoff = initialBackoff;
						await consume(response);
						if (controller.signal.aborted) break;
						status.state = "retrying";
						report("stream closed");
					}
				} catch {
					if (controller.signal.aborted) break;
					status.state = "retrying";
					report("connection failed");
				}
				if (controller.signal.aborted) break;
				await sleep(backoff, controller.signal);
				backoff = Math.min(maxBackoff, backoff * 2);
			}
		} finally {
			status.state = "stopped";
			detachExternal?.();
		}
	};

	const done = pump();
	return {
		url,
		done,
		stop: () => {
			controller.abort();
		},
		status: () => ({ ...status }),
	};
}
