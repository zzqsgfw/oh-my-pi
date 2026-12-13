/**
 * Provider metadata channel (edge half).
 *
 * Gateway -> edge: a loopback-only `POST /internal/provider-events` endpoint
 * accepts metadata-only v1 events and feeds an in-memory `ProviderEventHub`.
 * Edge -> client: `GET /v1/provider-events` is a long-lived SSE stream on the
 * public TLS/mTLS listener, authenticated with the same model bearer token as
 * `/v1/pi/stream` and filtered by the authenticated client id.
 *
 * Hard boundaries:
 * - only metadata; prompt/response/content/messages/toolArgs/toolResult,
 *   Authorization, refresh-token and DPoP fields are rejected at ingest;
 * - memory only: no files, no database, no replay for late subscribers;
 * - each subscriber has a bounded queue; overflow drops the oldest event and
 *   increments a dropped counter;
 * - the internal ingest listener binds 127.0.0.1 only and is enabled solely
 *   when `OMP_PROVIDER_EVENTS_TOKEN` is configured.
 */

import { readBearerToken, timingSafeEqual } from "./auth";
import { readBodyLimited } from "./limits";
import type { LogFn } from "./log";

/** Public SSE route (same listener/TLS/auth as `/v1/pi/stream`). */
export const PROVIDER_EVENTS_PATH = "/v1/provider-events";
/** Loopback-only gateway ingest route. */
export const INTERNAL_PROVIDER_EVENTS_PATH = "/internal/provider-events";
/** Environment variable holding the ingest bearer token (listener disabled when unset). */
export const PROVIDER_EVENTS_TOKEN_ENV = "OMP_PROVIDER_EVENTS_TOKEN";
/** Environment variable overriding the loopback ingest port. */
export const PROVIDER_EVENTS_PORT_ENV = "OMP_PROVIDER_EVENTS_PORT";
/** Default loopback ingest port. */
export const DEFAULT_PROVIDER_EVENTS_PORT = 8790;
/** Maximum ingest body size; provider events are small metadata frames. */
export const PROVIDER_EVENTS_MAX_BODY_BYTES = 64 * 1024;
/** Default subscriber queue bound. */
export const DEFAULT_PROVIDER_EVENT_QUEUE_LIMIT = 1024;
/** SSE keepalive comment interval. */
export const PROVIDER_EVENT_KEEPALIVE_MS = 15_000;

/* ------------------------------------------------------------------------- */
/* Event schema (v1, metadata only)                                           */
/* ------------------------------------------------------------------------- */

export interface ProviderEventAccount {
	email?: string;
	accountId?: string;
	orgId?: string;
	credentialId?: number;
}

export interface ProviderEventUsage {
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

export interface ProviderRequestEventV1 {
	v: 1;
	event: "request.start" | "request.end";
	eventId: string;
	clientRequestId: string;
	relayRequestId: string;
	provider: string;
	model: string;
	clientId?: string;
	account?: ProviderEventAccount;
	startedAt?: number;
	endedAt?: number;
	ttftMs?: number;
	durationMs?: number;
	status?: number;
	stopReason?: string;
	errorClass?: string;
	errorCode?: string;
	providerRequestId?: string;
	usage?: ProviderEventUsage;
	requestBytes?: number;
	responseBytes?: number;
}

export interface ProviderUsageSnapshotV1 {
	v: 1;
	event: "usage.snapshot";
	provider: string;
	fetchedAt: number;
	account: ProviderEventAccount;
	limits: ProviderUsageLimit[];
}

export type ProviderMetadataEventV1 = ProviderRequestEventV1 | ProviderUsageSnapshotV1;

export type ProviderEventRejectionReason =
	| "malformed"
	| "unknown_event"
	| "forbidden_field"
	| "unknown_field"
	| "invalid_field";

export type ProviderEventValidationResult =
	| { ok: true; event: ProviderMetadataEventV1 }
	| { ok: false; reason: ProviderEventRejectionReason; field?: string };

export type ProviderEventIngestResult = ProviderEventValidationResult;

const REQUEST_EVENT_NAMES = new Set(["request.start", "request.end"]);
const USAGE_SNAPSHOT_NAME = "usage.snapshot";
const LIMIT_STATUSES = new Set<ProviderUsageLimitStatus>(["ok", "warning", "exhausted", "unknown"]);

const REQUEST_EVENT_KEYS = [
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
] as const;

const USAGE_SNAPSHOT_KEYS = ["v", "event", "provider", "fetchedAt", "account", "limits"] as const;
const ACCOUNT_KEYS = ["email", "accountId", "orgId", "credentialId"] as const;
const USAGE_KEYS = ["input", "output", "cacheRead", "cacheWrite", "totalTokens", "costUsd"] as const;
const LIMIT_KEYS = ["id", "label", "window", "usedFraction", "status"] as const;
const LIMIT_WINDOW_KEYS = ["id", "label", "resetsAt"] as const;

/**
 * Forbidden key names, normalized (lowercase, `_`/`-` removed). These are
 * rejected *by name* so a body-shaped payload fails with an explicit reason
 * even before the strict allow-list sees it.
 */
const FORBIDDEN_NORMALIZED_KEYS = new Set([
	"prompt",
	"response",
	"content",
	"messages",
	"message",
	"toolargs",
	"toolresult",
	"authorization",
	"refresh",
	"refreshtoken",
	"dpop",
	"body",
	"requestbody",
	"responsebody",
]);

function normalizeKey(key: string): string {
	return key.toLowerCase().replace(/[_-]/g, "");
}

function isForbiddenKey(normalized: string): boolean {
	return (
		FORBIDDEN_NORMALIZED_KEYS.has(normalized) || normalized.startsWith("refresh") || normalized.startsWith("dpop")
	);
}

/**
 * Walk the raw payload and return the path of the first forbidden key.
 * Never returns or logs values.
 */
function findForbiddenField(value: unknown, path = "", seen = new WeakSet<object>()): string | undefined {
	if (typeof value !== "object" || value === null) return undefined;
	if (seen.has(value)) return undefined;
	seen.add(value);
	if (Array.isArray(value)) {
		for (let index = 0; index < value.length; index++) {
			const found = findForbiddenField(value[index], `${path}[${index}].`, seen);
			if (found !== undefined) return found;
		}
		return undefined;
	}
	const record = value as Record<string, unknown>;
	for (const key of Object.keys(record)) {
		if (isForbiddenKey(normalizeKey(key))) return `${path}${key}`;
		const found = findForbiddenField(record[key], `${path}${key}.`, seen);
		if (found !== undefined) return found;
	}
	return undefined;
}

class InvalidProviderEvent extends Error {
	constructor(
		readonly reason: ProviderEventRejectionReason,
		readonly field: string | undefined,
	) {
		super(reason);
		this.name = "InvalidProviderEvent";
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, path: string): Record<string, unknown> {
	if (!isRecord(value)) throw new InvalidProviderEvent("invalid_field", path);
	return value;
}

function assertKnownKeys(record: Record<string, unknown>, allowed: readonly string[], path: string): void {
	for (const key of Object.keys(record)) {
		if (!allowed.includes(key)) throw new InvalidProviderEvent("unknown_field", `${path}${key}`);
	}
}

function requireString(record: Record<string, unknown>, key: string, path: string): string {
	const value = record[key];
	if (typeof value !== "string" || value.length === 0) {
		throw new InvalidProviderEvent("invalid_field", `${path}${key}`);
	}
	return value;
}

function optionalString(record: Record<string, unknown>, key: string, path: string): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string") throw new InvalidProviderEvent("invalid_field", `${path}${key}`);
	return value;
}

function optionalNumber(
	record: Record<string, unknown>,
	key: string,
	path: string,
	options: { integer?: boolean; signed?: boolean } = {},
): number | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "number" || !Number.isFinite(value) || (!options.signed && value < 0)) {
		throw new InvalidProviderEvent("invalid_field", `${path}${key}`);
	}
	if (options.integer === true && !Number.isInteger(value)) {
		throw new InvalidProviderEvent("invalid_field", `${path}${key}`);
	}
	return value;
}

function requireNumber(record: Record<string, unknown>, key: string, path: string): number {
	const value = optionalNumber(record, key, path);
	if (value === undefined) throw new InvalidProviderEvent("invalid_field", `${path}${key}`);
	return value;
}

function sanitizeAccount(raw: unknown, path: string): ProviderEventAccount {
	const record = requireRecord(raw, path);
	assertKnownKeys(record, ACCOUNT_KEYS, path);
	const account: ProviderEventAccount = {};
	const email = optionalString(record, "email", path);
	if (email !== undefined) account.email = email;
	const accountId = optionalString(record, "accountId", path);
	if (accountId !== undefined) account.accountId = accountId;
	const orgId = optionalString(record, "orgId", path);
	if (orgId !== undefined) account.orgId = orgId;
	// Credential ids are signed: the gateway uses negative sentinels for
	// non-stored credentials. Only timings, sizes and token counts are unsigned.
	const credentialId = optionalNumber(record, "credentialId", path, { integer: true, signed: true });
	if (credentialId !== undefined) account.credentialId = credentialId;
	return account;
}

function sanitizeUsage(raw: unknown, path: string): ProviderEventUsage {
	const record = requireRecord(raw, path);
	assertKnownKeys(record, USAGE_KEYS, path);
	const usage: ProviderEventUsage = {
		input: requireNumber(record, "input", path),
		output: requireNumber(record, "output", path),
		cacheRead: requireNumber(record, "cacheRead", path),
		cacheWrite: requireNumber(record, "cacheWrite", path),
		totalTokens: requireNumber(record, "totalTokens", path),
	};
	const costUsd = optionalNumber(record, "costUsd", path);
	if (costUsd !== undefined) usage.costUsd = costUsd;
	return usage;
}

function sanitizeLimitWindow(raw: unknown, path: string): ProviderUsageLimitWindow {
	const record = requireRecord(raw, path);
	assertKnownKeys(record, LIMIT_WINDOW_KEYS, path);
	const window: ProviderUsageLimitWindow = {
		id: requireString(record, "id", path),
		label: requireString(record, "label", path),
	};
	const resetsAt = optionalNumber(record, "resetsAt", path);
	if (resetsAt !== undefined) window.resetsAt = resetsAt;
	return window;
}

function sanitizeUsageLimit(raw: unknown, path: string): ProviderUsageLimit {
	const record = requireRecord(raw, path);
	assertKnownKeys(record, LIMIT_KEYS, path);
	const limit: ProviderUsageLimit = {
		id: requireString(record, "id", path),
		label: requireString(record, "label", path),
	};
	if (record.window !== undefined) limit.window = sanitizeLimitWindow(record.window, `${path}window.`);
	const usedFraction = optionalNumber(record, "usedFraction", path);
	if (usedFraction !== undefined) limit.usedFraction = usedFraction;
	const status = record.status;
	if (status !== undefined) {
		if (typeof status !== "string" || !LIMIT_STATUSES.has(status as ProviderUsageLimitStatus)) {
			throw new InvalidProviderEvent("invalid_field", `${path}status`);
		}
		limit.status = status as ProviderUsageLimitStatus;
	}
	return limit;
}

function sanitizeRequestEvent(
	record: Record<string, unknown>,
	name: "request.start" | "request.end",
): ProviderRequestEventV1 {
	assertKnownKeys(record, REQUEST_EVENT_KEYS, "");
	const event: ProviderRequestEventV1 = {
		v: 1,
		event: name,
		eventId: requireString(record, "eventId", ""),
		clientRequestId: requireString(record, "clientRequestId", ""),
		relayRequestId: requireString(record, "relayRequestId", ""),
		provider: requireString(record, "provider", ""),
		model: requireString(record, "model", ""),
	};
	const clientId = optionalString(record, "clientId", "");
	if (clientId !== undefined) event.clientId = clientId;
	if (record.account !== undefined) event.account = sanitizeAccount(record.account, "account.");
	const startedAt = optionalNumber(record, "startedAt", "");
	if (startedAt !== undefined) event.startedAt = startedAt;
	const endedAt = optionalNumber(record, "endedAt", "");
	if (endedAt !== undefined) event.endedAt = endedAt;
	const ttftMs = optionalNumber(record, "ttftMs", "");
	if (ttftMs !== undefined) event.ttftMs = ttftMs;
	const durationMs = optionalNumber(record, "durationMs", "");
	if (durationMs !== undefined) event.durationMs = durationMs;
	const status = optionalNumber(record, "status", "", { integer: true });
	if (status !== undefined) event.status = status;
	const stopReason = optionalString(record, "stopReason", "");
	if (stopReason !== undefined) event.stopReason = stopReason;
	const errorClass = optionalString(record, "errorClass", "");
	if (errorClass !== undefined) event.errorClass = errorClass;
	const errorCode = optionalString(record, "errorCode", "");
	if (errorCode !== undefined) event.errorCode = errorCode;
	const providerRequestId = optionalString(record, "providerRequestId", "");
	if (providerRequestId !== undefined) event.providerRequestId = providerRequestId;
	if (record.usage !== undefined) event.usage = sanitizeUsage(record.usage, "usage.");
	const requestBytes = optionalNumber(record, "requestBytes", "", { integer: true });
	if (requestBytes !== undefined) event.requestBytes = requestBytes;
	const responseBytes = optionalNumber(record, "responseBytes", "", { integer: true });
	if (responseBytes !== undefined) event.responseBytes = responseBytes;
	return event;
}

function sanitizeUsageSnapshot(record: Record<string, unknown>): ProviderUsageSnapshotV1 {
	assertKnownKeys(record, USAGE_SNAPSHOT_KEYS, "");
	const limitsRaw = record.limits;
	if (!Array.isArray(limitsRaw)) throw new InvalidProviderEvent("invalid_field", "limits");
	const limits = limitsRaw.map((entry, index) => sanitizeUsageLimit(entry, `limits[${index}].`));
	return {
		v: 1,
		event: USAGE_SNAPSHOT_NAME,
		provider: requireString(record, "provider", ""),
		fetchedAt: requireNumber(record, "fetchedAt", ""),
		account: sanitizeAccount(record.account, "account."),
		limits,
	};
}

/**
 * Validate and normalize one v1 metadata event.
 *
 * The returned event is a fresh object containing only schema fields; the raw
 * input is never retained. Unknown events, unknown keys, malformed field
 * types, and any body/credential-shaped key are rejected.
 */
export function validateProviderEvent(raw: unknown): ProviderEventValidationResult {
	if (!isRecord(raw)) return { ok: false, reason: "malformed" };
	const forbidden = findForbiddenField(raw);
	if (forbidden !== undefined) return { ok: false, reason: "forbidden_field", field: forbidden };
	if (raw.v !== 1) return { ok: false, reason: "invalid_field", field: "v" };
	const name = raw.event;
	if (typeof name !== "string") return { ok: false, reason: "unknown_event", field: "event" };
	try {
		if (REQUEST_EVENT_NAMES.has(name)) {
			return { ok: true, event: sanitizeRequestEvent(raw, name as "request.start" | "request.end") };
		}
		if (name === USAGE_SNAPSHOT_NAME) return { ok: true, event: sanitizeUsageSnapshot(raw) };
		return { ok: false, reason: "unknown_event", field: "event" };
	} catch (error) {
		if (error instanceof InvalidProviderEvent) {
			const result: { ok: false; reason: ProviderEventRejectionReason; field?: string } = {
				ok: false,
				reason: error.reason,
			};
			if (error.field !== undefined) result.field = error.field;
			return result;
		}
		throw error;
	}
}

/* ------------------------------------------------------------------------- */
/* In-memory hub                                                              */
/* ------------------------------------------------------------------------- */

/**
 * Sender contract: return `false` to pause draining (the event stays queued
 * and `drain()` retries it later); return `true`/`undefined` to accept it.
 * A throwing sender is unsubscribed.
 */
export type ProviderEventSender = (event: ProviderMetadataEventV1) => boolean | void;

/** Returned by {@link ProviderEventHub.subscribe}; call it to unsubscribe. */
export interface ProviderEventSubscription {
	(): void;
	/** Events dropped for this subscriber because its queue was full. */
	readonly dropped: number;
	/** Events waiting in the bounded queue (backpressure). */
	readonly pending: number;
	/** Retry delivery after the sender signalled backpressure. */
	drain(): void;
}

export interface ProviderEventDropInfo {
	/** Authenticated client filter of the subscriber, if any. */
	clientId?: string;
	/** Total dropped for this subscriber so far. */
	dropped: number;
}

export interface ProviderEventHubOptions {
	/** Per-subscriber queue bound; defaults to 1024. */
	queueLimit?: number;
	/** Metadata-only callback invoked once per dropped (oldest) event. */
	onDrop?: (info: ProviderEventDropInfo) => void;
}

interface SubscriberRecord {
	clientId: string | undefined;
	send: ProviderEventSender;
	queue: ProviderMetadataEventV1[];
	dropped: number;
	closed: boolean;
	draining: boolean;
}

/**
 * Fan-out hub for validated metadata events.
 *
 * Subscriptions are memory-only and receive only events ingested after
 * `subscribe` (no replay). Events with no `clientId` are broadcast to every
 * subscriber; when present, `clientId` must match a filtered subscriber.
 */
export class ProviderEventHub {
	readonly queueLimit: number;
	readonly #subscribers = new Set<SubscriberRecord>();
	readonly #onDrop: ((info: ProviderEventDropInfo) => void) | undefined;
	#dropped = 0;

	constructor(options: ProviderEventHubOptions = {}) {
		const queueLimit = options.queueLimit ?? DEFAULT_PROVIDER_EVENT_QUEUE_LIMIT;
		if (!Number.isInteger(queueLimit) || queueLimit < 1) {
			throw new Error("ProviderEventHub queueLimit must be a positive integer");
		}
		this.queueLimit = queueLimit;
		this.#onDrop = options.onDrop;
	}

	subscribe(send: ProviderEventSender): ProviderEventSubscription;
	subscribe(clientId: string | undefined, send: ProviderEventSender): ProviderEventSubscription;
	/**
	 * Subscribe to future events. `clientId` (when set) filters out events
	 * that carry a different `clientId`. The returned function unsubscribes
	 * and also exposes `dropped`/`pending`/`drain()` for backpressure tests.
	 */
	subscribe(
		clientIdOrSend: string | undefined | ProviderEventSender,
		maybeSend?: ProviderEventSender,
	): ProviderEventSubscription {
		const clientId = typeof clientIdOrSend === "function" ? undefined : clientIdOrSend;
		const send = typeof clientIdOrSend === "function" ? clientIdOrSend : maybeSend;
		if (send === undefined) throw new Error("ProviderEventHub.subscribe requires a send callback");
		const record: SubscriberRecord = {
			clientId,
			send,
			queue: [],
			dropped: 0,
			closed: false,
			draining: false,
		};
		this.#subscribers.add(record);
		const subscription = (() => this.#remove(record)) as ProviderEventSubscription;
		Object.defineProperties(subscription, {
			dropped: { get: () => record.dropped, enumerable: true },
			pending: { get: () => record.queue.length, enumerable: true },
		});
		Object.defineProperty(subscription, "drain", {
			value: () => this.#drain(record),
			enumerable: false,
		});
		return subscription;
	}

	/** Validate then fan out one event. Invalid payloads are never delivered. */
	ingest(raw: unknown): ProviderEventIngestResult {
		const result = validateProviderEvent(raw);
		if (!result.ok) return result;
		const event = result.event;
		const eventClientId = "clientId" in event ? event.clientId : undefined;
		for (const record of this.#subscribers) {
			if (record.closed) continue;
			if (record.clientId !== undefined && eventClientId !== undefined && eventClientId !== record.clientId) {
				continue;
			}
			this.#enqueue(record, event);
		}
		return result;
	}

	/** Number of live subscribers (introspection / tests). */
	subscriberCount(): number {
		return this.#subscribers.size;
	}

	/** Aggregate counters (introspection / tests). */
	stats(): { subscribers: number; dropped: number; queueLimit: number } {
		return { subscribers: this.#subscribers.size, dropped: this.#dropped, queueLimit: this.queueLimit };
	}

	/** Remove every subscriber. Events are not replayed after this. */
	close(): void {
		for (const record of this.#subscribers) this.#remove(record);
	}

	#enqueue(record: SubscriberRecord, event: ProviderMetadataEventV1): void {
		if (record.closed) return;
		if (record.queue.length >= this.queueLimit) {
			record.queue.shift();
			record.dropped++;
			this.#dropped++;
			this.#onDrop?.({ clientId: record.clientId, dropped: record.dropped });
		}
		record.queue.push(event);
		this.#drain(record);
	}

	#drain(record: SubscriberRecord): void {
		if (record.closed || record.draining) return;
		record.draining = true;
		try {
			while (!record.closed && record.queue.length > 0) {
				const event = record.queue[0]!;
				let accepted: boolean | void;
				try {
					accepted = record.send(event);
				} catch {
					this.#remove(record);
					return;
				}
				if (accepted === false) return;
				record.queue.shift();
			}
		} finally {
			record.draining = false;
		}
	}

	#remove(record: SubscriberRecord): void {
		if (record.closed) return;
		record.closed = true;
		record.queue.length = 0;
		this.#subscribers.delete(record);
	}
}

/* ------------------------------------------------------------------------- */
/* SSE helper                                                                 */
/* ------------------------------------------------------------------------- */

export interface ProviderEventStreamOptions {
	hub: ProviderEventHub;
	/** Authenticated edge client id filter; undefined streams every event. */
	clientId?: string;
	/** Client abort signal; ends the stream and unsubscribes. */
	signal?: AbortSignal;
	/** Keepalive comment interval; defaults to 15s (tests use a short value). */
	keepaliveMs?: number;
}

const SSE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
	"Content-Type": "text/event-stream; charset=utf-8",
	"Cache-Control": "no-store",
	Connection: "keep-alive",
	"X-Accel-Buffering": "no",
});

/**
 * Build a long-lived SSE `Response` for one subscriber.
 *
 * Emits `data: <json>\n\n` per event and a `: keepalive\n\n` comment every
 * `keepaliveMs`. Delivery is paused while the stream is backpressured; the
 * hub's bounded queue then drops the oldest events if the client stalls.
 */
export function createProviderEventStream(options: ProviderEventStreamOptions): Response {
	const keepaliveMs = options.keepaliveMs ?? PROVIDER_EVENT_KEEPALIVE_MS;
	if (!Number.isFinite(keepaliveMs) || keepaliveMs <= 0) {
		throw new Error("provider event keepaliveMs must be a positive finite number");
	}
	const encoder = new TextEncoder();
	const signal = options.signal;
	let subscription: ProviderEventSubscription | undefined;
	let timer: ReturnType<typeof setInterval> | undefined;
	let controllerRef: ReadableStreamDefaultController<Uint8Array> | undefined;
	let cleaned = false;

	const cleanup = (): void => {
		if (cleaned) return;
		cleaned = true;
		if (timer !== undefined) {
			clearInterval(timer);
			timer = undefined;
		}
		if (signal !== undefined) signal.removeEventListener("abort", onAbort);
		subscription?.();
		subscription = undefined;
	};

	const closeStream = (): void => {
		try {
			controllerRef?.close();
		} catch {
			// Already closed or cancelled.
		}
	};

	const onAbort = (): void => {
		cleanup();
		closeStream();
	};

	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			controllerRef = controller;
			if (signal?.aborted === true) {
				cleanup();
				closeStream();
				return;
			}
			signal?.addEventListener("abort", onAbort, { once: true });
			subscription = options.hub.subscribe(options.clientId, event => {
				if (controller.desiredSize !== null && controller.desiredSize <= 0) return false;
				// Request events carry the edge client identity back to the local
				// side when the gateway did not already supply one. That is the
				// remote half of labels like `host-uk/antigravity-cli`; usage
				// snapshots have no clientId field and stay unmodified.
				const delivered =
					event.event !== "usage.snapshot" && options.clientId !== undefined && event.clientId === undefined
						? { ...event, clientId: options.clientId }
						: event;
				try {
					controller.enqueue(encoder.encode(`data: ${JSON.stringify(delivered)}\n\n`));
				} catch {
					// Downstream closed without an abort event.
					cleanup();
					return true;
				}
				return true;
			});
			timer = setInterval(() => {
				if (controller.desiredSize !== null && controller.desiredSize <= 0) return;
				try {
					controller.enqueue(encoder.encode(": keepalive\n\n"));
				} catch {
					cleanup();
				}
			}, keepaliveMs);
			(timer as { unref?: () => void }).unref?.();
		},
		pull() {
			subscription?.drain();
		},
		cancel() {
			cleanup();
		},
	});

	return new Response(stream, { status: 200, headers: SSE_HEADERS });
}

/* ------------------------------------------------------------------------- */
/* Loopback ingest listener                                                   */
/* ------------------------------------------------------------------------- */

export interface ProviderEventIngestEndpointConfig {
	token: string;
	port: number;
}

/**
 * Resolve the internal ingest listener from the environment.
 *
 * Returns undefined (channel disabled) when `OMP_PROVIDER_EVENTS_TOKEN` is
 * unset or empty. An explicitly set port must be an integer in 1..65535.
 */
export function resolveProviderEventIngestEnv(
	env: Record<string, string | undefined> = process.env,
): ProviderEventIngestEndpointConfig | undefined {
	const token = env[PROVIDER_EVENTS_TOKEN_ENV]?.trim();
	if (token === undefined || token.length === 0) return undefined;
	const rawPort = env[PROVIDER_EVENTS_PORT_ENV]?.trim();
	let port = DEFAULT_PROVIDER_EVENTS_PORT;
	if (rawPort !== undefined && rawPort.length > 0) {
		if (!/^\d+$/.test(rawPort)) {
			throw new Error(`${PROVIDER_EVENTS_PORT_ENV} must be an integer between 1 and 65535`);
		}
		port = Number(rawPort);
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			throw new Error(`${PROVIDER_EVENTS_PORT_ENV} must be an integer between 1 and 65535`);
		}
	}
	return { token, port };
}

export interface ProviderEventIngestServer {
	/** Always "127.0.0.1". */
	readonly hostname: string;
	readonly port: number;
	stop(): Promise<void>;
}

export interface ProviderEventIngestServerOptions {
	hub: ProviderEventHub;
	token: string;
	port: number;
	/** Metadata-only logger; payloads and tokens never reach it. */
	log?: LogFn;
	/** Body cap; defaults to {@link PROVIDER_EVENTS_MAX_BODY_BYTES}. */
	maxBodyBytes?: number;
}

function ingestErrorResponse(status: number, message: string, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify({ error: { message } }), {
		status,
		headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
	});
}

/**
 * Start the loopback-only gateway ingest listener.
 *
 * The listener binds `127.0.0.1` (never a public interface), requires
 * `Authorization: Bearer <token>` with a constant-time comparison, caps the
 * JSON body, and returns 204 when the event was accepted. It is started and
 * stopped by the edge service; nothing is written to disk.
 */
export function startProviderEventIngestServer(options: ProviderEventIngestServerOptions): ProviderEventIngestServer {
	const tokenBytes = new TextEncoder().encode(options.token);
	const maxBodyBytes = options.maxBodyBytes ?? PROVIDER_EVENTS_MAX_BODY_BYTES;
	const log = options.log;
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: options.port,
		fetch: async (request: Request): Promise<Response> => {
			const pathname = new URL(request.url).pathname;
			if (pathname !== INTERNAL_PROVIDER_EVENTS_PATH) {
				return ingestErrorResponse(404, "not found");
			}
			if (request.method !== "POST") {
				return ingestErrorResponse(405, "method not allowed", { Allow: "POST" });
			}
			const presented = readBearerToken(request);
			if (presented === undefined || !timingSafeEqual(new TextEncoder().encode(presented), tokenBytes)) {
				log?.({ event: "provider.events.ingest", status: 401, reason: "invalid_token" });
				return ingestErrorResponse(401, "invalid bearer token", { "WWW-Authenticate": "Bearer" });
			}
			const body = await readBodyLimited(request, maxBodyBytes);
			if (!body.ok) {
				const status = body.reason === "too_large" ? 413 : 400;
				log?.({ event: "provider.events.ingest", status, reason: body.reason });
				return ingestErrorResponse(
					status,
					body.reason === "too_large" ? "request body too large" : "client closed request",
				);
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(new TextDecoder().decode(body.bytes));
			} catch {
				log?.({ event: "provider.events.ingest", status: 400, reason: "invalid_json" });
				return ingestErrorResponse(400, "request body must be valid JSON");
			}
			const result = options.hub.ingest(parsed);
			if (!result.ok) {
				log?.({ event: "provider.events.ingest", status: 400, reason: result.reason });
				return ingestErrorResponse(400, `invalid provider event: ${result.reason}`);
			}
			return new Response(null, { status: 204 });
		},
	});
	return {
		hostname: "127.0.0.1",
		port: server.port ?? options.port,
		stop: async () => {
			await server.stop();
		},
	};
}
