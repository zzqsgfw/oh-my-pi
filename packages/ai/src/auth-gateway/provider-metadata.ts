/**
 * Provider metadata channel (producer side).
 *
 * The auth-gateway emits payload-free metadata about each upstream request —
 * identity, timing, status, usage — so the remote-models edge can annotate the
 * local `/trace` view. This module deliberately contains no server route: the
 * gateway only produces events through a {@link ProviderMetadataSink}. The edge
 * exposes the SSE channel and its loopback `/internal/provider-events` intake.
 *
 * The event schema is fixed by `docs/custom/uk-relay.md` §7.2. Prompt,
 * response, message, tool and credential-token contents are never part of it.
 */
import { logger } from "@oh-my-pi/pi-utils";
import { resolveUsedFraction, type UsageReport, type UsageStatus } from "../usage";

/** Stored-account identity attached to a metadata event; never contains tokens. */
export interface ProviderMetadataAccount {
	email?: string;
	accountId?: string;
	orgId?: string;
	credentialId?: number;
}

/** Token accounting for one settled turn. */
export interface ProviderMetadataUsage {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
	totalTokens: number;
	costUsd?: number;
}

/**
 * One quota window inside a usage snapshot. Deliberately narrower than
 * {@link UsageWindow}: durations and reset verbs stay local.
 */
export interface ProviderUsageLimitWindow {
	id: string;
	label: string;
	resetsAt?: number;
}

/** Normalized quota status, identical to `UsageStatus` on the edge. */
export type ProviderUsageLimitStatus = UsageStatus;

/** One account quota bucket inside a usage snapshot. */
export interface ProviderUsageLimit {
	id: string;
	label: string;
	window?: ProviderUsageLimitWindow;
	usedFraction?: number;
	status?: ProviderUsageLimitStatus;
}

/**
 * Account-level quota snapshot v1; see `docs/custom/uk-relay.md` §7.2. Sent
 * infrequently on the same channel as request events. Only stored-account
 * identity and normalized quota numbers travel; notes, raw provider payloads,
 * reset credits and credential material never do.
 */
export interface ProviderUsageSnapshotV1 {
	v: 1;
	event: "usage.snapshot";
	provider: string;
	fetchedAt: number;
	account: ProviderMetadataAccount;
	limits: ProviderUsageLimit[];
}

/** Metadata-only request event v1; see `docs/custom/uk-relay.md` §7.2 for the contract. */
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

/** Everything a {@link ProviderMetadataSink} may carry on the wire. */
export type ProviderMetadataOutboundEvent = ProviderMetadataEventV1 | ProviderUsageSnapshotV1;

/** A producer's outbound channel. Implementations must not throw. */
export interface ProviderMetadataSink {
	emit(event: ProviderMetadataOutboundEvent): void;
}

/** The credential fields a metadata event may report, without the bearer itself. */
export interface ProviderMetadataCredentialIdentity {
	credentialId?: number;
	oauthIdentity?: { accountId?: string; orgId?: string };
}

/** The slice of `AuthStorage` the account lookup needs (structurally satisfied by AuthStorage). */
export interface ProviderMetadataAccountSource {
	readonly oauth: {
		accounts(provider: string): ReadonlyArray<{ credentialId: number; email?: string; accountId?: string }>;
	};
}

/** How long a provider's stored-account list is reused before re-reading storage. */
const ACCOUNT_CACHE_TTL_MS = 30_000;

interface AccountCacheEntry {
	expiresAt: number;
	byCredential: ReadonlyMap<number, { email?: string; accountId?: string }>;
}

/** Per-source, per-provider account-list cache; a WeakMap keeps closed storages collectable. */
const ACCOUNT_CACHE = new WeakMap<object, Map<string, AccountCacheEntry>>();

/**
 * Resolve a credential row's non-secret stored identity (`email`, `accountId`)
 * from `storage.oauth.accounts(provider)`, cached for a short TTL. Returns
 * `undefined` when the credential is not a stored OAuth account or storage
 * cannot be read; tokens are never part of the result.
 */
export function resolveProviderMetadataAccount(
	source: ProviderMetadataAccountSource | undefined,
	provider: string,
	credentialId: number | undefined,
): { email?: string; accountId?: string } | undefined {
	if (!source || credentialId === undefined) return undefined;
	const now = Date.now();
	let byProvider = ACCOUNT_CACHE.get(source);
	let entry = byProvider?.get(provider);
	if (!entry || entry.expiresAt <= now) {
		try {
			const byCredential = new Map<number, { email?: string; accountId?: string }>();
			for (const account of source.oauth.accounts(provider)) {
				const identity: { email?: string; accountId?: string } = {};
				if (account.email !== undefined) identity.email = account.email;
				if (account.accountId !== undefined) identity.accountId = account.accountId;
				byCredential.set(account.credentialId, identity);
			}
			entry = { expiresAt: now + ACCOUNT_CACHE_TTL_MS, byCredential };
			if (!byProvider) {
				byProvider = new Map();
				ACCOUNT_CACHE.set(source, byProvider);
			}
			byProvider.set(provider, entry);
		} catch {
			// Account attribution is advisory; a storage hiccup must not affect the request.
			return undefined;
		}
	}
	return entry.byCredential.get(credentialId);
}

/**
 * Merge the resolved credential identity with the stored-account snapshot.
 * `oauthIdentity` (the credential actually selected) wins over the stored row
 * for `accountId`; the stored row supplies `email` and `credentialId`.
 */
export function buildProviderMetadataAccount(
	credential: ProviderMetadataCredentialIdentity,
	stored: { email?: string; accountId?: string } | undefined,
): ProviderMetadataAccount | undefined {
	const accountId = credential.oauthIdentity?.accountId ?? stored?.accountId;
	const orgId = credential.oauthIdentity?.orgId;
	const account: ProviderMetadataAccount = {};
	if (stored?.email !== undefined) account.email = stored.email;
	if (accountId !== undefined) account.accountId = accountId;
	if (orgId !== undefined) account.orgId = orgId;
	if (credential.credentialId !== undefined) account.credentialId = credential.credentialId;
	return Object.keys(account).length > 0 ? account : undefined;
}

/**
 * Build the snapshot's non-secret account block from `report.metadata` only.
 * Values of the wrong type are omitted rather than coerced, and an account
 * with no usable metadata becomes `{}` (the wire shape keeps the field).
 */
function providerUsageSnapshotAccount(metadata: Record<string, unknown> | undefined): ProviderMetadataAccount {
	const account: ProviderMetadataAccount = {};
	if (metadata === undefined) return account;
	if (typeof metadata.email === "string") account.email = metadata.email;
	if (typeof metadata.accountId === "string") account.accountId = metadata.accountId;
	if (typeof metadata.orgId === "string") account.orgId = metadata.orgId;
	// The edge validates credential ids as signed integers; drop anything else.
	if (typeof metadata.credentialId === "number" && Number.isInteger(metadata.credentialId)) {
		account.credentialId = metadata.credentialId;
	}
	return account;
}

/**
 * Project one {@link UsageReport} onto the metadata wire shape.
 *
 * Only `id`/`label`/`window`/`usedFraction`/`status` survive per limit;
 * `notes`, `modelUsages`, `resetCredits`, `raw` and provider-specific
 * metadata never leave this function. A report with no limits produces no
 * event (returns `undefined`) instead of an empty snapshot.
 */
export function providerUsageSnapshotFromReport(
	report: UsageReport,
	accountSource?: ProviderMetadataAccountSource,
): ProviderUsageSnapshotV1 | undefined {
	if (report.limits.length === 0) return undefined;
	const limits: ProviderUsageLimit[] = [];
	for (const limit of report.limits) {
		const mapped: ProviderUsageLimit = { id: limit.id, label: limit.label };
		if (limit.window !== undefined) {
			const window: ProviderUsageLimitWindow = { id: limit.window.id, label: limit.window.label };
			if (limit.window.resetsAt !== undefined) window.resetsAt = limit.window.resetsAt;
			mapped.window = window;
		}
		const usedFraction = resolveUsedFraction(limit);
		if (usedFraction !== undefined) mapped.usedFraction = usedFraction;
		if (limit.status !== undefined) mapped.status = limit.status;
		limits.push(mapped);
	}
	const account = providerUsageSnapshotAccount(report.metadata);
	// Some providers' usage reports carry only a credential id. Resolve the
	// stored identity so `/trace` shows the account rather than a bare number.
	if (accountSource !== undefined && account.credentialId !== undefined) {
		const stored = resolveProviderMetadataAccount(accountSource, report.provider, account.credentialId);
		if (account.email === undefined && stored?.email !== undefined) account.email = stored.email;
		if (account.accountId === undefined && stored?.accountId !== undefined) account.accountId = stored.accountId;
	}
	return {
		v: 1,
		event: "usage.snapshot",
		provider: report.provider,
		fetchedAt: report.fetchedAt,
		account,
		limits,
	};
}

/** Source of usage reports for the publisher; structurally matches `AuthStorage.usage.reports`. */
export type ProviderUsageReportsSource = (options: { signal: AbortSignal }) => Promise<UsageReport[] | null>;

/** Default wait before the first snapshot refresh. */
export const DEFAULT_USAGE_SNAPSHOT_INITIAL_DELAY_MS = 5_000;
/** Default wait between snapshot refreshes. */
export const DEFAULT_USAGE_SNAPSHOT_INTERVAL_MS = 5 * 60_000;

export interface ProviderUsageSnapshotPublisherOptions {
	/** Fetches usage reports; pass `AuthStorage.usage.reports`. */
	reports: ProviderUsageReportsSource;
	sink: ProviderMetadataSink;
	/** Stored-account identity lookup used to fill sparse usage reports. */
	accountSource?: ProviderMetadataAccountSource;
	/** Delay before the first refresh; defaults to 5s. */
	initialDelayMs?: number;
	/** Delay between completed refreshes; defaults to 5min. */
	intervalMs?: number;
}

/** Handle for a running publisher; `stop` cancels its timer and in-flight fetch. */
export interface ProviderUsageSnapshotPublisher {
	stop(): void;
}

/**
 * Start the low-frequency usage-snapshot producer.
 *
 * Refreshes are sequential (the next one is scheduled only after the previous
 * settles, so slow upstreams never overlap), the timers are `unref`ed so they
 * cannot hold the process open, and every failure is advisory: a null result
 * or a thrown/rejected fetch is at most a `debug` log. `stop` clears the timer
 * and aborts an in-flight `reports` call (which also suppresses its emission).
 */
export function startProviderUsageSnapshotPublisher(
	options: ProviderUsageSnapshotPublisherOptions,
): ProviderUsageSnapshotPublisher {
	const initialDelayMs = options.initialDelayMs ?? DEFAULT_USAGE_SNAPSHOT_INITIAL_DELAY_MS;
	const intervalMs = options.intervalMs ?? DEFAULT_USAGE_SNAPSHOT_INTERVAL_MS;
	if (!Number.isFinite(initialDelayMs) || initialDelayMs < 0) {
		throw new RangeError("usage snapshot initialDelayMs must be a non-negative finite number");
	}
	if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
		throw new RangeError("usage snapshot intervalMs must be a positive finite number");
	}

	let stopped = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let inFlight: AbortController | undefined;

	const schedule = (delayMs: number): void => {
		if (stopped) return;
		timer = setTimeout(() => {
			timer = undefined;
			void refresh();
		}, delayMs);
		(timer as { unref?: () => void }).unref?.();
	};

	const refresh = async (): Promise<void> => {
		if (stopped) return;
		const controller = new AbortController();
		inFlight = controller;
		try {
			const reports = await options.reports({ signal: controller.signal });
			if (stopped || controller.signal.aborted) return;
			for (const report of reports ?? []) {
				const snapshot = providerUsageSnapshotFromReport(report, options.accountSource);
				if (snapshot === undefined) continue;
				try {
					options.sink.emit(snapshot);
				} catch (error) {
					// The sink contract forbids throws, but one must not end the publisher.
					logger.debug("auth-gateway usage snapshot sink threw", { error: String(error) });
				}
			}
		} catch (error) {
			if (!stopped && !controller.signal.aborted) {
				logger.debug("auth-gateway usage snapshot refresh failed", { error: String(error) });
			}
		} finally {
			if (inFlight === controller) inFlight = undefined;
			// A completion after stop() must not re-arm the timer.
			schedule(intervalMs);
		}
	};

	schedule(initialDelayMs);
	return {
		stop() {
			stopped = true;
			if (timer !== undefined) {
				clearTimeout(timer);
				timer = undefined;
			}
			inFlight?.abort();
			inFlight = undefined;
		},
	};
}

/** Outbound HTTP sink options. The endpoint is the edge's loopback-only intake. */
export interface HttpProviderMetadataSinkOptions {
	url: string;
	token: string;
	/** Abort the POST after this many ms. Default 1_500. */
	timeoutMs?: number;
	/** Transport seam for tests; defaults to global `fetch`. */
	fetch?: typeof globalThis.fetch;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const DEFAULT_PROVIDER_METADATA_TIMEOUT_MS = 1_500;

/**
 * Build an outbound sink that POSTs one small JSON event to the edge's
 * loopback intake. Events are dropped on any failure: no retries, no
 * persistence, and no request/response content can enter the wire shape.
 */
export function createHttpProviderMetadataSink(options: HttpProviderMetadataSinkOptions): ProviderMetadataSink {
	const endpoint = new URL(options.url);
	if (endpoint.protocol !== "http:" && endpoint.protocol !== "https:") {
		throw new TypeError("provider metadata sink requires an http(s) URL");
	}
	if (!LOOPBACK_HOSTS.has(endpoint.hostname.toLowerCase())) {
		throw new TypeError("provider metadata sink requires a loopback endpoint");
	}
	const token = options.token.trim();
	if (!token) throw new TypeError("provider metadata sink requires a token");
	const timeoutMs = options.timeoutMs ?? DEFAULT_PROVIDER_METADATA_TIMEOUT_MS;
	const fetchImpl = options.fetch ?? globalThis.fetch;
	return {
		emit(event) {
			let body: string;
			try {
				body = JSON.stringify(toWireEvent(event));
			} catch {
				return;
			}
			try {
				void Promise.resolve(
					fetchImpl(endpoint, {
						method: "POST",
						headers: {
							"Content-Type": "application/json",
							Authorization: `Bearer ${token}`,
						},
						body,
						signal: AbortSignal.timeout(timeoutMs),
					}),
				)
					.then(response => {
						// The edge sends no meaningful reply; release the connection.
						void response.body?.cancel().catch(() => {});
					})
					.catch(() => {
						// Metadata is advisory; drop on failure and never retry.
					});
			} catch {
				// A synchronous transport throw must not reach the request path.
			}
		},
	};
}

/** The environment keys that enable the sink at gateway startup. */
export type ProviderMetadataEnv = Readonly<Record<string, string | undefined>>;

/**
 * Create the HTTP sink from `OMP_PROVIDER_EVENTS_URL` +
 * `OMP_PROVIDER_EVENTS_TOKEN`. Returns `undefined` (silently disabled) unless
 * both are set; an invalid configured URL disables the sink rather than
 * failing gateway startup.
 */
export function createProviderMetadataSinkFromEnv(
	env: ProviderMetadataEnv = process.env,
): ProviderMetadataSink | undefined {
	const url = env.OMP_PROVIDER_EVENTS_URL?.trim();
	const token = env.OMP_PROVIDER_EVENTS_TOKEN?.trim();
	if (!url || !token) return undefined;
	try {
		return createHttpProviderMetadataSink({ url, token });
	} catch (error) {
		logger.warn("auth-gateway provider metadata sink disabled", { error: String(error) });
		return undefined;
	}
}

/**
 * Rebuild the event from an explicit allow-list before serializing. Extra
 * runtime keys (a prompt, a response body accidentally spread in) can never
 * reach the edge.
 */
function toWireEvent(event: ProviderMetadataOutboundEvent): ProviderMetadataOutboundEvent {
	if (event.event === "usage.snapshot") return toWireUsageSnapshot(event);
	const wire: ProviderMetadataEventV1 = {
		v: 1,
		event: event.event,
		eventId: event.eventId,
		clientRequestId: event.clientRequestId,
		relayRequestId: event.relayRequestId,
		provider: event.provider,
		model: event.model,
	};
	if (event.clientId !== undefined) wire.clientId = event.clientId;
	if (event.account) {
		const account: ProviderMetadataAccount = {};
		if (event.account.email !== undefined) account.email = event.account.email;
		if (event.account.accountId !== undefined) account.accountId = event.account.accountId;
		if (event.account.orgId !== undefined) account.orgId = event.account.orgId;
		if (event.account.credentialId !== undefined) account.credentialId = event.account.credentialId;
		wire.account = account;
	}
	if (event.startedAt !== undefined) wire.startedAt = event.startedAt;
	if (event.endedAt !== undefined) wire.endedAt = event.endedAt;
	if (event.ttftMs !== undefined) wire.ttftMs = event.ttftMs;
	if (event.durationMs !== undefined) wire.durationMs = event.durationMs;
	if (event.status !== undefined) wire.status = event.status;
	if (event.stopReason !== undefined) wire.stopReason = event.stopReason;
	if (event.errorClass !== undefined) wire.errorClass = event.errorClass;
	if (event.errorCode !== undefined) wire.errorCode = event.errorCode;
	if (event.providerRequestId !== undefined) wire.providerRequestId = event.providerRequestId;
	if (event.usage) {
		const usage: ProviderMetadataUsage = {
			input: event.usage.input,
			output: event.usage.output,
			cacheRead: event.usage.cacheRead,
			cacheWrite: event.usage.cacheWrite,
			totalTokens: event.usage.totalTokens,
		};
		if (event.usage.costUsd !== undefined) usage.costUsd = event.usage.costUsd;
		wire.usage = usage;
	}
	if (event.requestBytes !== undefined) wire.requestBytes = event.requestBytes;
	if (event.responseBytes !== undefined) wire.responseBytes = event.responseBytes;
	return wire;
}

/** Rebuild a usage snapshot from the allow-list; drops raw/notes/resetCredits/body. */
function toWireUsageSnapshot(event: ProviderUsageSnapshotV1): ProviderUsageSnapshotV1 {
	const wire: ProviderUsageSnapshotV1 = {
		v: 1,
		event: "usage.snapshot",
		provider: event.provider,
		fetchedAt: event.fetchedAt,
		account: {},
		limits: [],
	};
	if (event.account !== undefined) {
		const account: ProviderMetadataAccount = {};
		if (event.account.email !== undefined) account.email = event.account.email;
		if (event.account.accountId !== undefined) account.accountId = event.account.accountId;
		if (event.account.orgId !== undefined) account.orgId = event.account.orgId;
		if (event.account.credentialId !== undefined) account.credentialId = event.account.credentialId;
		wire.account = account;
	}
	for (const limit of Array.isArray(event.limits) ? event.limits : []) {
		const wireLimit: ProviderUsageLimit = { id: limit.id, label: limit.label };
		if (limit.window !== undefined) {
			const window: ProviderUsageLimitWindow = { id: limit.window.id, label: limit.window.label };
			if (limit.window.resetsAt !== undefined) window.resetsAt = limit.window.resetsAt;
			wireLimit.window = window;
		}
		if (limit.usedFraction !== undefined) wireLimit.usedFraction = limit.usedFraction;
		if (limit.status !== undefined) wireLimit.status = limit.status;
		wire.limits.push(wireLimit);
	}
	return wire;
}
