import type { FingerprintEvent, FingerprintPage } from "../fingerprint";
import type {
	CostDashboardStats,
	FolderStats,
	FrustrationDashboardStats,
	FrustrationEstimate,
	FrustrationJobStatus,
	GainDashboardStats,
	LiveStatus,
	MessageStats,
	ModelDashboardStats,
	OverviewStats,
	ProviderDashboardStats,
	ProviderWindowStats,
	RequestDetails,
	SessionSummary,
	SessionTrace,
	SpotlightAgentScope,
	SpotlightDashboardStats,
	SpotlightSessionContext,
	StatsFocus,
	TimeRange,
	ToolDashboardStats,
} from "./types";

const API_BASE = "/api";

export class ApiError extends Error {
	status: number;
	endpoint: string;

	constructor(status: number, endpoint: string, message: string) {
		super(message);
		this.name = "ApiError";
		this.status = status;
		this.endpoint = endpoint;
	}
}

/** Prefer the server's `{ error }` body over a bare status line. */
async function readErrorMessage(res: Response, endpoint: string): Promise<string> {
	try {
		const body: unknown = await res.json();
		if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string") {
			return body.error;
		}
	} catch {
		// Non-JSON error body: fall through to the status line.
	}
	return `HTTP error ${res.status} on ${endpoint}`;
}

/**
 * Response validators keyed by the parsed body they describe. Revalidating a
 * body sends its ETag; the entry dies with the body when callers drop it.
 */
const validators = new WeakMap<object, string>();

/**
 * Fetch `endpoint` as JSON, revalidating `previous` when it came from an
 * ETag-bearing response: a 304 resolves to `previous` itself (same reference,
 * no re-parse).
 */
async function fetchJson<T>(endpoint: string, options?: RequestInit, previous?: T): Promise<T> {
	const etag = typeof previous === "object" && previous !== null ? validators.get(previous) : undefined;
	let init = options;
	if (etag) {
		const headers = new Headers(options?.headers);
		headers.set("If-None-Match", etag);
		init = { ...options, headers };
	}
	const res = await fetch(endpoint, init);
	if (res.status === 304 && etag) return previous as T;
	if (!res.ok) {
		throw new ApiError(res.status, endpoint, await readErrorMessage(res, endpoint));
	}
	const data = (await res.json()) as T;
	const nextEtag = res.headers.get("ETag");
	if (nextEtag && typeof data === "object" && data !== null) validators.set(data, nextEtag);
	return data;
}

/**
 * Spend-incurring actions carry this custom header. It forces a CORS preflight
 * the server never approves, so a cross-site page cannot trigger them.
 */
const ACTION_HEADERS = { "X-Omp-Stats-Action": "1" };

/** Main-session provider/model registered by `/trace` or `/stats`, when the host supplied one. */
export async function getStatsFocus(signal?: AbortSignal): Promise<{ focus: StatsFocus | null }> {
	return fetchJson<{ focus: StatsFocus | null }>(`${API_BASE}/focus`, { signal });
}

export async function getOverviewStats(range: TimeRange = "24h", signal?: AbortSignal): Promise<OverviewStats> {
	return fetchJson<OverviewStats>(`${API_BASE}/stats/overview?range=${encodeURIComponent(range)}`, {
		signal,
	});
}

export async function getModelDashboardStats(
	range: TimeRange = "24h",
	signal?: AbortSignal,
): Promise<ModelDashboardStats> {
	return fetchJson<ModelDashboardStats>(`${API_BASE}/stats/model-dashboard?range=${encodeURIComponent(range)}`, {
		signal,
	});
}

export async function getCostDashboardStats(
	range: TimeRange = "24h",
	signal?: AbortSignal,
): Promise<CostDashboardStats> {
	return fetchJson<CostDashboardStats>(`${API_BASE}/stats/costs?range=${encodeURIComponent(range)}`, { signal });
}

export async function getRecentRequests(limit = 50, signal?: AbortSignal): Promise<MessageStats[]> {
	return fetchJson<MessageStats[]>(`${API_BASE}/stats/recent?limit=${limit}`, { signal });
}

export async function getRecentErrors(
	range: TimeRange = "24h",
	limit = 50,
	signal?: AbortSignal,
): Promise<MessageStats[]> {
	return fetchJson<MessageStats[]>(`${API_BASE}/stats/errors?range=${encodeURIComponent(range)}&limit=${limit}`, {
		signal,
	});
}

export async function getRequestDetails(id: number, signal?: AbortSignal): Promise<RequestDetails> {
	return fetchJson<RequestDetails>(`${API_BASE}/request/${id}`, { signal });
}

/** Whether the page may close the dashboard (`omp stats` shown in place of a Tern block). */
export async function getClosable(signal?: AbortSignal): Promise<boolean> {
	const { closable } = await fetchJson<{ closable: boolean }>(`${API_BASE}/close`, { signal });
	return closable;
}

/** Close the dashboard: its host takes the page away and stops serving it. */
export async function closeDashboard(): Promise<void> {
	const endpoint = `${API_BASE}/close`;
	const res = await fetch(endpoint, { method: "POST", headers: ACTION_HEADERS });
	if (!res.ok) throw new ApiError(res.status, endpoint, await readErrorMessage(res, endpoint));
}

/** Ask the server to start a background sync; progress arrives on the `/api/events` stream. */
export async function requestSync(): Promise<LiveStatus> {
	return fetchJson<LiveStatus>(`${API_BASE}/sync`, { method: "POST" });
}

export async function getFrustrationDashboardStats(
	range: TimeRange = "24h",
	signal?: AbortSignal,
): Promise<FrustrationDashboardStats> {
	return fetchJson<FrustrationDashboardStats>(`${API_BASE}/stats/frustration?range=${encodeURIComponent(range)}`, {
		signal,
	});
}

/** Pre-run cost quote for judging every unjudged message in `range`. */
export async function getFrustrationEstimate(range: TimeRange, signal?: AbortSignal): Promise<FrustrationEstimate> {
	return fetchJson<FrustrationEstimate>(`${API_BASE}/frustration/estimate?range=${encodeURIComponent(range)}`, {
		signal,
	});
}

/** Start the judge run over the unjudged messages in `range`. Spends money. */
export async function startFrustrationRun(range: TimeRange): Promise<FrustrationJobStatus> {
	return fetchJson<FrustrationJobStatus>(`${API_BASE}/frustration/judge?range=${encodeURIComponent(range)}`, {
		method: "POST",
		headers: ACTION_HEADERS,
	});
}

export async function cancelFrustrationRun(): Promise<FrustrationJobStatus> {
	return fetchJson<FrustrationJobStatus>(`${API_BASE}/frustration/cancel`, {
		method: "POST",
		headers: ACTION_HEADERS,
	});
}

export async function getFolderStats(range: TimeRange = "24h", signal?: AbortSignal): Promise<FolderStats[]> {
	return fetchJson<FolderStats[]>(`${API_BASE}/stats/folders?range=${encodeURIComponent(range)}`, { signal });
}

export async function getGainDashboardStats(
	range: TimeRange = "24h",
	project?: string | null,
	signal?: AbortSignal,
): Promise<GainDashboardStats> {
	const params = new URLSearchParams({ range });
	if (project) params.set("project", project);
	return fetchJson<GainDashboardStats>(`${API_BASE}/stats/gain?${params}`, { signal });
}

export async function getSpotlightDashboardStats(
	range: TimeRange = "24h",
	agent: SpotlightAgentScope = "all",
	signal?: AbortSignal,
): Promise<SpotlightDashboardStats> {
	return fetchJson<SpotlightDashboardStats>(
		`${API_BASE}/stats/spotlight?range=${encodeURIComponent(range)}&agent=${encodeURIComponent(agent)}`,
		{ signal },
	);
}

/** One experiment session's context per request, with and without shaping. */
export async function getSpotlightSessionContext(file: string, signal?: AbortSignal): Promise<SpotlightSessionContext> {
	return fetchJson<SpotlightSessionContext>(`${API_BASE}/stats/spotlight/session?file=${encodeURIComponent(file)}`, {
		signal,
	});
}

export async function getToolDashboardStats(
	range: TimeRange = "24h",
	signal?: AbortSignal,
): Promise<ToolDashboardStats> {
	return fetchJson<ToolDashboardStats>(`${API_BASE}/stats/tools?range=${encodeURIComponent(range)}`, { signal });
}

export async function getProviderDashboardStats(
	range: TimeRange = "24h",
	signal?: AbortSignal,
): Promise<ProviderDashboardStats> {
	return fetchJson<ProviderDashboardStats>(`${API_BASE}/stats/providers?range=${encodeURIComponent(range)}`, {
		signal,
	});
}

/** Subscription-window insights (all providers) plus utilization series for `provider` only. */
export async function getProviderWindowStats(
	range: TimeRange,
	provider: string | null,
	signal?: AbortSignal,
): Promise<ProviderWindowStats> {
	const params = new URLSearchParams({ range });
	if (provider !== null) params.set("provider", provider);
	return fetchJson<ProviderWindowStats>(`${API_BASE}/stats/provider-windows?${params}`, { signal });
}

export async function getSessions(limit = 100, q?: string, signal?: AbortSignal): Promise<SessionSummary[]> {
	const params = new URLSearchParams({ limit: String(limit) });
	if (q) params.set("q", q);
	return fetchJson<SessionSummary[]>(`${API_BASE}/sessions?${params}`, { signal });
}

/**
 * Pass the last trace for `file` as `previous` to revalidate it: an unchanged
 * trace resolves to that same object without downloading or parsing the body.
 */
export async function getSessionTrace(
	file: string,
	signal?: AbortSignal,
	previous?: SessionTrace,
): Promise<SessionTrace> {
	// `no-store`: validation is ours (above); the browser cache would only keep a second multi-MB copy.
	return fetchJson<SessionTrace>(
		`${API_BASE}/session/trace?file=${encodeURIComponent(file)}`,
		{ signal, cache: "no-store" },
		previous,
	);
}

/** Fetch one full journal entry for the span drawer. Entries are opaque JSON. */
export function getFingerprintAccounts(signal?: AbortSignal): Promise<FingerprintPage> {
	return fetchJson<FingerprintPage>(`${API_BASE}/fingerprint`, { signal });
}

/** Follow the round this process already has, including one started by an earlier session. */
export function watchFingerprint(onEvent: (event: FingerprintEvent) => void, signal?: AbortSignal): Promise<void> {
	return readFingerprintStream(`${API_BASE}/fingerprint/events`, { method: "GET", signal }, onEvent);
}

/** Stop the round this process is sampling. Closing the page does not call this. */
export async function stopFingerprint(): Promise<{ stopped: boolean }> {
	const endpoint = `${API_BASE}/fingerprint/stop`;
	const res = await fetch(endpoint, { method: "POST", headers: ACTION_HEADERS });
	if (!res.ok) throw new ApiError(res.status, endpoint, await readErrorMessage(res, endpoint));
	return (await res.json()) as { stopped: boolean };
}

/** Read the fingerprint round as it happens. Resolves when the stream closes. */
export async function runFingerprint(
	loginId: string,
	modelId: string,
	onEvent: (event: FingerprintEvent) => void,
	signal?: AbortSignal,
): Promise<void> {
	await readFingerprintStream(
		`${API_BASE}/fingerprint`,
		{
			method: "POST",
			headers: { ...ACTION_HEADERS, "Content-Type": "application/json" },
			body: JSON.stringify({ loginId, modelId }),
			signal,
		},
		onEvent,
	);
}

async function readFingerprintStream(
	endpoint: string,
	init: RequestInit,
	onEvent: (event: FingerprintEvent) => void,
): Promise<void> {
	const res = await fetch(endpoint, init);
	if (!res.ok || !res.body) throw new ApiError(res.status, endpoint, await readErrorMessage(res, endpoint));
	const reader = res.body.getReader();
	const decoder = new TextDecoder();
	let buffer = "";
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		buffer += decoder.decode(value, { stream: true });
		const frames = buffer.split("\n\n");
		buffer = frames.pop() ?? "";
		for (const frame of frames) {
			const event = parseFingerprintEvent(frame);
			if (event) onEvent(event);
		}
	}
}

/** Comment frames (`: keep-alive`) keep the socket up and are not events. */
function parseFingerprintEvent(frame: string): FingerprintEvent | null {
	const line = frame.split("\n").find(item => item.startsWith("data: "));
	if (!line) return null;
	return JSON.parse(line.slice("data: ".length)) as FingerprintEvent;
}

export async function getSessionEntryDetail(
	file: string,
	id: string,
	signal?: AbortSignal,
): Promise<{ entry: unknown }> {
	return fetchJson<{ entry: unknown }>(
		`${API_BASE}/session/entry?file=${encodeURIComponent(file)}&id=${encodeURIComponent(id)}`,
		{ signal },
	);
}
