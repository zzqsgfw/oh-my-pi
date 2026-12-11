/**
 * Read-only status/doctor for the remote-models client extension.
 *
 * Everything is derived at runtime from OMP_REMOTE_CONFIG and the process
 * environment. The gateway token is never read into the report; checks only
 * report whether its environment variable is set. Network probes use only the
 * configured base URL (remote, or the local TLS proxy), do not follow
 * redirects, and reduce failures to a coarse reason so a URL or body cannot
 * leak. TLS checks report presence only — never certificate contents or paths.
 *
 * The report covers both faces of the extension: the OpenAI-compatible
 * provider and the optional native Gemini provider (base URL, proxy,
 * CA/mTLS mode, model count, health).
 */
import type { ProviderModelConfig } from "@oh-my-pi/pi-coding-agent";
import type { GeminiConfig, RemoteConfig, RemoteTlsConfig } from "./config";
import { tlsFilesConfigured } from "./config";
import type { DiscoveryResult, ModelDiscovery } from "./discovery";
import type { TlsProxyHandle } from "./tls-proxy";
import { sanitizeRelayText } from "./bridge/sanitize";
import type { RemoteStatusView, RuntimeModelsView, RuntimeStatusView, RuntimeTokenView } from "./runtime";

export interface BridgeView {
	configured: boolean;
	enabled: boolean;
	/** Live RemoteBridge state, when a shared bridge exists in this process. */
	state?: string;
	error?: string;
	statusText?: string;
}

/** Status inputs for the optional native Gemini provider. */
export interface GeminiDoctorInputs {
	present: boolean;
	enabled: boolean;
	/** Section parse error, when `gemini` is malformed. */
	error?: string;
	provider?: string;
	/** Configured remote base URL (`<origin>/v1beta`). */
	baseUrl?: string;
	/** Effective provider base URL (local TLS proxy when active). */
	effectiveBaseUrl?: string;
	tokenEnv?: string;
	/** Static configured models; discovery falls back to these. */
	models: ProviderModelConfig[];
	/** Shared top-level TLS files. */
	tls?: RemoteTlsConfig;
	proxy?: TlsProxyHandle;
	proxyError?: string;
	/** Provider registration failure, if any. */
	registrationError?: string;
	/** Gemini-flavored discovery instance. */
	discovery?: ModelDiscovery;
}

export interface DoctorInputs {
	configPath?: string;
	config?: RemoteConfig;
	configError?: string;
	providerError?: string;
	/** Remote base URL, or the local proxy base when the TLS proxy is active. */
	effectiveBaseUrl?: string;
	proxy?: TlsProxyHandle;
	proxyError?: string;
	bridge: BridgeView;
	gemini?: GeminiDoctorInputs;
	env?: Record<string, string | undefined>;
	discovery: ModelDiscovery;
	fetchImpl?: typeof fetch;
	timeoutMs?: number;
}

export interface DoctorCheck {
	name: string;
	ok: boolean;
	detail: string;
}

export interface DoctorReport {
	ok: boolean;
	checks: DoctorCheck[];
	lines: string[];
}

export interface ProbeReport {
	ok: boolean;
	lines: string[];
}

const DEFAULT_TIMEOUT_MS = 3_000;
const MAX_REPORTED_MODEL_IDS = 8;
const MAX_DISCOVERY_MODEL_IDS = 20;
const MAX_MODEL_ID_LENGTH = 48;

/** URL safe to print: credentials, query and fragment are dropped. */
export function safeUrl(value: string): string {
	try {
		const url = new URL(value);
		url.username = "";
		url.password = "";
		url.search = "";
		url.hash = "";
		return url.toString();
	} catch {
		return "<invalid-url>";
	}
}

/** Cache namespace per external config, so unrelated configs never share a roster. */
export function discoveryCacheKey(config: Pick<RemoteConfig, "baseUrl" | "tokenEnv">): string {
	return `${config.baseUrl}\n${config.tokenEnv}`;
}

/** Gemini roster cache namespace; kept apart from the OpenAI roster. */
export function geminiDiscoveryCacheKey(config: Pick<GeminiConfig, "baseUrl" | "tokenEnv">): string {
	return `${config.baseUrl}\n${config.tokenEnv}\ngemini`;
}

/** Presence-only TLS description: no certificate contents or file paths. */
export function tlsSummary(tls: RemoteTlsConfig | undefined): string {
	const ca = tls?.caFile !== undefined;
	const mtls = tls?.certFile !== undefined && tls?.keyFile !== undefined;
	if (!ca && !mtls) return "system trust; no client certificate";
	return `${ca ? "CA configured" : "system CA"}; ${
		mtls ? "client certificate configured (mTLS)" : "no client certificate (gateway mTLS would be rejected)"
	}`;
}

export async function runDoctor(inputs: DoctorInputs, options: { force?: boolean } = {}): Promise<DoctorReport> {
	const env = inputs.env ?? process.env;
	const fetchImpl = inputs.fetchImpl ?? fetch;
	const timeoutMs = inputs.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const checks: DoctorCheck[] = [];

	checks.push(
		inputs.configPath
			? { name: "config-env", ok: true, detail: "OMP_REMOTE_CONFIG is set" }
			: { name: "config-env", ok: false, detail: "OMP_REMOTE_CONFIG is not set" },
	);

	const config = inputs.config;
	if (!config) {
		checks.push({ name: "config-json", ok: false, detail: inputs.configError ?? "config did not load" });
		return buildReport(checks);
	}
	checks.push({
		name: "config-json",
		ok: true,
		detail: inputs.configPath ?? "(from OMP_REMOTE_CONFIG)",
	});
	checks.push({ name: "provider", ok: true, detail: config.provider });
	checks.push({ name: "baseUrl", ok: true, detail: safeUrl(config.baseUrl) });
	checks.push({ name: "api", ok: true, detail: config.api });

	const token = env[config.tokenEnv]?.trim();
	checks.push(
		token
			? { name: "token", ok: true, detail: `${config.tokenEnv} is set (value redacted)` }
			: { name: "token", ok: false, detail: `${config.tokenEnv} is not set` },
	);

	if (inputs.providerError) {
		checks.push({ name: "provider-register", ok: false, detail: inputs.providerError });
	}

	const baseUrl = inputs.effectiveBaseUrl;
	if (baseUrl) {
		checks.push(await probeHealthz(baseUrl, fetchImpl, timeoutMs));
	} else {
		checks.push({ name: "server-healthz", ok: false, detail: "skipped: no effective baseUrl" });
	}

	if (config.discovery) {
		if (!baseUrl) {
			checks.push({ name: "models", ok: false, detail: "skipped: no effective baseUrl" });
		} else {
			const result = await inputs.discovery.fetch({
				baseUrl,
				apiKey: token,
				cacheKey: discoveryCacheKey(config),
				force: options.force,
			});
			checks.push(describeModels(result, "models"));
		}
	} else {
		const ids = config.models.slice(0, MAX_REPORTED_MODEL_IDS).map(model => printableModelId(model.id));
		const suffix = config.models.length > MAX_REPORTED_MODEL_IDS ? ", ..." : "";
		checks.push({
			name: "models",
			ok: true,
			detail: `discovery off; ${config.models.length} static model(s)${ids.length > 0 ? `: ${ids.join(", ")}${suffix}` : ""}`,
		});
	}

	// Built after the probes so the proxy stats include any TLS handshake
	// failure they just observed (e.g. a gateway that requires mTLS).
	checks.push(describeTlsProxy(config.tls, inputs.proxy, inputs.proxyError, "tls-proxy"));

	if (inputs.gemini) {
		checks.push(...(await describeGemini(inputs.gemini, env, fetchImpl, timeoutMs, options.force === true)));
	}

	checks.push(describeBridge(inputs.bridge));

	return buildReport(checks);
}

/** Forced discovery probe for `/remote-models discovery`. */
export async function runDiscoveryProbe(inputs: DoctorInputs): Promise<ProbeReport> {
	const config = inputs.config;
	if (!config) {
		return {
			ok: false,
			lines: [
				"remote-models discovery: FAILED",
				`  config: ${inputs.configError ?? "not loaded"}`,
				"  fix: point OMP_REMOTE_CONFIG at the external JSON config and restart OMP",
			],
		};
	}
	const baseUrl = inputs.effectiveBaseUrl;
	if (!baseUrl) {
		return { ok: false, lines: ["remote-models discovery: FAILED", "  baseUrl: unavailable"] };
	}

	const env = inputs.env ?? process.env;
	const token = env[config.tokenEnv]?.trim();
	const result = await inputs.discovery.fetch({
		baseUrl,
		apiKey: token,
		cacheKey: discoveryCacheKey(config),
		force: true,
	});

	const ok = result.error === undefined;
	const lines = [`remote-models discovery: ${ok ? "OK" : "FAILED"}`];
	lines.push(`  baseUrl: ${safeUrl(baseUrl)}`);
	lines.push(`  token: ${token ? `${config.tokenEnv} is set (value redacted)` : `${config.tokenEnv} is not set`}`);
	lines.push(`  models: ${result.models.length}${result.fromCache ? " (cached fallback)" : ""}`);
	if (result.error) lines.push(`  error: ${result.error}`);
	const cap = Math.min(result.models.length, MAX_DISCOVERY_MODEL_IDS);
	for (let index = 0; index < cap; index++) {
		const model = result.models[index]!;
		lines.push(
			`  - ${printableModelId(model.id)} (context ${model.contextWindow}, max ${model.maxTokens}, input ${model.input.join("+")})`,
		);
	}
	if (result.models.length > cap) lines.push(`  ... ${result.models.length - cap} more`);
	return { ok, lines };
}

/** TLS proxy / CA / mTLS presence check. Never prints certificate paths. */
function describeTlsProxy(
	tls: RemoteTlsConfig | undefined,
	proxy: TlsProxyHandle | undefined,
	proxyError: string | undefined,
	name: string,
): DoctorCheck {
	if (!tlsFilesConfigured(tls)) {
		return { name, ok: true, detail: `not configured; direct TLS (${tlsSummary(tls)})` };
	}
	if (!proxy) {
		return {
			name,
			ok: false,
			detail: proxyError ?? "TLS files are configured but the proxy is not running",
		};
	}
	const stats = proxy.stats();
	const parts = [
		`listening on 127.0.0.1:${proxy.port}`,
		tlsSummary(tls),
		`${stats.requests} request(s), ${stats.failures} failure(s)`,
	];
	if (stats.lastFailure) parts.push(`last failure: ${stats.lastFailure}`);
	return { name, ok: true, detail: parts.join("; ") };
}

async function describeGemini(
	gemini: GeminiDoctorInputs,
	env: Record<string, string | undefined>,
	fetchImpl: typeof fetch,
	timeoutMs: number,
	force: boolean,
): Promise<DoctorCheck[]> {
	const checks: DoctorCheck[] = [];
	if (!gemini.present) {
		checks.push({ name: "gemini", ok: true, detail: "not configured" });
		return checks;
	}
	if (gemini.error) {
		checks.push({ name: "gemini", ok: false, detail: gemini.error });
		return checks;
	}
	if (!gemini.enabled) {
		checks.push({ name: "gemini", ok: true, detail: "configured but disabled (enabled: false)" });
		return checks;
	}

	checks.push({ name: "gemini", ok: true, detail: `enabled (${gemini.provider ?? "remote-gemini"})` });
	if (gemini.baseUrl) checks.push({ name: "gemini-baseUrl", ok: true, detail: safeUrl(gemini.baseUrl) });

	const token = gemini.tokenEnv ? env[gemini.tokenEnv]?.trim() : undefined;
	if (gemini.tokenEnv) {
		checks.push(
			token
				? { name: "gemini-token", ok: true, detail: `${gemini.tokenEnv} is set (value redacted)` }
				: { name: "gemini-token", ok: false, detail: `${gemini.tokenEnv} is not set` },
		);
	}

	if (gemini.registrationError) {
		checks.push({ name: "gemini-register", ok: false, detail: gemini.registrationError });
	}

	if (gemini.discovery && gemini.effectiveBaseUrl && gemini.baseUrl && gemini.tokenEnv) {
		const result = await gemini.discovery.fetch({
			baseUrl: gemini.effectiveBaseUrl,
			apiKey: token,
			cacheKey: geminiDiscoveryCacheKey({ baseUrl: gemini.baseUrl, tokenEnv: gemini.tokenEnv }),
			force,
		});
		const check = describeModels(result, "gemini-models");
		if (result.error && gemini.models.length > 0) {
			check.detail += `; ${gemini.models.length} static fallback(s)`;
		}
		checks.push(check);
	} else {
		const ids = gemini.models.slice(0, MAX_REPORTED_MODEL_IDS).map(model => printableModelId(model.id));
		const suffix = gemini.models.length > MAX_REPORTED_MODEL_IDS ? ", ..." : "";
		checks.push({
			name: "gemini-models",
			ok: true,
			detail: `${gemini.models.length} static model(s)${ids.length > 0 ? `: ${ids.join(", ")}${suffix}` : ""}`,
		});
	}

	if (gemini.effectiveBaseUrl) {
		const health = await probeHealthz(gemini.effectiveBaseUrl, fetchImpl, timeoutMs);
		checks.push({ ...health, name: "gemini-healthz" });
	} else {
		checks.push({ name: "gemini-healthz", ok: false, detail: "skipped: no effective baseUrl" });
	}

	checks.push(describeTlsProxy(gemini.tls, gemini.proxy, gemini.proxyError, "gemini-tls"));
	return checks;
}

function describeModels(result: DiscoveryResult, name: string): DoctorCheck {
	if (result.error) {
		return {
			name,
			ok: false,
			detail:
				result.models.length > 0
					? `${result.error}; serving ${result.models.length} cached model(s)`
					: result.error,
		};
	}
	const ids = result.models.slice(0, MAX_REPORTED_MODEL_IDS).map(model => printableModelId(model.id));
	const suffix = result.models.length > MAX_REPORTED_MODEL_IDS ? ", ..." : "";
	return {
		name,
		ok: true,
		detail: `${result.models.length} model(s)${result.fromCache ? " (cached)" : ""}${ids.length > 0 ? `: ${ids.join(", ")}${suffix}` : ""}`,
	};
}

function describeBridge(view: BridgeView): DoctorCheck {
	if (!view.configured) {
		return { name: "bridge", ok: true, detail: "not configured (needs bridge.url and a tools token; it will not auto-connect)" };
	}
	if (view.error) {
		return { name: "bridge", ok: false, detail: view.error };
	}
	if (view.statusText) {
		const first = view.statusText.split("\n")[0] ?? "bridge";
		return { name: "bridge", ok: view.state !== "error", detail: first };
	}
	return {
		name: "bridge",
		ok: true,
		detail: view.enabled ? "enabled, not started in this process" : "configured but disabled (enabled: false)",
	};
}

async function probeHealthz(baseUrl: string, fetchImpl: typeof fetch, timeoutMs: number): Promise<DoctorCheck> {
	let url: string;
	try {
		url = new URL("/healthz", baseUrl).toString();
	} catch {
		return { name: "server-healthz", ok: false, detail: "skipped: baseUrl is not a valid URL" };
	}
	try {
		const response = await fetchImpl(url, {
			method: "GET",
			redirect: "manual",
			signal: AbortSignal.timeout(timeoutMs),
		});
		try {
			await response.body?.cancel();
		} catch {
			// Health bodies carry nothing this doctor needs.
		}
		return {
			name: "server-healthz",
			ok: response.status >= 200 && response.status < 300,
			detail: `${safeUrl(url)} -> HTTP ${response.status}`,
		};
	} catch (error) {
		return { name: "server-healthz", ok: false, detail: `${safeUrl(url)} -> ${failureReason(error)}` };
	}
}

function failureReason(error: unknown): string {
	const candidate = error as { name?: string; cause?: { code?: string } } | undefined;
	if (candidate?.name === "TimeoutError" || candidate?.name === "AbortError") return "timeout";
	const code = candidate?.cause?.code;
	return code ? `unreachable (${code})` : "unreachable";
}

function printableModelId(value: string): string {
	// Strip control characters so a hostile gateway cannot inject terminal escapes.
	const cleaned = value.replace(/[^\x20-\x7e]/g, "?").slice(0, MAX_MODEL_ID_LENGTH);
	return cleaned.length > 0 ? cleaned : "?";
}

function buildReport(checks: DoctorCheck[]): DoctorReport {
	const ok = checks.every(check => check.ok);
	const lines = [
		`remote-models status: ${ok ? "OK" : "FAILED"}`,
		...checks.map(check => `  ${check.ok ? "ok  " : "FAIL"} ${check.name}: ${check.detail}`),
	];
	return { ok, checks, lines };
}

// ---------------------------------------------------------------------------
// Multi-remote runtime status
// ---------------------------------------------------------------------------

export interface RuntimeStatusReport {
	ok: boolean;
	lines: string[];
}

/** Overall health of the runtime snapshot: issues and per-remote failures. */
export function runtimeStatusOk(view: RuntimeStatusView): boolean {
	// Optional-section warnings stay visible but never fail the runtime.
	if (view.issues.some(issue => issue.severity !== "warning")) return false;
	if (view.lastError !== undefined) return false;
	return view.remotes.every(remote => remoteFailures(remote).length === 0);
}

function legacyNoticeLines(view: RuntimeStatusView): string[] {
	const lines: string[] = [];
	if (view.legacyIgnoredPath !== undefined) {
		lines.push(
			`  note: legacy OMP_REMOTE_CONFIG (${sanitizeRelayText(view.legacyIgnoredPath, 200)}) is ignored because remotes/*.json exists; migrate it to remotes/<id>.json or delete the legacy file`,
		);
	}
	if (view.legacyFallbackWarning !== undefined) {
		lines.push(`  WARN ${sanitizeRelayText(view.legacyFallbackWarning, 400)}`);
	}
	return lines;
}

/**
 * `/remote-models status [remote]`. Without a filter this is one compact line
 * per remote; with a filter (or `detail`) it expands that remote into the
 * full provider/endpoint/token/TLS/model/bridge view. Token values and
 * certificate paths never appear.
 */
export function formatRuntimeStatus(
	view: RuntimeStatusView,
	options: { remote?: string; detail?: boolean } = {},
): RuntimeStatusReport {
	const lines: string[] = [];
	if (view.remotes.length === 0 && view.issues.length === 0) {
		const ok = runtimeStatusOk(view);
		lines.push(`remote-models status: ${ok ? "OK" : "FAILED"}`);
		lines.push(
			"  no remotes configured; run /remote-models connect <ssh-alias|user@host|https://host> or add a JSON file under the remote home's remotes/ directory",
		);
		if (view.legacy) lines.push("  source: legacy OMP_REMOTE_CONFIG");
		lines.push(...legacyNoticeLines(view));
		if (view.lastError !== undefined) lines.push(`  last error: ${sanitizeRelayText(view.lastError, 500)}`);
		return { ok, lines };
	}

	const filter = options.remote;
	const selected = filter === undefined ? view.remotes : view.remotes.filter(remote => remote.id === filter);
	const ok = runtimeStatusOk(view) && (filter === undefined || selected.length > 0);
	const scope = filter === undefined ? `${view.remotes.length} remote(s)` : filter;
	lines.push(`remote-models status: ${ok ? "OK" : "FAILED"} (${scope})`);
	if (view.legacy) lines.push("  source: legacy OMP_REMOTE_CONFIG");
	lines.push(...legacyNoticeLines(view));

	if (filter !== undefined && selected.length === 0) {
		lines.push(`  remote "${filter}" does not exist`);
	}

	const detail = options.detail === true || filter !== undefined;
	for (const remote of selected) {
		if (detail) {
			lines.push(...remoteDetailLines(remote));
		} else {
			lines.push(`  ${remote.id}: ${remoteSummaryText(remote)}`);
			for (const reason of remoteFailures(remote)) lines.push(`        reason: ${reason}`);
		}
	}

	const reselect = detail ? (selected.some(remote => remote.reselect) ? view.reselect : []) : view.reselect;
	for (const provider of reselect)
		lines.push(`  note: provider "${provider}" changed; reselect the model in this session`);
	for (const issue of view.issues) {
		const label = issue.severity === "warning" ? "WARN" : "FAIL";
		lines.push(`  ${label} inventory ${sanitizeRelayText(issue.file, 200)}: ${sanitizeRelayText(issue.error, 500)}`);
	}
	if (view.lastError !== undefined && view.issues.length === 0) {
		lines.push(`  last error: ${sanitizeRelayText(view.lastError, 500)}`);
	}
	if (view.appliedAt !== undefined) lines.push(`  applied: ${new Date(view.appliedAt).toISOString()}`);
	lines.push(`  watcher: ${view.watcherActive ? "active" : "inactive"}`);
	return { ok, lines };
}

/**
 * Compact multi-remote summary for the opt-in `OMP_REMOTE_STATUS=1` startup
 * report. No network probes: counts are the cached/static rosters.
 */
export function formatStartupStatus(view: RuntimeStatusView): RuntimeStatusReport {
	const ok = runtimeStatusOk(view);
	const lines = [`remote-models: ${view.remotes.length} remote(s) ${ok ? "OK" : "DEGRADED"}`];
	for (const remote of view.remotes) lines.push(`  ${remote.id}: ${remoteSummaryText(remote)}`);
	lines.push(...legacyNoticeLines(view));
	for (const provider of view.reselect) lines.push(`  note: provider "${provider}" changed; reselect the model`);
	for (const issue of view.issues) {
		const label = issue.severity === "warning" ? "WARN" : "FAIL";
		lines.push(`  ${label} inventory ${sanitizeRelayText(issue.file, 200)}: ${sanitizeRelayText(issue.error, 500)}`);
	}
	if (view.lastError !== undefined && view.issues.length === 0) {
		lines.push(`  last error: ${sanitizeRelayText(view.lastError, 500)}`);
	}
	return { ok, lines };
}

function remoteSummaryText(remote: RemoteStatusView): string {
	const parts = [`provider ${remote.provider}`];
	if (remote.gemini !== undefined) parts.push(`gemini ${remote.gemini.provider}`);
	parts.push(safeUrl(remote.endpoint));
	parts.push(tokenBrief(remote.token));
	parts.push(`${remote.models.cached + remote.models.static} model(s)`);
	parts.push(bridgeBrief(remote.bridge));
	if (remote.permissionWarnings !== undefined && remote.permissionWarnings.length > 0) {
		parts.push(`${remote.permissionWarnings.length} permission warning(s)`);
	}
	const failures = remoteFailures(remote);
	return `${failures.length > 0 ? "FAIL " : ""}${parts.join("; ")}`;
}

function remoteDetailLines(remote: RemoteStatusView): string[] {
	const lines: string[] = [];
	lines.push(`  remote: ${remote.id} (${remote.source})`);
	lines.push(`  provider: ${remote.provider}`);
	lines.push(`  endpoint: ${safeUrl(remote.endpoint)}`);
	if (remote.effectiveEndpoint !== undefined) {
		lines.push(`  effective endpoint: ${safeUrl(remote.effectiveEndpoint)}`);
	}
	lines.push(`  token: ${tokenDetail(remote.token)}`);
	lines.push(`  tls: ${tlsSummary(remote.tls)}`);
	if (remote.proxy !== undefined) lines.push(`  tls proxy: ${proxyDetail(remote.proxy)}`);
	if (remote.proxyError !== undefined) lines.push(`  FAIL tls proxy: ${remote.proxyError}`);
	if (remote.providerError !== undefined) lines.push(`  FAIL provider: ${remote.providerError}`);
	lines.push(`  models: ${modelsDetail(remote.models)}`);
	if (remote.gemini !== undefined) {
		const gemini = remote.gemini;
		lines.push(`  gemini provider: ${gemini.provider}`);
		lines.push(`    endpoint: ${safeUrl(gemini.endpoint)}`);
		if (gemini.effectiveEndpoint !== undefined) {
			lines.push(`    effective endpoint: ${safeUrl(gemini.effectiveEndpoint)}`);
		}
		lines.push(`    token: ${tokenDetail(gemini.token)}`);
		if (gemini.proxy !== undefined) lines.push(`    tls proxy: ${proxyDetail(gemini.proxy)}`);
		if (gemini.proxyError !== undefined) lines.push(`    FAIL tls proxy: ${gemini.proxyError}`);
		if (gemini.error !== undefined) lines.push(`    FAIL provider: ${gemini.error}`);
		lines.push(`    models: ${modelsDetail(gemini.models)}`);
	}
	lines.push(`  bridge: ${bridgeBrief(remote.bridge)}`);
	if (!remote.bridge.configured) {
		lines.push(
			remote.bridge.enabled
				? "    note: bridge needs bridge.url and a tools token (bridge.tokenEnv or bridge.tokenFile); it will not auto-connect"
				: "    note: bridge disabled; needs bridge.url and a tools token before it can auto-connect",
		);
	}
	if (remote.bridge.tokenSource !== undefined) {
		lines.push(
			`    token: ${remote.bridge.tokenSource} (${remote.bridge.tokenSet ? "set" : "missing"}; edge tools token, separate from the model token)`,
		);
	}
	if (remote.bridge.permissive === true) {
		lines.push("    policy: permissive (no allowlist, no cwdRoot)");
	}
	lines.push(`    paused: ${remote.bridge.paused ? "yes (new jobs blocked)" : "no"}`);
	if (remote.bridge.statusText !== undefined) {
		for (const line of remote.bridge.statusText.split("\n")) {
			lines.push(`    ${sanitizeRelayText(line, 500)}`);
		}
	}
	if (remote.bridge.error !== undefined) {
		lines.push(`  FAIL bridge: ${sanitizeRelayText(remote.bridge.error, 500)}`);
	}
	if (remote.permissionWarnings !== undefined) {
		for (const warning of remote.permissionWarnings) lines.push(`  WARN permissions: ${warning}`);
	}
	if (remote.staleError !== undefined) {
		lines.push(`  FAIL reload: ${sanitizeRelayText(remote.staleError, 500)} (previous configuration kept)`);
	}
	if (remote.reselect) lines.push("  note: provider/model set changed; reselect the model in this session");
	return lines;
}

function remoteFailures(remote: RemoteStatusView): string[] {
	const failures = new Set<string>();
	if (remote.staleError !== undefined) failures.add(remote.staleError);
	if (remote.token.error !== undefined) failures.add(remote.token.error);
	else if (remote.token.source !== "none" && !remote.token.set)
		failures.add(`${tokenSourceLabel(remote.token)} is not set`);
	if (remote.providerError !== undefined) failures.add(remote.providerError);
	if (remote.proxyError !== undefined) failures.add(remote.proxyError);
	if (remote.gemini !== undefined) {
		const gemini = remote.gemini;
		if (gemini.token.error !== undefined) failures.add(gemini.token.error);
		else if (gemini.token.source !== "none" && !gemini.token.set) {
			failures.add(`${tokenSourceLabel(gemini.token)} is not set`);
		}
		if (gemini.proxyError !== undefined) failures.add(gemini.proxyError);
		if (gemini.error !== undefined) failures.add(gemini.error);
	}
	if (remote.bridge.error !== undefined) failures.add(sanitizeRelayText(remote.bridge.error, 500));
	else if (remote.bridge.state === "error") {
		failures.add(sanitizeRelayText(remote.bridge.statusText?.split("\n")[0] ?? "bridge is in an error state", 300));
	}
	return [...failures];
}

function tokenSourceLabel(token: RuntimeTokenView): string {
	if (token.source === "env") return token.envName ?? "token environment variable";
	if (token.source === "file") return "tokenFile";
	return "token";
}

function tokenBrief(token: RuntimeTokenView): string {
	if (token.error !== undefined) return "token error";
	if (token.source === "none") return "no token";
	return `${tokenSourceLabel(token)} ${token.set ? "set" : "missing"}`;
}

function tokenDetail(token: RuntimeTokenView): string {
	if (token.error !== undefined) return `error (${token.error})`;
	if (token.source === "none") return "not configured";
	return `${tokenSourceLabel(token)} is ${token.set ? "set" : "missing"} (value redacted)`;
}

function modelsDetail(models: RuntimeModelsView): string {
	const parts: string[] = [];
	parts.push(models.discovery ? "discovery on" : "discovery off");
	parts.push(`${models.cached} cached`);
	if (models.static > 0) parts.push(`${models.static} static`);
	return parts.join("; ");
}

function bridgeBrief(bridge: RemoteStatusView["bridge"]): string {
	if (bridge.error !== undefined) return "bridge error";
	if (!bridge.configured) {
		return bridge.enabled ? "bridge not configured (needs url + tools token)" : "bridge disabled (needs url + tools token)";
	}
	const suffix = bridge.permissive === true ? " (permissive)" : "";
	if (bridge.paused) return `bridge paused${suffix}`;
	return `bridge ${sanitizeRelayText(bridge.state ?? "idle", 40)}${suffix}`;
}

function proxyDetail(proxy: NonNullable<RemoteStatusView["proxy"]>): string {
	const parts = [`listening on 127.0.0.1:${proxy.port}`];
	parts.push(proxy.mtls ? "client certificate configured (mTLS)" : "no client certificate");
	parts.push(`${proxy.requests} request(s), ${proxy.failures} failure(s)`);
	if (proxy.lastFailure !== undefined) parts.push(`last failure: ${proxy.lastFailure}`);
	return parts.join("; ");
}
