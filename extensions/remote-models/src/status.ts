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
		return { name: "bridge", ok: true, detail: "not configured (enabled defaults to false)" };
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
