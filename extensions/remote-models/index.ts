/**
 * remote-models — OMP client extension for the remote-models gateway.
 *
 * One external JSON file, named by OMP_REMOTE_CONFIG, drives everything:
 * provider registration (OpenAI-compatible base URL + token environment
 * variable), optional native Gemini provider (same gateway, `google-
 * generative-ai` wire API), optional `/v1/models` and `/v1beta/models`
 * discovery, optional private-CA / mTLS loopback proxy, and an optional
 * outbound tool bridge (disabled by default).
 *
 * Commands:
 *   /remote-models                     status (OpenAI + Gemini faces)
 *   /remote-models discovery           forced OpenAI model discovery probe
 *   /remote-models bridge [status|connect|disconnect|config]
 *
 * `OMP_REMOTE_STATUS=1` prints the same status report at extension load
 * (stderr + OMP log) for headless `omp -p` checks. Chat history, tool output
 * and credentials stay local; no token or certificate value is ever printed.
 */
import type { ExtensionAPI, ExtensionCommandContext, ProviderConfig } from "@oh-my-pi/pi-coding-agent";
import type { BridgeConfig } from "./src/bridge/config";
import { BridgeManager, type SharedBridge } from "./src/bridge/manager";
import { GEMINI_API, loadRemoteConfigFromEnv, tlsFilesConfigured, type RemoteConfig } from "./src/config";
import { fetchGeminiModelCatalog, ModelDiscovery, resolveDiscoveryKey } from "./src/discovery";
import {
	discoveryCacheKey,
	geminiDiscoveryCacheKey,
	runDiscoveryProbe,
	runDoctor,
	safeUrl,
	type BridgeView,
	type DoctorInputs,
	type GeminiDoctorInputs,
} from "./src/status";
import { tlsProxies, type TlsProxyHandle } from "./src/tls-proxy";

/** Process-wide discovery caches: one OpenAI roster and one Gemini roster per config. */
const discovery = new ModelDiscovery();
const geminiDiscovery = new ModelDiscovery({ flavor: "gemini" });
/** Process-wide bridge sharing: one connection per broker bridge id. */
const bridgeManager = new BridgeManager();
/** The opt-in startup report is emitted once per process, not per subagent. */
let startupReported = false;

/** A shared TLS proxy reference plus its startup failure, if any. */
interface ProxyState {
	handle?: TlsProxyHandle;
	error?: string;
	release?: () => void;
}

/**
 * Start (or join) the loopback TLS proxy when any top-level TLS file is set.
 * The proxy is the only place the CA and client certificate live, so a proxy
 * failure must not degrade into a direct, certificate-less connection.
 */
async function acquireProxy(remoteBaseUrl: string, tls: RemoteConfig["tls"]): Promise<ProxyState> {
	if (!tlsFilesConfigured(tls)) return {};
	try {
		const acquired = await tlsProxies.acquire({
			remoteBaseUrl,
			caFile: tls?.caFile,
			certFile: tls?.certFile,
			keyFile: tls?.keyFile,
		});
		return { handle: acquired.handle, release: acquired.release };
	} catch (error) {
		return { error: error instanceof Error ? error.message : String(error) };
	}
}

/** Effective provider base URL: proxy when TLS files are configured, else direct. */
function effectiveBaseUrlFor(remoteBaseUrl: string, tls: RemoteConfig["tls"], proxy: ProxyState): string | undefined {
	if (proxy.handle) return proxy.handle.baseUrl;
	if (tlsFilesConfigured(tls)) return undefined;
	return remoteBaseUrl;
}

export default async function remoteModelsExtension(pi: ExtensionAPI): Promise<void> {
	const loaded = await loadRemoteConfigFromEnv();
	const config = loaded.config;
	const configError = loaded.error;

	const geminiSection = config?.gemini;
	const geminiConfig = geminiSection?.config;
	const geminiActive = geminiSection?.present === true && geminiSection.enabled && geminiConfig !== undefined;

	// The provider base URLs are fixed at registration time, so the TLS proxies
	// are started in the async factory. The registry shares them across sessions.
	const [proxyState, geminiProxyState] = await Promise.all([
		config ? acquireProxy(config.baseUrl, config.tls) : Promise.resolve<ProxyState>({}),
		geminiActive ? acquireProxy(geminiConfig.baseUrl, config?.tls) : Promise.resolve<ProxyState>({}),
	]);

	const effectiveBaseUrl = config ? effectiveBaseUrlFor(config.baseUrl, config.tls, proxyState) : undefined;
	const geminiEffectiveBaseUrl =
		config && geminiConfig ? effectiveBaseUrlFor(geminiConfig.baseUrl, config.tls, geminiProxyState) : undefined;

	const bridgeSection = config?.bridge;
	const bridgeConfig = bridgeSection?.present ? bridgeSection.config : undefined;

	// Register the providers before any network work beyond the local proxies.
	let providerError: string | undefined;
	if (config && effectiveBaseUrl) {
		try {
			const providerConfig: ProviderConfig = {
				baseUrl: effectiveBaseUrl,
				apiKey: config.tokenEnv,
				api: config.api,
				authHeader: true,
			};
			if (config.models.length > 0) providerConfig.models = config.models;
			if (config.discovery) {
				const baseUrl = effectiveBaseUrl;
				const tokenEnv = config.tokenEnv;
				const cacheKey = discoveryCacheKey(config);
				providerConfig.fetchDynamicModels = async apiKey => {
					// Never throw: OMP treats a rejection as a failed refresh; the
					// discovery layer already falls back to its cache or an empty list.
					const key = resolveDiscoveryKey(apiKey, tokenEnv);
					try {
						const result = await discovery.fetch({ baseUrl, apiKey: key, cacheKey });
						return result.models;
					} catch {
						return [];
					}
				};
			}
			pi.registerProvider(config.provider, providerConfig);
		} catch (error) {
			providerError = error instanceof Error ? error.message : String(error);
		}
	} else if (config && tlsFilesConfigured(config.tls)) {
		providerError = tlsProxyBlocked(proxyState);
	}

	// Optional native Gemini provider on the same gateway. No OpenAI↔Gemini
	// translation: OMP sends Gemini `generateContent` requests as-is.
	let geminiProviderError: string | undefined;
	if (geminiActive && geminiConfig) {
		if (!geminiEffectiveBaseUrl) {
			geminiProviderError = tlsProxyBlocked(geminiProxyState);
		} else {
			try {
				const baseUrl = geminiEffectiveBaseUrl;
				const tokenEnv = geminiConfig.tokenEnv;
				const cacheKey = geminiDiscoveryCacheKey(geminiConfig);
				const staticModels = geminiConfig.models;
				const providerConfig: ProviderConfig = {
					baseUrl,
					apiKey: tokenEnv,
					api: GEMINI_API,
					authHeader: false,
					fetchDynamicModels: async apiKey => {
						// Live `/v1beta/models` first (cached by the discovery layer),
						// then the static configured roster; never rejects.
						const key = resolveDiscoveryKey(apiKey, tokenEnv);
						return fetchGeminiModelCatalog({
							discovery: geminiDiscovery,
							baseUrl,
							apiKey: key,
							cacheKey,
							fallback: staticModels,
						});
					},
				};
				if (staticModels.length > 0) providerConfig.models = staticModels;
				pi.registerProvider(geminiConfig.provider, providerConfig);
			} catch (error) {
				geminiProviderError = error instanceof Error ? error.message : String(error);
			}
		}
	}

	// One shared bridge per process; this session holds a reference only after
	// it actually starts or connects it.
	let sessionBridge: SharedBridge | undefined;
	let bridgeReleased = false;
	const ensureBridge = (): SharedBridge | undefined => {
		if (!bridgeConfig) return undefined;
		if (!sessionBridge) {
			sessionBridge = bridgeManager.acquire(bridgeConfig, {
				info: message => pi.logger.info(message),
				error: message => pi.logger.error(message),
			});
		}
		return sessionBridge;
	};
	const releaseBridge = (): void => {
		if (!sessionBridge || bridgeReleased) return;
		bridgeReleased = true;
		sessionBridge.release();
		sessionBridge = undefined;
	};

	const bridgeView = (): BridgeView => {
		if (!bridgeSection?.present) return { configured: false, enabled: false };
		if (bridgeSection.error) {
			return { configured: true, enabled: bridgeSection.enabled, error: bridgeSection.error };
		}
		if (!bridgeConfig) return { configured: false, enabled: false };
		const live = bridgeManager.peek(bridgeConfig);
		return {
			configured: true,
			enabled: bridgeSection.enabled,
			state: live?.state,
			statusText: live?.statusText(),
		};
	};

	const geminiInputs = (): GeminiDoctorInputs | undefined => {
		if (!config) return undefined;
		const section = config.gemini;
		const gemini = section.config;
		return {
			present: section.present,
			enabled: section.enabled,
			error: section.error,
			provider: gemini?.provider,
			baseUrl: gemini?.baseUrl,
			effectiveBaseUrl: gemini ? effectiveBaseUrlFor(gemini.baseUrl, config.tls, geminiProxyState) : undefined,
			tokenEnv: gemini?.tokenEnv,
			models: gemini?.models ?? [],
			tls: config.tls,
			proxy: geminiProxyState.handle,
			proxyError: geminiProxyState.error,
			registrationError: geminiProviderError,
			discovery: geminiDiscovery,
		};
	};

	const doctorInputs = (): DoctorInputs => ({
		configPath: loaded.configPath,
		config,
		configError,
		providerError,
		effectiveBaseUrl: config ? effectiveBaseUrlFor(config.baseUrl, config.tls, proxyState) : undefined,
		proxy: proxyState.handle,
		proxyError: proxyState.error,
		bridge: bridgeView(),
		gemini: geminiInputs(),
		env: process.env,
		discovery,
	});

	const report = (ctx: ExtensionCommandContext, text: string, type: "info" | "warning" | "error" = "info"): void => {
		if (ctx.hasUI) ctx.ui.notify(text, type);
		try {
			pi.sendMessage(
				{
					customType: "remote-models-status",
					content: text,
					display: true,
					attribution: "user",
					// Local UI/transcript only: status text may include absolute
					// paths, so it must never enter the model context.
					excludeFromContext: true,
				},
				{ triggerTurn: false },
			);
		} catch {
			// A headless host may not expose the message queue.
		}
	};

	const handleBridgeCommand = async (action: string, ctx: ExtensionCommandContext): Promise<void> => {
		if (!bridgeSection?.present) {
			report(
				ctx,
				'remote-models bridge: not configured\n  add an optional "bridge" section to the OMP_REMOTE_CONFIG file (enabled defaults to false)',
			);
			return;
		}
		if (bridgeSection.error) {
			report(
				ctx,
				`remote-models bridge: config error\n  ${bridgeSection.error}\n  fix the bridge section in OMP_REMOTE_CONFIG, then restart OMP`,
				"warning",
			);
			return;
		}
		if (!bridgeConfig) {
			report(ctx, "remote-models bridge: disabled (enabled: false, no bridge settings)");
			return;
		}

		switch (action) {
			case "status": {
				const live = bridgeManager.peek(bridgeConfig);
				report(ctx, live ? live.statusText() : bridgeIdleText(bridgeConfig, bridgeSection.enabled));
				return;
			}
			case "connect":
			case "start": {
				const shared = ensureBridge();
				if (!shared) return;
				shared.bridge.start();
				await Bun.sleep(250);
				report(ctx, shared.bridge.statusText());
				return;
			}
			case "disconnect":
			case "stop": {
				const live = bridgeManager.peek(bridgeConfig) ?? sessionBridge?.bridge;
				if (!live) {
					report(ctx, "remote-models bridge: not connected");
					return;
				}
				live.stop();
				report(ctx, live.statusText());
				return;
			}
			case "config": {
				report(ctx, bridgeConfigText(bridgeConfig, bridgeSection.enabled));
				return;
			}
			default: {
				report(ctx, "Usage: /remote-models bridge [status|connect|disconnect|config]", "warning");
				return;
			}
		}
	};

	pi.registerCommand("remote-models", {
		description: "remote-models gateway: OpenAI/Gemini status, discovery probe, tool bridge control",
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			const sub = parts[0]?.toLowerCase() || "status";
			if (sub === "status") {
				const result = await runDoctor(doctorInputs());
				report(ctx, result.lines.join("\n"), result.ok ? "info" : "warning");
				return;
			}
			if (sub === "discovery") {
				const result = await runDiscoveryProbe(doctorInputs());
				report(ctx, result.lines.join("\n"), result.ok ? "info" : "warning");
				return;
			}
			if (sub === "bridge") {
				await handleBridgeCommand(parts[1]?.toLowerCase() || "status", ctx);
				return;
			}
			report(ctx, "Usage: /remote-models [status|discovery|bridge [status|connect|disconnect|config]]", "warning");
		},
	});

	pi.on("session_start", async () => {
		// enabled: false keeps the bridge off until a person runs
		// `/remote-models bridge connect`.
		if (bridgeConfig && bridgeSection?.enabled) ensureBridge()?.bridge.start();
	});

	pi.on("session_shutdown", async () => {
		releaseBridge();
		for (const state of [proxyState, geminiProxyState]) {
			if (!state.release) continue;
			const release = state.release;
			state.release = undefined;
			release();
		}
	});

	if (process.env.OMP_REMOTE_STATUS === "1" && !startupReported) {
		// Explicit opt-in so a normal session never pays for a startup probe;
		// subagent sessions reuse the process-wide result instead of re-probing.
		startupReported = true;
		try {
			const result = await runDoctor(doctorInputs());
			const text = result.lines.join("\n");
			process.stderr.write(`${text}\n`);
			pi.logger.info(`[remote-models] startup status ${result.ok ? "ok" : "failed"}\n${text}`);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			process.stderr.write(`remote-models status: FAILED\n  ${message}\n`);
			pi.logger.error(`[remote-models] startup status failed: ${message}`);
		}
	}
}

/** Registration error when TLS files are configured but the proxy is down. */
function tlsProxyBlocked(state: ProxyState): string {
	return `TLS proxy unavailable (${state.error ?? "unknown error"}); provider not registered to avoid connecting without the configured CA/client certificate`;
}

/** Status text for a valid bridge config that has not been started in this process. */
function bridgeIdleText(config: BridgeConfig, autoConnect: boolean): string {
	const lines = [
		"remote-models bridge: stopped",
		`  url: ${safeUrl(config.url)}`,
		`  bridge id: ${config.bridgeId ?? "(generated per process)"}`,
		`  token env: ${config.tokenEnv} (${process.env[config.tokenEnv] ? "set" : "missing"})`,
		`  auto connect: ${autoConnect ? "yes" : "no"}`,
		`  allowlist: ${config.allowlist.join(", ")}`,
		`  cwd root: ${config.cwdRoot}`,
	];
	lines.push("  note: /remote-models bridge connect starts it for this process");
	return lines.join("\n");
}

/** Local bridge policy summary; never includes the token value. */
function bridgeConfigText(config: BridgeConfig, enabled: boolean): string {
	const lines = [
		"remote-models bridge config",
		`  enabled: ${enabled ? "yes" : "no"}`,
		`  url: ${safeUrl(config.url)}`,
		`  bridge id: ${config.bridgeId ?? "(generated per process)"}`,
		`  token env: ${config.tokenEnv} (${process.env[config.tokenEnv] ? "set" : "missing"})`,
		`  allowlist: ${config.allowlist.join(", ")}`,
		`  cwd root: ${config.cwdRoot}`,
		`  safe path: ${config.safePath}`,
		`  timeouts: ${config.defaultTimeoutMs} ms default, ${config.maxTimeoutMs} ms max`,
		`  output cap: ${config.maxOutputBytes} bytes`,
		`  concurrency: ${config.maxConcurrentJobs}`,
		`  audit log: ${config.auditLog ?? "disabled"}`,
		`  env allowlist: ${config.envAllowlist.length > 0 ? config.envAllowlist.join(", ") : "(none)"}`,
		`  tls: ${
			config.tls
				? `${config.tls.caFile ?? "system trust"} (rejectUnauthorized: ${config.tls.rejectUnauthorized !== false})`
				: "system trust"
		}`,
		`  reconnect: ${config.reconnectMinMs}..${config.reconnectMaxMs} ms`,
	];
	return lines.join("\n");
}
