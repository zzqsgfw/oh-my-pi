/**
 * Read-only status formatting for the remote-models client extension.
 *
 * The runtime owns every check; this module renders its snapshot for
 * `/remote-models status` and the opt-in `OMP_REMOTE_STATUS=1` startup
 * summary. Output is derived from the inventory and the process environment:
 * token values, certificate contents and certificate paths never appear.
 * Relay-provided strings are sanitized before they reach the terminal.
 */
import type { RemoteTlsConfig } from "./config";
import { sanitizeRelayText } from "./bridge/sanitize";
import type { RuntimeModelsView, RuntimeStatusView, RuntimeTokenView } from "./runtime";

export interface RuntimeStatusReport {
	ok: boolean;
	lines: string[];
}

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

/** Presence-only TLS description: no certificate contents or file paths. */
export function tlsSummary(tls: RemoteTlsConfig | undefined): string {
	const ca = tls?.caFile !== undefined;
	const mtls = tls?.certFile !== undefined && tls?.keyFile !== undefined;
	if (!ca && !mtls) return "system trust; no client certificate";
	return `${ca ? "CA configured" : "system CA"}; ${
		mtls ? "client certificate configured (mTLS)" : "no client certificate (gateway mTLS would be rejected)"
	}`;
}

/** Overall health of the runtime snapshot: issues and per-remote failures. */
export function runtimeStatusOk(view: RuntimeStatusView): boolean {
	// Optional-section warnings stay visible but never fail the runtime.
	if (view.issues.some(issue => issue.severity !== "warning")) return false;
	if (view.lastError !== undefined) return false;
	return view.remotes.every(remote => remoteFailures(remote).length === 0);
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
		if (view.lastError !== undefined) lines.push(`  last error: ${sanitizeRelayText(view.lastError, 500)}`);
		return { ok, lines };
	}

	const filter = options.remote;
	const selected = filter === undefined ? view.remotes : view.remotes.filter(remote => remote.id === filter);
	const ok = runtimeStatusOk(view) && (filter === undefined || selected.length > 0);
	const scope = filter === undefined ? `${view.remotes.length} remote(s)` : filter;
	lines.push(`remote-models status: ${ok ? "OK" : "FAILED"} (${scope})`);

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

function remoteSummaryText(remote: RuntimeStatusView["remotes"][number]): string {
	const parts = [`provider ${remote.provider}`];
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

function remoteDetailLines(remote: RuntimeStatusView["remotes"][number]): string[] {
	const lines: string[] = [];
	lines.push(`  remote: ${remote.id}`);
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

function remoteFailures(remote: RuntimeStatusView["remotes"][number]): string[] {
	const failures = new Set<string>();
	if (remote.staleError !== undefined) failures.add(remote.staleError);
	if (remote.token.error !== undefined) failures.add(remote.token.error);
	else if (remote.token.source !== "none" && !remote.token.set)
		failures.add(`${tokenSourceLabel(remote.token)} is not set`);
	if (remote.providerError !== undefined) failures.add(remote.providerError);
	if (remote.proxyError !== undefined) failures.add(remote.proxyError);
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

function bridgeBrief(bridge: RuntimeStatusView["remotes"][number]["bridge"]): string {
	if (bridge.error !== undefined) return "bridge error";
	if (!bridge.configured) {
		return bridge.enabled ? "bridge not configured (needs url + tools token)" : "bridge disabled (needs url + tools token)";
	}
	const suffix = bridge.permissive === true ? " (permissive)" : "";
	if (bridge.paused) return `bridge paused${suffix}`;
	return `bridge ${sanitizeRelayText(bridge.state ?? "idle", 40)}${suffix}`;
}

function proxyDetail(proxy: NonNullable<RuntimeStatusView["remotes"][number]["proxy"]>): string {
	const parts = [`listening on 127.0.0.1:${proxy.port}`];
	parts.push(proxy.mtls ? "client certificate configured (mTLS)" : "no client certificate");
	parts.push(`${proxy.requests} request(s), ${proxy.failures} failure(s)`);
	if (proxy.lastFailure !== undefined) parts.push(`last failure: ${proxy.lastFailure}`);
	return parts.join("; ");
}
