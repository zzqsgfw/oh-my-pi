import { describe, expect, test } from "bun:test";
import type { RemoteStatusView, RuntimeStatusView } from "../src/runtime";
import {
	formatRuntimeStatus,
	formatStartupStatus,
	runtimeStatusOk,
	safeUrl,
	tlsSummary,
} from "../src/status";

function remote(overrides: Partial<RemoteStatusView> = {}): RemoteStatusView {
	return {
		id: "uk",
		provider: "uk",
		endpoint: "https://gateway.example",
		tls: undefined,
		token: { source: "env", envName: "REMOTE_TOKEN", set: true },
		models: { discovery: true, static: 0, cached: 2 },
		bridge: { configured: false, enabled: true, paused: false },
		reselect: false,
		...overrides,
	};
}

function view(overrides: Partial<RuntimeStatusView> = {}): RuntimeStatusView {
	return {
		remotes: [remote()],
		issues: [],
		watcherActive: false,
		reselect: [],
		...overrides,
	};
}

describe("runtime status", () => {
	test("reports an empty inventory", () => {
		const report = formatRuntimeStatus(view({ remotes: [] }));
		expect(report.ok).toBe(true);
		const text = report.lines.join("\n");
		expect(text).toContain("no remotes configured");
		expect(text).toContain("remotes/ directory");
	});

	test("summarizes each remote and expands one in detail", () => {
		const summary = formatRuntimeStatus(view());
		expect(summary.ok).toBe(true);
		expect(summary.lines.join("\n")).toContain("uk: provider uk; https://gateway.example/");

		const detail = formatRuntimeStatus(view(), { remote: "uk" });
		const text = detail.lines.join("\n");
		expect(detail.ok).toBe(true);
		expect(text).toContain("remote: uk");
		expect(text).toContain("provider: uk");
		expect(text).toContain("endpoint: https://gateway.example/");
		expect(text).toContain("REMOTE_TOKEN is set (value redacted)");
		expect(text).toContain("models: discovery on; 2 cached");
		expect(text).toContain("bridge not configured");
		expect(text).not.toContain("REMOTE_TOKEN is missing");
	});

	test("a missing token or provider error fails but stays redacted", () => {
		const failing = view({
			remotes: [remote({ token: { source: "env", envName: "REMOTE_TOKEN", set: false } })],
		});
		expect(runtimeStatusOk(failing)).toBe(false);
		const text = formatRuntimeStatus(failing, { remote: "uk" }).lines.join("\n");
		expect(text).toContain("REMOTE_TOKEN is missing");

		const providerError = view({
			remotes: [remote({ providerError: "TLS proxy unavailable" })],
		});
		expect(runtimeStatusOk(providerError)).toBe(false);
		expect(formatRuntimeStatus(providerError).lines.join("\n")).toContain("reason: TLS proxy unavailable");
	});

	test("warnings stay visible but do not fail the report", () => {
		const warned = view({
			issues: [{ file: "/home/u/.omp/remote-models/remotes/uk.json", error: "bridge: bad url", severity: "warning" }],
		});
		expect(runtimeStatusOk(warned)).toBe(true);
		const text = formatRuntimeStatus(warned).lines.join("\n");
		expect(text).toContain("WARN inventory");
		expect(text).not.toContain("FAIL inventory");
	});

	test("unknown remote ids fail the filtered report", () => {
		const report = formatRuntimeStatus(view(), { remote: "nope" });
		expect(report.ok).toBe(false);
		expect(report.lines.join("\n")).toContain('remote "nope" does not exist');
	});

	test("startup summary counts remotes and stays compact", () => {
		const report = formatStartupStatus(view({ remotes: [remote(), remote({ id: "beta", provider: "beta" })] }));
		expect(report.ok).toBe(true);
		expect(report.lines[0]).toContain("2 remote(s)");
		expect(report.lines.join("\n")).toContain("beta: provider beta");
	});
});

describe("safeUrl", () => {
	test("strips credentials, query and fragment", () => {
		expect(safeUrl("https://user:pass@gateway.example/v1?x=1#f")).toBe("https://gateway.example/v1");
		expect(safeUrl("not a url")).toBe("<invalid-url>");
	});
});

describe("tlsSummary", () => {
	test("reports presence only", () => {
		expect(tlsSummary(undefined)).toBe("system trust; no client certificate");
		expect(tlsSummary({ caFile: "/secret/ca.pem" })).toBe(
			"CA configured; no client certificate (gateway mTLS would be rejected)",
		);
		expect(tlsSummary({ caFile: "/secret/ca.pem", certFile: "/secret/client.pem", keyFile: "/secret/client.key" })).toBe(
			"CA configured; client certificate configured (mTLS)",
		);
		expect(tlsSummary({ caFile: "/secret/ca.pem" })).not.toContain("/secret");
	});
});
