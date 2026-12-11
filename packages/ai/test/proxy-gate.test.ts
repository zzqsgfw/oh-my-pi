import { describe, expect, it } from "bun:test";
import { agyChildEnv } from "../src/providers/antigravity-cli/host";
import { proxyEnvForSubprocess, verifyProviderProxyTargets } from "../src/utils/proxy";

describe("verifyProviderProxyTargets", () => {
	const gate = "http://127.0.0.1:3128";
	const base = {
		PI_PROXY: gate,
		PI_PROXY_ANTHROPIC: gate,
		PI_PROXY_OPENAI_CODEX: gate,
		PI_PROXY_KIMI: undefined,
	};

	it("accepts a fully pinned provider set", () => {
		const check = verifyProviderProxyTargets(base, gate, ["anthropic", "openai-codex"]);
		expect(check).toEqual({ ok: true, problems: [] });
	});

	it("normalizes trailing slashes", () => {
		const check = verifyProviderProxyTargets(
			{ ...base, PI_PROXY: `${gate}/`, PI_PROXY_ANTHROPIC: `${gate}/` },
			gate,
			["anthropic"],
		);
		expect(check.ok).toBe(true);
	});

	it("rejects a missing PI_PROXY", () => {
		const check = verifyProviderProxyTargets({}, gate, []);
		expect(check.ok).toBe(false);
		expect(check.problems.join("\n")).toContain("PI_PROXY is not set");
	});

	it("rejects a provider-specific override that bypasses the gate", () => {
		const check = verifyProviderProxyTargets({ ...base, PI_PROXY_ANTHROPIC: "http://127.0.0.1:7890" }, gate, [
			"anthropic",
		]);
		expect(check.ok).toBe(false);
		expect(check.problems[0]).toContain("PI_PROXY_ANTHROPIC");
	});

	it("rejects an override for a provider outside providers.gated", () => {
		// The override wins over the PI_PROXY fallback, so an unpinned provider
		// would silently bypass the gate (e.g. a PI_PROXY_KIMI from .env).
		const check = verifyProviderProxyTargets({ ...base, PI_PROXY_KIMI: "http://127.0.0.1:7890" }, gate, [
			"anthropic",
			"openai-codex",
		]);
		expect(check.ok).toBe(false);
		expect(check.problems[0]).toContain("PI_PROXY_KIMI");
	});

	it("accepts overrides for non-gated providers that point at the gate", () => {
		const check = verifyProviderProxyTargets({ ...base, PI_PROXY_KIMI: gate }, gate, ["anthropic"]);
		expect(check.ok).toBe(true);
	});

	it.each(["NO_PROXY", "no_proxy"] as const)("rejects a %s wildcard", key => {
		const check = verifyProviderProxyTargets({ ...base, [key]: "*" }, gate, ["anthropic"]);
		expect(check.ok).toBe(false);
		expect(check.problems.join("\n")).toContain(`${key} contains a * wildcard rule`);
	});

	it("rejects a wildcard token mixed into a rule list", () => {
		const check = verifyProviderProxyTargets({ ...base, NO_PROXY: "corp.example, *" }, gate, []);
		expect(check.ok).toBe(false);
		expect(check.problems.join("\n")).toContain("NO_PROXY");
	});

	it("accepts loopback-only exclusions", () => {
		const check = verifyProviderProxyTargets(
			{ ...base, NO_PROXY: "127.0.0.1,localhost,::1", no_proxy: "127.0.0.1 localhost ::1" },
			gate,
			["anthropic"],
		);
		expect(check).toEqual({ ok: true, problems: [] });
	});

	it("requires a loopback gate URL", () => {
		const check = verifyProviderProxyTargets({ PI_PROXY: "http://10.0.0.5:3128" }, "http://10.0.0.5:3128", []);
		expect(check.ok).toBe(false);
		expect(check.problems.join("\n")).toContain("loopback");
	});

	it("rejects a non-http gate URL", () => {
		const check = verifyProviderProxyTargets({ PI_PROXY: "socks5://127.0.0.1:1080" }, "socks5://127.0.0.1:1080", []);
		expect(check.ok).toBe(false);
		expect(check.problems.join("\n")).toContain("http(s)");
	});
});

const STANDARD_PROXY_KEYS = [
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"http_proxy",
	"https_proxy",
	"all_proxy",
] as const;

describe("proxyEnvForSubprocess", () => {
	const gate = "http://127.0.0.1:3128";
	const loopback = "127.0.0.1,localhost,::1";

	it("maps PI_PROXY onto every standard proxy variable", () => {
		expect(proxyEnvForSubprocess({ PI_PROXY: gate })).toEqual({
			HTTP_PROXY: gate,
			HTTPS_PROXY: gate,
			ALL_PROXY: gate,
			http_proxy: gate,
			https_proxy: gate,
			all_proxy: gate,
			NO_PROXY: loopback,
			no_proxy: loopback,
		});
	});

	it("lets PI_PROXY win over OMP_GATE_URL", () => {
		const env = proxyEnvForSubprocess({ PI_PROXY: gate, OMP_GATE_URL: "http://127.0.0.1:9999" });
		for (const key of STANDARD_PROXY_KEYS) expect(env[key]).toBe(gate);
	});

	it("falls back to OMP_GATE_URL when PI_PROXY is unset or blank", () => {
		const gateUrl = "http://127.0.0.1:9999";
		for (const source of [{ OMP_GATE_URL: gateUrl }, { PI_PROXY: "  ", OMP_GATE_URL: gateUrl }]) {
			const env = proxyEnvForSubprocess(source);
			for (const key of STANDARD_PROXY_KEYS) expect(env[key]).toBe(gateUrl);
		}
	});

	it("normalizes a scheme-less proxy to http://", () => {
		const env = proxyEnvForSubprocess({ PI_PROXY: "127.0.0.1:3128" });
		for (const key of STANDARD_PROXY_KEYS) expect(env[key]).toBe("http://127.0.0.1:3128");
	});

	it("keeps an explicit non-http scheme", () => {
		expect(proxyEnvForSubprocess({ PI_PROXY: "socks5://127.0.0.1:1080" }).HTTPS_PROXY).toBe(
			"socks5://127.0.0.1:1080",
		);
	});

	it("returns no variables when neither provider nor gate proxy is set", () => {
		expect(proxyEnvForSubprocess({})).toEqual({});
		expect(proxyEnvForSubprocess({ HTTP_PROXY: "http://stale:8080", PI_PROXY: " ", OMP_GATE_URL: " " })).toEqual({});
	});

	it("merges inherited NO_PROXY rules with mandatory loopback exclusions", () => {
		const env = proxyEnvForSubprocess({ PI_PROXY: gate, NO_PROXY: "corp.example, 10.0.0.0/8" });
		expect(env.NO_PROXY.split(",")).toEqual(["corp.example", "10.0.0.0/8", "127.0.0.1", "localhost", "::1"]);
		expect(env.no_proxy).toBe(env.NO_PROXY);
	});

	it("preserves lowercase no_proxy and does not duplicate loopback entries", () => {
		const env = proxyEnvForSubprocess({ PI_PROXY: gate, no_proxy: "localhost,.internal" });
		expect(env.NO_PROXY.split(",")).toEqual(["localhost", ".internal", "127.0.0.1", "::1"]);
		expect(env.no_proxy).toBe(env.NO_PROXY);
	});

	it("builds only a child env and never writes to Bun.env", () => {
		const before = new Map(STANDARD_PROXY_KEYS.map(key => [key, Bun.env[key]]));
		const child = proxyEnvForSubprocess({ PI_PROXY: gate });
		for (const key of STANDARD_PROXY_KEYS) expect(Bun.env[key]).toBe(before.get(key));
		expect(child.PI_PROXY).toBeUndefined();
		expect(child.OMP_GATE_URL).toBeUndefined();
	});
});

describe("agyChildEnv", () => {
	const gate = "http://127.0.0.1:3128";

	it("overrides stale inherited proxies with the provider/gate proxy", () => {
		const env = agyChildEnv({
			HTTP_PROXY: "http://stale:8080",
			HTTPS_PROXY: "http://stale:8080",
			http_proxy: "http://stale:8080",
			PI_PROXY: gate,
		});
		for (const key of STANDARD_PROXY_KEYS) expect(env[key]).toBe(gate);
		expect(env.NO_PROXY).toContain("127.0.0.1");
		expect(env.NO_PROXY).toContain("localhost");
		expect(env.NO_PROXY).toContain("::1");
	});

	it("pins the OMP_GATE_URL fallback over an inherited proxy", () => {
		const env = agyChildEnv({ HTTP_PROXY: "http://stale:8080", OMP_GATE_URL: gate });
		expect(env.HTTP_PROXY).toBe(gate);
	});

	it("keeps inherited standard proxies when no provider/gate proxy is set", () => {
		const env = agyChildEnv({ HTTP_PROXY: "http://corp:8080", OMP_GATE_URL: " " });
		expect(env.HTTP_PROXY).toBe("http://corp:8080");
		expect(env.ALL_PROXY).toBeUndefined();
	});

	it("keeps the credential env and auto-update switch", () => {
		const env = agyChildEnv({});
		expect(env.SSH_TTY).toBe("omp-agy-file-auth");
		expect(env.AGY_CLI_DISABLE_AUTO_UPDATE).toBe("1");
	});
});
