import { describe, expect, it } from "bun:test";
import {
	collectDnsSnapshot,
	collectFullCheck,
	collectPuritySnapshot,
	collectRiskSnapshot,
	collectTraceSnapshot,
} from "@oh-my-pi/omp-gate/shared/purity";
import { createDefaultGateConfig, type GateConfig } from "@oh-my-pi/omp-gate/shared/types";
import { fixtureJson, fixtureText } from "./fixtures";
import { createFakeFetch, emptyResponse, InstantClock, jsonResponse, textResponse } from "./fakes";

function testConfig(): GateConfig {
	const config = createDefaultGateConfig();
	config.purity.sources.cdnping.url = "https://cdn.example.test";
	config.purity.sources.ip125.url = "https://ip125.example.test";
	config.purity.sources.risk.url = "https://risk.example.test";
	config.dns.leak.url = "https://leak.example.test";
	config.traces.hosts = {
		chatgpt: "chatgpt.example.test",
		claude: "claude.example.test",
		cloudflare: "cf.example.test",
	};
	return config;
}

async function fixtureFetch(options: { failHost?: string } = {}) {
	const cdnping = await fixtureJson("cdnping.json");
	const ip125 = await fixtureJson("ip125.json");
	const risk = await fixtureJson("risk.json");
	const dnsResult = await fixtureJson("dns-result.json");
	const geoSg = await fixtureJson("dns-geo.json");
	const geoCn = await fixtureJson("dns-geo-cn.json");
	const traceText = await fixtureText("trace.txt");
	const fake = createFakeFetch((url, init) => {
		if (options.failHost && url.includes(`${options.failHost}/cdn-cgi/trace`)) return textResponse("down", 500);
		if (url.startsWith("https://cdn.example.test/api/ip/")) return jsonResponse(cdnping);
		if (url.startsWith("https://ip125.example.test/api/analysis")) return jsonResponse(ip125);
		if (url.startsWith("https://risk.example.test/api/iprisk/")) return jsonResponse(risk);
		if (url.includes("/cdn-cgi/trace")) return textResponse(traceText);
		if (url.includes("leak.example.test/pixel.gif")) return emptyResponse(404);
		if (url.includes("/api/dns/result/")) return jsonResponse(dnsResult);
		if (url.includes("/api/geoip/")) return jsonResponse(url.includes("198.51.100.53") ? geoCn : geoSg);
		if (url.startsWith("https://api.openai.com/")) return emptyResponse(401);
		return jsonResponse({ unexpected: url, method: init?.method }, 500);
	});
	return fake;
}

describe("purity collectors", () => {
	it("uses configured source endpoints, not built-in hosts", async () => {
		const config = testConfig();
		const { fetch, calls } = await fixtureFetch();
		const snapshot = await collectPuritySnapshot(config.purity, "203.0.113.7", {
			fetch,
			clock: new InstantClock(),
			nonce: () => "nonce1",
		});
		expect(snapshot.errors).toEqual([]);
		expect(snapshot.cdnping).toMatchObject({ countryCode: "SG", risk: 12 });
		expect(snapshot.ip125).toMatchObject({ countryCode: "SG", classification: "broadband" });
		expect(snapshot.risk).toMatchObject({ trustScore: 82, asn: 64500 });

		const hosts = new Set(calls.map(call => new URL(call.url).hostname));
		expect([...hosts].sort()).toEqual(["cdn.example.test", "ip125.example.test", "risk.example.test"]);
		expect(calls.every(call => call.url.includes("_omp_gate=nonce1"))).toBe(true);
	});

	it("records one failed source without losing the others", async () => {
		const config = testConfig();
		const { fetch } = createFakeFetch(url => {
			if (url.startsWith("https://cdn.example.test/")) return emptyResponse(500);
			if (url.startsWith("https://ip125.example.test/")) return jsonResponse({});
			if (url.startsWith("https://risk.example.test/")) return emptyResponse(500);
			return emptyResponse(500);
		});
		const snapshot = await collectPuritySnapshot(config.purity, "203.0.113.7", { fetch, clock: new InstantClock() });
		expect(snapshot.cdnping).toBeNull();
		expect(snapshot.ip125).not.toBeNull();
		expect(snapshot.risk).toBeNull();
		expect(snapshot.errors).toEqual(["cdnping query failed", "risk query failed"]);
	});

	it("rejects invalid IPs and IPv4-only risk lookups without fetching", async () => {
		const config = testConfig();
		const { fetch, calls } = createFakeFetch(() => jsonResponse({}));
		const invalid = await collectPuritySnapshot(config.purity, "not-an-ip", { fetch, clock: new InstantClock() });
		expect(invalid.errors[0]).toContain("invalid IP");
		expect(calls).toHaveLength(0);
		const ipv6 = await collectRiskSnapshot(config.purity.sources.risk, "2001:db8::1", {
			fetch,
			clock: new InstantClock(),
		});
		expect(ipv6).toBeNull();
		expect(calls).toHaveLength(0);
	});

	it("collects traces from the configured hostname", async () => {
		const traceText = await fixtureText("trace.txt");
		const { fetch, calls } = createFakeFetch(url =>
			url.includes("/cdn-cgi/trace") ? textResponse(traceText) : emptyResponse(404),
		);
		const trace = await collectTraceSnapshot("trace.example.test", {
			fetch,
			clock: new InstantClock(),
			nonce: () => "n",
		});
		expect(trace).toMatchObject({ ip: "203.0.113.7", loc: "SG", colo: "SIN" });
		const url = new URL(calls[0]!.url);
		expect(url.hostname).toBe("trace.example.test");
		expect(url.pathname).toBe("/cdn-cgi/trace");
		expect(url.searchParams.get("_omp_gate")).toBe("n");
		expect(calls[0]!.init?.headers).toMatchObject({ "cache-control": "no-cache" });
	});

	it("runs the DNS leak check against configured leak/result hosts", async () => {
		const config = testConfig();
		const { fetch, calls } = await fixtureFetch();
		const snapshot = await collectDnsSnapshot(config.dns.leak, {
			fetch,
			clock: new InstantClock(),
			nonce: () => "dnsnonce",
			token: () => "tok",
			resultBaseUrl: "https://risk.example.test",
			probeCount: 2,
			waitMs: 5,
			retryWaitMs: 5,
			attempts: 2,
		});
		expect(snapshot).not.toBeNull();
		expect(snapshot!.resolvers).toEqual(["203.0.113.53", "198.51.100.53"]);
		expect(snapshot!.geo).toEqual([
			{ ip: "203.0.113.53", countryCode: "SG", isp: "Example Resolver" },
			{ ip: "198.51.100.53", countryCode: "CN", isp: "Example CN Resolver" },
		]);
		expect(snapshot!.hasChinaResolver).toBe(true);
		expect(snapshot!.ispSet).toEqual(["Example CN Resolver", "Example Resolver"]);

		const leakProbes = calls
			.filter(call => new URL(call.url).hostname.endsWith("leak.example.test"))
			.map(call => new URL(call.url).hostname)
			.sort();
		expect(leakProbes).toEqual(["tok-1.leak.example.test", "tok-2.leak.example.test"]);
		expect(calls.some(call => call.url.startsWith("https://risk.example.test/api/dns/result/tok"))).toBe(true);
		expect(calls.some(call => call.url.startsWith("https://risk.example.test/api/geoip/203.0.113.53"))).toBe(true);
	});

	it("uses BrowserLeaks resolver metadata as the primary DNS leak source", async () => {
		const config = testConfig();
		const { fetch } = createFakeFetch(url => {
			if (url.includes(".dns4.browserleaks.net")) {
				return jsonResponse({
					"203.0.113.53": ["SG", "Singapore, Singapore", "Google LLC"],
					"198.51.100.53": ["CN", "Guangzhou", "Chinanet"],
				});
			}
			return emptyResponse(500);
		});
		const snapshot = await collectDnsSnapshot(config.dns.leak, {
			fetch,
			clock: new InstantClock(),
			nonce: () => "dnsnonce",
			token: () => "tok",
		});
		expect(snapshot?.resolvers).toEqual(["203.0.113.53", "198.51.100.53"]);
		expect(snapshot?.hasChinaResolver).toBe(true);
		expect(snapshot?.geo).toEqual([
			{ ip: "203.0.113.53", countryCode: "SG", isp: "Google LLC" },
			{ ip: "198.51.100.53", countryCode: "CN", isp: "Chinanet" },
		]);
	});

	it("falls back to IPinfo privacy flags when the primary risk source fails", async () => {
		const config = testConfig();
		const cdnping = await fixtureJson("cdnping.json");
		const ip125 = await fixtureJson("ip125.json");
		const { fetch } = createFakeFetch(url => {
			if (url.startsWith("https://cdn.example.test/api/ip/")) return jsonResponse(cdnping);
			if (url.startsWith("https://ip125.example.test/api/analysis")) return jsonResponse(ip125);
			if (url.startsWith("https://risk.example.test/")) return emptyResponse(403);
			if (url.startsWith("https://ipinfo.io/widget/demo/")) {
				return jsonResponse({
					data: {
						country: "SG",
						asn: { asn: "AS7473", name: "Singapore Telecommunications Ltd" },
						company: { name: "SingTel Internet Exchange", type: "isp" },
						privacy: { vpn: false, proxy: false, tor: false, hosting: false },
						is_hosting: false,
					},
				});
			}
			return emptyResponse(500);
		});
		const snapshot = await collectPuritySnapshot(config.purity, "203.0.113.7", {
			fetch,
			clock: new InstantClock(),
		});
		expect(snapshot.risk).toMatchObject({
			countryCode: "SG",
			asn: 7473,
			isVpn: false,
			isProxy: false,
			isTor: false,
			isDatacenter: false,
		});
		expect(snapshot.errors).not.toContain("risk query failed");
	});

	it("collects every benchmark field into a FullCheck", async () => {
		const config = testConfig();
		const { fetch, calls } = await fixtureFetch();
		const check = await collectFullCheck(config, {
			fetch,
			clock: new InstantClock(),
			nonce: () => "full",
		});
		expect(Object.keys(check.traces).sort()).toEqual(["chatgpt", "claude", "cloudflare"]);
		expect(check.traceErrors).toEqual({});
		expect(check.apiOpenai).toBe(true);
		expect(check.dns?.resolvers).toHaveLength(2);
		expect(check.risks.chatgpt?.trustScore).toBe(82);
		expect(check.risks.claude?.trustScore).toBe(82);
		expect(check.purity?.cdnping?.countryCode).toBe("SG");
		expect(check.purity?.ip125?.countryCode).toBe("SG");
		expect(check.purity?.risk?.trustScore).toBe(82);
		expect(check.at).toMatch(/^2026-12-10T/);
		const apiCall = calls.find(call => call.url.startsWith("https://api.openai.com/"));
		expect(apiCall?.init?.method).toBe("HEAD");
	});

	it("keeps failed traces and can skip the API probe", async () => {
		const config = testConfig();
		const noApi = await fixtureFetch({ failHost: "claude.example.test" });
		const check = await collectFullCheck(config, {
			fetch: noApi.fetch,
			clock: new InstantClock(),
			nonce: () => "x",
			apiOpenaiUrl: null,
		});
		expect(check.traces.claude).toBeUndefined();
		expect(check.traceErrors.claude).toContain("trace failed");
		expect(check.traces.chatgpt).toBeDefined();
		expect(check.apiOpenai).toBe(false);
		expect(noApi.calls.some(call => call.url.startsWith("https://api.openai.com/"))).toBe(false);
	});
});
