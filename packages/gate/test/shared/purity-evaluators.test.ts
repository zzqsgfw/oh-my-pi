import { describe, expect, it } from "bun:test";
import { createPurityEvaluator, evaluateDns, evaluatePurity, evaluateTraces } from "@oh-my-pi/omp-gate/shared/purity";
import {
	createDefaultGateConfig,
	type DnsSnapshot,
	type PurityConfig,
	type PurityFlags,
	type PuritySnapshot,
	type PuritySource,
	type RiskSnapshot,
	type TraceSnapshot,
} from "@oh-my-pi/omp-gate/shared/types";

const AT = "2026-12-10T00:00:00.000Z";
const IP = "203.0.113.7";

function purityConfig(): PurityConfig {
	return createDefaultGateConfig().purity;
}

function source(overrides: Partial<PuritySource> = {}, flags: Partial<PurityFlags> = {}): PuritySource {
	return {
		at: AT,
		ip: IP,
		countryCode: "SG",
		asn: 64500,
		isp: "Example Broadband",
		classification: "residential",
		risk: 12,
		native: "native",
		signals: [],
		flags: { proxy: false, vpn: false, tor: false, abuser: null, hosting: false, ...flags },
		suspicious: null,
		...overrides,
	};
}

function risk(overrides: Partial<RiskSnapshot> = {}): RiskSnapshot {
	return {
		ip: IP,
		countryCode: "SG",
		asn: 64500,
		isp: "Example Broadband",
		trustScore: 82,
		isDatacenter: false,
		isResidential: true,
		isVpn: false,
		isProxy: false,
		isTor: false,
		isAbuser: false,
		isCrawler: false,
		at: AT,
		...overrides,
	};
}

function snapshot(overrides: Partial<PuritySnapshot> = {}): PuritySnapshot {
	return {
		at: AT,
		ip: IP,
		cdnping: source(),
		ip125: source(),
		risk: risk(),
		errors: [],
		...overrides,
	};
}

function trace(overrides: Partial<TraceSnapshot> = {}): TraceSnapshot {
	return { ip: IP, loc: "SG", colo: "SIN", warp: "off", gateway: "off", at: AT, ...overrides };
}

function traceConfig() {
	return createDefaultGateConfig().traces;
}

function dnsConfig() {
	return createDefaultGateConfig().dns;
}

function dnsSnapshot(overrides: Partial<DnsSnapshot> = {}): DnsSnapshot {
	return {
		resolvers: ["203.0.113.53"],
		geo: [{ ip: "203.0.113.53", countryCode: "SG", isp: "Example Resolver" }],
		hasChinaResolver: false,
		ispSet: ["Example Resolver"],
		at: AT,
		...overrides,
	};
}

describe("purity evaluator", () => {
	it("passes a clean snapshot", () => {
		const verdict = evaluatePurity(purityConfig(), { snapshot: snapshot(), expectedCountry: "SG" });
		expect(verdict.ok).toBe(true);
		expect(verdict.problems).toEqual([]);
		expect(verdict.reason).toBeUndefined();
	});

	it("blocks configured hard flags", () => {
		const config = purityConfig();
		const verdict = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({}, { proxy: true }) }),
			expectedCountry: "SG",
		});
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("purity_hard_flag");
		expect(verdict.problems).toContain("cdnping: proxy");
	});

	it("blocks suspicious sources only when configured", () => {
		const config = purityConfig();
		const flagged = snapshot({ ip125: source({ suspicious: true }) });
		expect(evaluatePurity(config, { snapshot: flagged, expectedCountry: "SG" }).reason).toBe("purity_suspicious");
		config.blockSuspicious = false;
		expect(evaluatePurity(config, { snapshot: flagged, expectedCountry: "SG" }).ok).toBe(true);
	});

	it("applies the configured maxRisk threshold", () => {
		const config = purityConfig();
		config.maxRisk = 50;
		const atLimit = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({ risk: 50 }), ip125: source({ risk: 50 }) }),
			expectedCountry: "SG",
		});
		expect(atLimit.ok).toBe(false);
		expect(atLimit.reason).toBe("purity_risk");
		const below = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({ risk: 49 }), ip125: source({ risk: 49 }) }),
			expectedCountry: "SG",
		});
		expect(below.ok).toBe(true);
	});

	it("blocks forbidden and mismatched countries", () => {
		const config = purityConfig();
		const matched = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({ countryCode: "SG" }) }),
			expectedCountry: "US",
		});
		expect(matched.reason).toBe("purity_country");
		expect(matched.problems.some(problem => problem.includes("SG != US"))).toBe(true);

		const forbidden = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({ countryCode: "CN" }) }),
			expectedCountry: "SG",
		});
		expect(forbidden.reason).toBe("purity_country");

		const unknownExpected = evaluatePurity(config, { snapshot: snapshot(), expectedCountry: "" });
		expect(unknownExpected.ok).toBe(true);
		expect(unknownExpected.warnings.some(warning => warning.includes("expected country unavailable"))).toBe(true);
	});

	it("enforces ASN, ISP, signal, and classification deny-lists", () => {
		const config = purityConfig();
		config.asn.deny = ["AS64501"];
		config.isp.deny = ["Example"];
		config.signals.deny = ["sfs_listed"];
		config.classification.denyRegex = ["residential"];
		const verdict = evaluatePurity(config, {
			snapshot: snapshot({
				cdnping: source({ asn: 64501, signals: ["sfs_listed"] }),
				ip125: source({ countryCode: "SG" }),
				risk: risk(),
			}),
			expectedCountry: "SG",
		});
		expect(verdict.ok).toBe(false);
		expect(verdict.problems.some(problem => problem.includes("ASN AS64501 is denied"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("ISP"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("signals sfs_listed"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("matches /residential/"))).toBe(true);
	});

	it("enforces ASN/ISP allow-lists", () => {
		const config = purityConfig();
		config.asn.allow = ["AS64500"];
		config.isp.allow = ["Singtel"];
		const verdict = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({ asn: 64999, isp: "Other ISP" }) }),
			expectedCountry: "SG",
		});
		expect(verdict.problems.some(problem => problem.includes("AS64999"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("not allowed"))).toBe(true);
	});

	it("treats hosting as warn, block, or allow per config", () => {
		const config = purityConfig();
		config.classification.hosting = "warn";
		const warned = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({}, { hosting: true }) }),
			expectedCountry: "SG",
		});
		expect(warned.ok).toBe(true);
		expect(warned.warnings.some(warning => warning.includes("hosting"))).toBe(true);

		config.classification.hosting = "block";
		config.hardFlags = ["tor", "proxy", "vpn", "abuser"];
		const blocked = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({}, { hosting: true }) }),
			expectedCountry: "SG",
		});
		expect(blocked.ok).toBe(false);
		expect(blocked.reason).toBe("purity_hard_flag");

		config.classification.hosting = "allow";
		const allowed = evaluatePurity(config, {
			snapshot: snapshot({ cdnping: source({}, { hosting: true }) }),
			expectedCountry: "SG",
		});
		expect(allowed.warnings.some(warning => warning.includes("hosting"))).toBe(false);
	});

	it("requires configured sources", () => {
		const config = purityConfig();
		const missing = evaluatePurity(config, { snapshot: snapshot({ cdnping: null }), expectedCountry: "SG" });
		expect(missing.ok).toBe(false);
		expect(missing.reason).toBe("purity_source_missing");
		expect(missing.problems).toContain("cdnping: required source missing");

		config.requireSources = ["ip125", "risk"];
		const optional = evaluatePurity(config, { snapshot: snapshot({ cdnping: null }), expectedCountry: "SG" });
		expect(optional.ok).toBe(true);
		expect(optional.warnings).toContain("cdnping: source missing");
	});

	it("evaluates the risk snapshot with hard flags and trust score", () => {
		const config = purityConfig();
		config.minTrustScore = 50;
		const flagged = evaluatePurity(config, {
			snapshot: snapshot({ risk: risk({ isTor: true, trustScore: 5 }) }),
			expectedCountry: "SG",
		});
		expect(flagged.ok).toBe(false);
		expect(flagged.problems).toContain("risk: tor");
		expect(flagged.reason).toBe("purity_hard_flag");
		expect(flagged.problems.some(problem => problem.includes("trust 5 < 50"))).toBe(true);

		config.minTrustScore = 0;
		const clean = evaluatePurity(config, {
			snapshot: snapshot({ risk: risk({ isDatacenter: true }) }),
			expectedCountry: "SG",
		});
		expect(clean.ok).toBe(true);
		expect(clean.warnings.some(warning => warning.includes("datacenter"))).toBe(true);
	});

	it("fails when the snapshot is missing", () => {
		const verdict = evaluatePurity(purityConfig(), { snapshot: null });
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("purity_source_missing");
		expect(verdict.snapshot).toBeNull();
	});

	it("createPurityEvaluator binds the config", () => {
		const config = purityConfig();
		const evaluator = createPurityEvaluator(config);
		expect(evaluator.config).toBe(config);
		expect(evaluator.evaluate({ snapshot: snapshot(), expectedCountry: "SG" }).ok).toBe(true);
	});
});

describe("trace evaluator", () => {
	it("passes traces that match loc, warp, gateway, and API reachability", () => {
		const verdict = evaluateTraces(traceConfig(), {
			traces: { chatgpt: trace(), claude: trace(), cloudflare: trace() },
			apiOpenai: true,
		});
		expect(verdict).toEqual({ ok: true, problems: [], warnings: [], reason: undefined });
	});

	it("flags unreachable hosts, loc/warp/gateway mismatches, and a dead API", () => {
		const config = traceConfig();
		config.hosts = { chatgpt: "chatgpt.com", claude: "claude.ai" };
		const verdict = evaluateTraces(config, {
			traces: { chatgpt: trace({ loc: "US", warp: "on" }), claude: null },
			traceErrors: { claude: "claude.ai trace failed" },
			apiOpenai: false,
		});
		expect(verdict.ok).toBe(false);
		expect(verdict.reason).toBe("trace_unreachable");
		expect(verdict.problems.some(problem => problem.includes("claude"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("loc US != SG"))).toBe(true);
		expect(verdict.problems.some(problem => problem.includes("warp=on"))).toBe(true);
		expect(verdict.problems).toContain("api.openai.com is unreachable");
	});

	it("skips checks disabled by config", () => {
		const config = traceConfig();
		config.requireLoc = "";
		config.requireWarpOff = false;
		config.requireGatewayOff = false;
		config.requireApiOpenai = false;
		const verdict = evaluateTraces(config, {
			traces: { chatgpt: trace({ loc: "US", warp: "on", gateway: "on" }), claude: trace(), cloudflare: trace() },
			apiOpenai: false,
		});
		expect(verdict.ok).toBe(true);
	});
});

describe("DNS evaluator", () => {
	it("passes a clean SG resolver profile", () => {
		expect(evaluateDns(dnsConfig(), dnsSnapshot()).ok).toBe(true);
	});

	it("flags forbidden, private, and missing resolvers", () => {
		const forbidden = evaluateDns(
			dnsConfig(),
			dnsSnapshot({
				resolvers: ["203.0.113.53"],
				geo: [{ ip: "203.0.113.53", countryCode: "CN", isp: "CN Resolver" }],
				hasChinaResolver: true,
			}),
		);
		expect(forbidden.ok).toBe(false);
		expect(forbidden.reason).toBe("dns_leak");

		const privateResolver = evaluateDns(dnsConfig(), dnsSnapshot({ resolvers: ["192.168.1.1"], geo: [] }));
		expect(privateResolver.problems.some(problem => problem.includes("private/loopback"))).toBe(true);

		const empty = evaluateDns(dnsConfig(), dnsSnapshot({ resolvers: [], geo: [] }));
		expect(empty.ok).toBe(false);
		expect(empty.problems).toContain("no plaintext DNS resolvers observed");
	});

	it("enforces requireCountries and honors requireAnyResolver=false", () => {
		const config = dnsConfig();
		config.leak.requireCountries = ["US"];
		const wrongCountry = evaluateDns(config, dnsSnapshot());
		expect(wrongCountry.ok).toBe(false);
		expect(wrongCountry.problems.some(problem => problem.includes("required countries"))).toBe(true);

		const lenient = dnsConfig();
		lenient.leak.requireAnyResolver = false;
		const empty = evaluateDns(lenient, dnsSnapshot({ resolvers: [], geo: [] }));
		expect(empty.ok).toBe(true);
		expect(empty.warnings.some(warning => warning.includes("no plaintext"))).toBe(true);
	});

	it("treats a failed leak check as a warning unless resolvers are required", () => {
		const verdict = evaluateDns(dnsConfig(), null);
		expect(verdict.ok).toBe(true);
		expect(verdict.warnings).toContain("dns leak check did not run");
	});

	it("warns about CN resolvers when CN is not forbidden", () => {
		const config = dnsConfig();
		config.leak.forbidCountries = [];
		const verdict = evaluateDns(
			config,
			dnsSnapshot({
				geo: [{ ip: "203.0.113.53", countryCode: "SG", isp: "Example" }],
				hasChinaResolver: true,
			}),
		);
		expect(verdict.ok).toBe(true);
		expect(verdict.warnings.some(warning => warning.includes("CN resolver observed"))).toBe(true);
	});
});
