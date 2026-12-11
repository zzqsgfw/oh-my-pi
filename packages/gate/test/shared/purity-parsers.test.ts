import { describe, expect, it } from "bun:test";
import {
	parseBrowserleaksDnsPayload,
	parseCdnpingPayload,
	parseDnsGeoPayload,
	parseDnsResolversPayload,
	parseIp125Payload,
	parseIpinfoRiskPayload,
	parseRiskPayload,
	parseTraceText,
} from "@oh-my-pi/omp-gate/shared/purity";
import { fixtureJson, fixtureText } from "./fixtures";

const AT = "2026-12-10T00:00:00.000Z";
const IP = "203.0.113.7";

describe("purity parser fixtures", () => {
	it("parses cdn-cgi trace text", async () => {
		const trace = parseTraceText(await fixtureText("trace.txt"), AT);
		expect(trace).toEqual({
			ip: IP,
			loc: "SG",
			colo: "SIN",
			warp: "off",
			gateway: "off",
			at: AT,
		});
	});

	it("keeps the old warp/gateway defaults and rejects a trace without an IP", () => {
		expect(parseTraceText("ip=203.0.113.7\nloc=SG\n", AT)).toMatchObject({ ip: IP, warp: "off", gateway: "off" });
		expect(parseTraceText("loc=SG\ncolo=SIN\n", AT)).toBeNull();
		expect(parseTraceText("garbage", AT)).toBeNull();
	});

	it("parses ip.net.coffee risk payloads", async () => {
		const risk = parseRiskPayload(await fixtureJson("risk.json"), IP, AT);
		expect(risk).toMatchObject({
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
		});
	});

	it("parses cdnping payloads including hosting flags", async () => {
		const clean = parseCdnpingPayload(await fixtureJson("cdnping.json"), IP, AT);
		expect(clean).toMatchObject({
			ip: IP,
			countryCode: "SG",
			asn: 64500,
			isp: "Example Broadband",
			classification: "residential",
			risk: 12,
			native: "native",
			signals: ["ipinfo"],
			suspicious: null,
			flags: { proxy: false, vpn: false, tor: false, abuser: null, hosting: false },
		});
		const flagged = parseCdnpingPayload(await fixtureJson("cdnping-flagged.json"), IP, AT);
		expect(flagged?.flags).toMatchObject({ proxy: true, hosting: true });
		expect(flagged?.signals).toEqual(["ipinfo", "blackbox:proxy"]);
	});

	it("parses ip125 payloads including the Blackbox signal bundle", async () => {
		const clean = parseIp125Payload(await fixtureJson("ip125.json"), IP, AT);
		expect(clean).toMatchObject({
			countryCode: "SG",
			asn: 64500,
			isp: "Example Broadband",
			classification: "broadband",
			risk: null,
			native: "",
			signals: [],
			suspicious: false,
			flags: { proxy: false, vpn: false, tor: false, abuser: false, hosting: false },
		});
		const bad = parseIp125Payload(await fixtureJson("ip125-suspicious.json"), IP, AT);
		expect(bad?.suspicious).toBe(true);
		expect(bad?.signals).toEqual(["proxy", "vpnasn", "hosting", "cloud", "sfs_listed", "spamhaus"]);
		expect(bad?.flags).toMatchObject({ proxy: true, vpn: true, hosting: true, abuser: true });
	});

	it("degrades malformed source payloads to null or defaults", () => {
		expect(parseCdnpingPayload(null, IP, AT)).toBeNull();
		expect(parseCdnpingPayload({}, IP, AT)).toBeNull();
		expect(parseIp125Payload("nope", IP, AT)).toBeNull();
		expect(parseIp125Payload({}, IP, AT)).toMatchObject({ countryCode: "", asn: null, signals: [] });
		expect(parseRiskPayload({ countryCode: 42, asn: "x", trust_score: Number.NaN }, IP, AT)).toMatchObject({
			countryCode: "",
			asn: null,
			trustScore: null,
		});
		expect(parseRiskPayload(undefined, IP, AT)).toBeNull();
	});

	it("parses BrowserLeaks DNS resolver metadata", () => {
		const snapshot = parseBrowserleaksDnsPayload(
			{
				"203.0.113.53": ["SG", "Singapore, Singapore", "Google LLC"],
				"198.51.100.53": ["CN", "Guangzhou", "Chinanet"],
				bad: ["SG", "x", "y"],
			},
			AT,
		);
		expect(snapshot.resolvers).toEqual(["203.0.113.53", "198.51.100.53"]);
		expect(snapshot.hasChinaResolver).toBe(true);
		expect(snapshot.ispSet).toEqual(["Chinanet", "Google LLC"]);
	});

	it("parses IPinfo widget privacy flags", () => {
		const risk = parseIpinfoRiskPayload(
			{
				data: {
					country: "SG",
					asn: { asn: "AS7473", name: "Singtel" },
					company: { name: "SingTel Internet Exchange" },
					privacy: { vpn: false, proxy: false, tor: false, hosting: false },
					is_hosting: false,
				},
			},
			IP,
			AT,
		);
		expect(risk).toMatchObject({
			ip: IP,
			countryCode: "SG",
			asn: 7473,
			isp: "SingTel Internet Exchange",
			isVpn: false,
			isProxy: false,
			isTor: false,
			isDatacenter: false,
		});
	});

	it("dedupes DNS resolvers and parses geo rows", async () => {
		expect(parseDnsResolversPayload(await fixtureJson("dns-result.json"))).toEqual(["203.0.113.53", "198.51.100.53"]);
		expect(parseDnsResolversPayload({ dns_servers: "x" })).toEqual([]);
		expect(parseDnsResolversPayload(null)).toEqual([]);
		expect(parseDnsGeoPayload(await fixtureJson("dns-geo.json"), "203.0.113.53")).toEqual({
			ip: "203.0.113.53",
			countryCode: "SG",
			isp: "Example Resolver",
		});
		expect(parseDnsGeoPayload(undefined, "203.0.113.53")).toEqual({
			ip: "203.0.113.53",
			countryCode: "",
			isp: "",
		});
	});
});
