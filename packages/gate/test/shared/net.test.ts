import { describe, expect, it } from "bun:test";
import {
	ipMatchesCidr,
	isPrivateOrLocalIp,
	isValidEgressEntry,
	matchesAllowedEgress,
	parseAsn,
	parseCidr,
	parseIpv4,
	parseIpv6,
} from "@oh-my-pi/omp-gate/shared/net";

describe("IP parsing", () => {
	it("parses strict IPv4 values", () => {
		expect(parseIpv4("203.0.113.7")).toBe(203n * 256n ** 3n + 0n * 256n ** 2n + 113n * 256n + 7n);
		expect(parseIpv4("0.0.0.0")).toBe(0n);
		expect(parseIpv4("255.255.255.255")).toBe(0xffff_ffffn);
		for (const bad of ["256.0.0.1", "1.2.3", "1.2.3.4.5", "a.b.c.d", "", "1.2.3.-1"]) {
			expect(parseIpv4(bad)).toBeNull();
		}
	});

	it("parses IPv6 values, embedded IPv4, and brackets", () => {
		expect(parseIpv6("::")).toBe(0n);
		expect(parseIpv6("::1")).toBe(1n);
		expect(parseIpv6("[::1]")).toBe(1n);
		expect(parseIpv6("2001:db8::1")).toBe(parseIpv6("2001:0db8:0000:0000:0000:0000:0000:0001"));
		expect(parseIpv6("::ffff:192.0.2.128")).toBe(parseIpv6("::ffff:c000:0280"));
		expect(parseIpv6("1:2:3:4:5:6:7:8")).not.toBeNull();
		for (const bad of ["1:2:3", "1:2:3:4:5:6:7:8:9", "::1::2", "gggg::1", "1.2.3.4"]) {
			expect(parseIpv6(bad)).toBeNull();
		}
	});

	it("parses ASNs", () => {
		expect(parseAsn("AS64500")).toBe(64500);
		expect(parseAsn("64500")).toBe(64500);
		expect(parseAsn("as64500")).toBe(64500);
		for (const bad of ["AS0", "AS-1", "AS64500x", "", "AS"]) expect(parseAsn(bad)).toBeNull();
	});
});

describe("CIDR matching", () => {
	it("matches IPv4 and IPv6 prefixes", () => {
		const v4 = parseCidr("203.0.113.0/24")!;
		expect(ipMatchesCidr("203.0.113.7", v4)).toBe(true);
		expect(ipMatchesCidr("203.0.114.7", v4)).toBe(false);
		expect(ipMatchesCidr("2001:db8::1", v4)).toBe(false);
		const all = parseCidr("0.0.0.0/0")!;
		expect(ipMatchesCidr("203.0.113.7", all)).toBe(true);
		const host = parseCidr("203.0.113.7/32")!;
		expect(ipMatchesCidr("203.0.113.7", host)).toBe(true);
		expect(ipMatchesCidr("203.0.113.8", host)).toBe(false);

		const v6 = parseCidr("2001:db8::/32")!;
		expect(ipMatchesCidr("2001:db8:ffff::1", v6)).toBe(true);
		expect(ipMatchesCidr("2001:db9::1", v6)).toBe(false);
		expect(parseCidr("2001:db8::/129")).toBeNull();
		expect(parseCidr("203.0.113.0/33")).toBeNull();
		expect(parseCidr("203.0.113.0/x")).toBeNull();
	});

	it("validates allow-list entries and matches any entry", () => {
		expect(isValidEgressEntry("203.0.113.7")).toBe(true);
		expect(isValidEgressEntry("203.0.113.0/24")).toBe(true);
		expect(isValidEgressEntry("AS64500")).toBe(true);
		expect(isValidEgressEntry("not-an-ip")).toBe(false);
		expect(isValidEgressEntry("")).toBe(false);

		expect(matchesAllowedEgress("203.0.113.7", ["198.51.100.9", "203.0.113.0/24"])).toBe(true);
		expect(matchesAllowedEgress("203.0.114.7", ["198.51.100.9", "203.0.113.0/24"])).toBe(false);
		expect(matchesAllowedEgress("not-an-ip", ["0.0.0.0/0"])).toBe(false);
		expect(matchesAllowedEgress("203.0.113.7", [])).toBe(false);
		expect(matchesAllowedEgress("203.0.113.7", ["AS64500"], 64500)).toBe(true);
		expect(matchesAllowedEgress("203.0.113.7", ["AS64500"], 64999)).toBe(false);
		expect(matchesAllowedEgress("203.0.113.7", ["AS64500"])).toBe(false);
	});
});

describe("private and local addresses", () => {
	it("classifies private, loopback, link-local, CGNAT, and metadata space", () => {
		for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1"]) {
			expect(isPrivateOrLocalIp(ip)).toBe(true);
		}
		expect(isPrivateOrLocalIp("203.0.113.7")).toBe(false);
		expect(isPrivateOrLocalIp("8.8.8.8")).toBe(false);
		expect(isPrivateOrLocalIp("::1")).toBe(true);
		expect(isPrivateOrLocalIp("fe80::1")).toBe(true);
		expect(isPrivateOrLocalIp("fc00::1")).toBe(true);
		expect(isPrivateOrLocalIp("2001:4860:4860::8888")).toBe(false);
		expect(isPrivateOrLocalIp("not-an-ip")).toBe(false);
	});
});
