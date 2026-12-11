/**
 * Small, dependency-free IP helpers shared by config validation and the
 * egress watcher: strict IPv4/IPv6 parsing, CIDR membership, and the
 * private/loopback/metadata predicate used by the DNS-leak evaluator.
 *
 * Egress allow-list entries are exact IPs, CIDRs, or ASNs (`AS64500`).
 * `EgressProbeResult` has no ASN field today, so ASN matching accepts the ASN
 * as an optional argument (interface gap reported to the integrator).
 */

export interface ParsedCidr {
	version: 4 | 6;
	/** Network address as an unsigned integer (IPv4 in the low 32 bits). */
	address: bigint;
	prefix: number;
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HEX_GROUP_RE = /^[0-9a-f]{1,4}$/;
const ASN_RE = /^(?:as)?(\d+)$/i;

export function parseIpv4(value: string): bigint | null {
	const text = value.trim();
	if (!IPV4_RE.test(text)) return null;
	let result = 0n;
	for (const part of text.split(".")) {
		const octet = Number(part);
		if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
		result = (result << 8n) | BigInt(octet);
	}
	return result;
}

export function parseIpv6(value: string): bigint | null {
	let text = value.trim().toLowerCase();
	if (!text.includes(":")) return null;
	if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
	if (text.includes("%")) return null;
	if (text.includes(".")) {
		const lastColon = text.lastIndexOf(":");
		const embedded = parseIpv4(text.slice(lastColon + 1));
		if (embedded === null) return null;
		const high = ((embedded >> 16n) & 0xffffn).toString(16);
		const low = (embedded & 0xffffn).toString(16);
		text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
	}
	const halves = text.split("::");
	if (halves.length > 2) return null;
	const headText = halves[0] ?? "";
	const tailText = halves.length === 2 ? (halves[1] ?? "") : "";
	const head = headText.length > 0 ? headText.split(":") : [];
	const tail = tailText.length > 0 ? tailText.split(":") : [];
	if (halves.length === 1 && head.length !== 8) return null;
	if (halves.length === 2 && head.length + tail.length > 7) return null;
	const groups: string[] = [];
	if (halves.length === 1) groups.push(...head);
	else {
		groups.push(...head);
		for (let i = head.length + tail.length; i < 8; i++) groups.push("0");
		groups.push(...tail);
	}
	if (groups.length !== 8) return null;
	let result = 0n;
	for (const group of groups) {
		if (!HEX_GROUP_RE.test(group)) return null;
		result = (result << 16n) | BigInt(Number.parseInt(group, 16));
	}
	return result;
}

export function parseIp(value: string): { version: 4 | 6; address: bigint } | null {
	const ipv4 = parseIpv4(value);
	if (ipv4 !== null) return { version: 4, address: ipv4 };
	const ipv6 = parseIpv6(value);
	if (ipv6 !== null) return { version: 6, address: ipv6 };
	return null;
}

export function parseCidr(value: string): ParsedCidr | null {
	const text = value.trim();
	const slash = text.indexOf("/");
	const ipText = slash < 0 ? text : text.slice(0, slash);
	const prefixText = slash < 0 ? null : text.slice(slash + 1);
	const ip = parseIp(ipText);
	if (!ip) return null;
	const max = ip.version === 4 ? 32 : 128;
	const prefix = prefixText === null ? max : Number(prefixText);
	if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
	if (prefixText !== null && !/^\d{1,3}$/.test(prefixText)) return null;
	return { version: ip.version, address: ip.address, prefix };
}

export function parseAsn(value: string): number | null {
	const match = ASN_RE.exec(value.trim());
	if (!match) return null;
	const asn = Number(match[1]);
	return Number.isSafeInteger(asn) && asn > 0 && asn <= 4_294_967_295 ? asn : null;
}

/** True when the allow-list entry is an IP, CIDR, or ASN the matcher can use. */
export function isValidEgressEntry(value: string): boolean {
	const text = value.trim();
	if (text.length === 0) return false;
	if (parseAsn(text) !== null) return true;
	return parseCidr(text) !== null;
}

export function ipMatchesCidr(ip: string, cidr: ParsedCidr): boolean {
	const parsed = parseIp(ip);
	if (!parsed || parsed.version !== cidr.version) return false;
	const hostBits = cidr.version === 4 ? 32 : 128;
	const shift = BigInt(hostBits - cidr.prefix);
	const mask = ((1n << BigInt(cidr.prefix)) - 1n) << shift;
	return (parsed.address & mask) === (cidr.address & mask);
}

/**
 * True when `ip` matches any entry. ASN entries match only when `asn` is a
 * finite positive integer, so an unknown ASN fails closed against an ASN-only
 * allow-list.
 */
export function matchesAllowedEgress(ip: string, entries: readonly string[], asn?: number | null): boolean {
	if (parseIp(ip) === null) return false;
	for (const entry of entries) {
		const text = entry.trim();
		if (text.length === 0) continue;
		const asnEntry = parseAsn(text);
		if (asnEntry !== null) {
			if (typeof asn === "number" && Number.isFinite(asn) && asn === asnEntry) return true;
			continue;
		}
		const cidr = parseCidr(text);
		if (cidr && ipMatchesCidr(ip, cidr)) return true;
	}
	return false;
}

const PRIVATE_IPV4 = [
	["0.0.0.0", 8],
	["10.0.0.0", 8],
	["100.64.0.0", 10],
	["127.0.0.0", 8],
	["169.254.0.0", 16],
	["172.16.0.0", 12],
	["192.168.0.0", 16],
	["192.0.0.0", 24],
	["198.18.0.0", 15],
	["224.0.0.0", 4],
	["240.0.0.0", 4],
] as const;

const PRIVATE_IPV6 = [
	["::", 128],
	["::1", 128],
	["fc00::", 7],
	["fe80::", 10],
	["ff00::", 8],
] as const;

/** Private, loopback, link-local, CGNAT, multicast, or reserved address. */
export function isPrivateOrLocalIp(value: string): boolean {
	const ip = parseIp(value);
	if (!ip) return false;
	if (ip.version === 4) {
		for (const [network, prefix] of PRIVATE_IPV4) {
			const base = parseIpv4(network);
			if (base === null) continue;
			const shift = BigInt(32 - prefix);
			const mask = ((1n << BigInt(prefix)) - 1n) << shift;
			if ((ip.address & mask) === (base & mask)) return true;
		}
		return false;
	}
	for (const [network, prefix] of PRIVATE_IPV6) {
		const base = parseIpv6(network);
		if (base === null) continue;
		const shift = BigInt(128 - prefix);
		const mask = ((1n << BigInt(prefix)) - 1n) << shift;
		if ((ip.address & mask) === (base & mask)) return true;
	}
	return false;
}
