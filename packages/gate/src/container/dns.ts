/**
 * DNS for the gate container.
 *
 * - `DnsHostResolver` resolves CONNECT targets through the configured
 *   Singapore DNS servers (UDP or TCP), with a TTL cache. It never falls back
 *   to the container's system resolver: in `on`/`dry-run` a resolver failure is
 *   a refused connection, not a silent bypass.
 * - `isForbiddenAddress` / `targetProblems` reject loopback, private, CGNAT,
 *   link-local and cloud-metadata destinations before any upstream socket is
 *   opened (DNS rebinding is covered by validating every returned address).
 *   DNS-leak verdicts live in `shared/purity.ts` (`evaluateDns`).
 */

import * as dgram from "node:dgram";
import * as net from "node:net";
import type { ResolvedAddress } from "../shared/interfaces";
import { type Clock, type TunnelTarget, SYSTEM_CLOCK } from "../shared/types";

/* ------------------------------------------------------------------------- */
/* Target safety                                                              */
/* ------------------------------------------------------------------------- */

function parseIpv4(address: string): [number, number, number, number] | null {
	const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
	if (!match) return null;
	const octets = match.slice(1).map(Number);
	return octets.every(part => part >= 0 && part <= 255) ? (octets as [number, number, number, number]) : null;
}

function isForbiddenIpv4(address: string): boolean {
	const octets = parseIpv4(address);
	if (!octets) return false;
	const [a, b, c] = octets;
	if (a === 0 || a === 10 || a === 127) return true;
	if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT, incl. Alibaba metadata
	if (a === 169 && b === 254) return true; // link-local, incl. 169.254.169.254
	if (a === 172 && b >= 16 && b <= 31) return true;
	if (a === 192 && b === 168) return true;
	if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, TEST-NET-1
	if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
	if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
	if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
	if (a >= 224) return true; // multicast + reserved + broadcast
	return false;
}

/** True for addresses a CONNECT tunnel must never reach. */
export function isForbiddenAddress(address: string): boolean {
	const bare = address
		.trim()
		.replace(/^\[|\]$/g, "")
		.toLowerCase();
	if (bare.length === 0) return true;
	if (net.isIPv4(bare)) return isForbiddenIpv4(bare);

	if (net.isIPv6(bare)) {
		const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(bare);
		if (mapped) return isForbiddenIpv4(mapped[1]);
		if (bare === "::" || bare === "::1") return true;
		const firstGroup = bare.split(":")[0];
		const prefix = Number.parseInt(firstGroup || "0", 16);
		if (Number.isNaN(prefix)) return true;
		if ((prefix & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
		if ((prefix & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
		if ((prefix & 0xff00) === 0xff00) return true; // ff00::/8 multicast
		// IPv4-compatible metadata forms (::127.0.0.1, ::169.254.169.254).
		if (/^::\d{1,3}(\.\d{1,3}){3}$/.test(bare)) {
			return isForbiddenIpv4(bare.slice(2));
		}
		return false;
	}

	// Not an IP literal: caller must resolve it first; treat as unsafe here.
	return true;
}

function hostnameSuffixMatch(host: string, suffix: string): boolean {
	const normalizedHost = host.toLowerCase().replace(/\.$/, "");
	const normalizedSuffix = suffix.toLowerCase().replace(/^\./, "").replace(/\.$/, "");
	if (normalizedSuffix.length === 0) return false;
	return normalizedHost === normalizedSuffix || normalizedHost.endsWith(`.${normalizedSuffix}`);
}

export interface TargetPolicy {
	/** Ports a CONNECT may target. Empty/omitted means no port restriction. */
	allowedPorts?: readonly number[];
	/** When non-empty, only these domains (or subdomains) may be targeted. */
	allowedDomains?: readonly string[];
	/** Always refused, takes precedence over `allowedDomains`. */
	deniedDomains?: readonly string[];
}

export const DEFAULT_ALLOWED_PORTS: readonly number[] = [80, 443];

export interface TargetCheckResult {
	ok: boolean;
	problems: string[];
	reason?: "forbidden_target";
}

/**
 * Validates a CONNECT authority against policy and the resolved addresses.
 * `addresses` is the full resolver answer (all records, not one pick); pass
 * `null` to check domain/port policy only, before resolution.
 */
export function targetProblems(
	target: TunnelTarget,
	addresses: readonly ResolvedAddress[] | null,
	policy: TargetPolicy = {},
): TargetCheckResult {
	const problems: string[] = [];
	const ports = policy.allowedPorts && policy.allowedPorts.length > 0 ? policy.allowedPorts : null;
	if (ports && !ports.includes(target.port)) {
		problems.push(`port ${target.port} is not allowed`);
	}

	const host = target.host.toLowerCase();
	for (const denied of policy.deniedDomains ?? []) {
		if (hostnameSuffixMatch(host, denied)) problems.push(`domain ${target.host} is denied`);
	}
	if (policy.allowedDomains && policy.allowedDomains.length > 0) {
		if (!policy.allowedDomains.some(allowed => hostnameSuffixMatch(host, allowed))) {
			problems.push(`domain ${target.host} is not in the allow list`);
		}
	}

	if (addresses !== null) {
		if (addresses.length === 0) {
			problems.push(`target ${target.host} did not resolve`);
		}
		for (const record of addresses) {
			if (isForbiddenAddress(record.address)) {
				problems.push(`target ${target.host} resolves to forbidden address ${record.address}`);
			}
		}
	}

	return problems.length > 0 ? { ok: false, problems, reason: "forbidden_target" } : { ok: true, problems };
}

/* ------------------------------------------------------------------------- */
/* Built-in DNS client                                                        */
/* ------------------------------------------------------------------------- */

class DnsTruncatedError extends Error {
	constructor() {
		super("DNS response truncated; retry over TCP");
	}
}

const TYPE_A = 1;
const TYPE_AAAA = 28;
const CLASS_IN = 1;
const MAX_CACHE_ENTRIES = 512;

interface DnsAnswer {
	address: string;
	family: 4 | 6;
	ttl: number;
}

interface CacheEntry {
	addresses: ResolvedAddress[];
	expiresAt: number;
}

export interface DnsHostResolverOptions {
	/** `ip`, `ip:port`, or `[ipv6]:port`. Defaults to port 53. */
	servers: readonly string[];
	protocol?: "udp" | "tcp";
	timeoutMs?: number;
	cacheTtlSec?: number;
	clock?: Clock;
}

export interface DnsServerAddress {
	host: string;
	port: number;
}

/** Parses `ip`, `ip:port`, or `[ipv6]:port` into a socket destination. */
export function parseDnsServer(server: string): DnsServerAddress {
	const trimmed = server.trim();
	if (trimmed.startsWith("[")) {
		const end = trimmed.indexOf("]");
		if (end < 0) throw new Error(`invalid DNS server address: ${server}`);
		const host = trimmed.slice(1, end);
		const rest = trimmed.slice(end + 1);
		const portText = rest.startsWith(":") ? rest.slice(1) : "";
		if (!net.isIP(host)) throw new Error(`invalid DNS server address: ${server}`);
		const port = portText ? Number.parseInt(portText, 10) : 53;
		if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`invalid DNS server port: ${server}`);
		return { host, port };
	}
	const lastColon = trimmed.lastIndexOf(":");
	if (lastColon > 0 && net.isIP(trimmed) === 0) {
		const host = trimmed.slice(0, lastColon);
		const portText = trimmed.slice(lastColon + 1);
		if (!net.isIP(host) || !/^\d{1,5}$/.test(portText)) throw new Error(`invalid DNS server address: ${server}`);
		const port = Number.parseInt(portText, 10);
		if (port <= 0 || port > 65535) throw new Error(`invalid DNS server port: ${server}`);
		return { host, port };
	}
	if (!net.isIP(trimmed)) throw new Error(`invalid DNS server address: ${server}`);
	return { host: trimmed, port: 53 };
}

function encodeName(name: string): Buffer {
	const trimmed = name.replace(/\.$/, "");
	const labels = trimmed.split(".");
	const chunks: Buffer[] = [];
	for (const label of labels) {
		const bytes = Buffer.from(label, "utf8");
		if (bytes.length === 0 || bytes.length > 63) {
			throw new Error(`invalid DNS label in ${name}`);
		}
		chunks.push(Buffer.from([bytes.length]), bytes);
	}
	chunks.push(Buffer.from([0]));
	const buffer = Buffer.concat(chunks);
	if (buffer.length > 255) throw new Error(`DNS name too long: ${name}`);
	return buffer;
}

export function buildDnsQuery(name: string, type: number, id: number): Buffer {
	const header = Buffer.alloc(12);
	header.writeUInt16BE(id & 0xffff, 0);
	header.writeUInt16BE(0x0100, 2); // recursion desired
	header.writeUInt16BE(1, 4); // qdcount
	const question = Buffer.alloc(4);
	question.writeUInt16BE(type, 0);
	question.writeUInt16BE(CLASS_IN, 2);
	return Buffer.concat([header, encodeName(name), question]);
}

function decodeName(buffer: Buffer, offset: number): { name: string; next: number } {
	const labels: string[] = [];
	let cursor = offset;
	let next = -1;
	for (let hops = 0; hops < 32; hops++) {
		if (cursor >= buffer.length) throw new Error("truncated DNS name");
		const length = buffer[cursor];
		if (length === 0) {
			if (next < 0) next = cursor + 1;
			return { name: labels.join("."), next };
		}
		if ((length & 0xc0) === 0xc0) {
			if (cursor + 1 >= buffer.length) throw new Error("truncated DNS pointer");
			const pointer = ((length & 0x3f) << 8) | buffer[cursor + 1];
			if (next < 0) next = cursor + 2;
			cursor = pointer;
			continue;
		}
		cursor += 1;
		if (cursor + length > buffer.length) throw new Error("truncated DNS label");
		labels.push(buffer.toString("utf8", cursor, cursor + length));
		cursor += length;
	}
	throw new Error("DNS compression pointer loop");
}

export interface ParsedDnsResponse {
	id: number;
	rcode: number;
	truncated: boolean;
	answers: DnsAnswer[];
}

function formatIpv6(bytes: Buffer): string {
	const groups: string[] = [];
	for (let index = 0; index < 16; index += 2) groups.push(bytes.readUInt16BE(index).toString(16));
	// Compress the longest run of zero groups for readability/canonical form.
	let bestStart = -1;
	let bestLength = 0;
	let runStart = -1;
	let runLength = 0;
	for (let index = 0; index < groups.length; index++) {
		if (groups[index] === "0") {
			if (runStart < 0) runStart = index;
			runLength += 1;
			if (runLength > bestLength) {
				bestLength = runLength;
				bestStart = runStart;
			}
		} else {
			runStart = -1;
			runLength = 0;
		}
	}
	if (bestLength < 2) return groups.join(":");
	const head = groups.slice(0, bestStart).join(":");
	const tail = groups.slice(bestStart + bestLength).join(":");
	return `${head}::${tail}`;
}

export function parseDnsResponse(buffer: Buffer): ParsedDnsResponse {
	if (buffer.length < 12) throw new Error("short DNS response");
	const id = buffer.readUInt16BE(0);
	const flags = buffer.readUInt16BE(2);
	const rcode = flags & 0x000f;
	const truncated = (flags & 0x0200) !== 0;
	const qdcount = buffer.readUInt16BE(4);
	const ancount = buffer.readUInt16BE(6);
	let offset = 12;
	for (let index = 0; index < qdcount; index++) {
		offset = decodeName(buffer, offset).next;
		offset += 4; // qtype + qclass
	}
	const answers: DnsAnswer[] = [];
	for (let index = 0; index < ancount; index++) {
		const decoded = decodeName(buffer, offset);
		offset = decoded.next;
		if (offset + 10 > buffer.length) throw new Error("truncated DNS answer");
		const type = buffer.readUInt16BE(offset);
		const ttl = buffer.readUInt32BE(offset + 4);
		const rdlength = buffer.readUInt16BE(offset + 8);
		offset += 10;
		if (offset + rdlength > buffer.length) throw new Error("truncated DNS rdata");
		if (type === TYPE_A && rdlength === 4) {
			answers.push({
				address: `${buffer[offset]}.${buffer[offset + 1]}.${buffer[offset + 2]}.${buffer[offset + 3]}`,
				family: 4,
				ttl,
			});
		} else if (type === TYPE_AAAA && rdlength === 16) {
			answers.push({ address: formatIpv6(buffer.subarray(offset, offset + 16)), family: 6, ttl });
		}
		offset += rdlength;
	}
	return { id, rcode, truncated, answers };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
		promise.then(
			value => {
				clearTimeout(timer);
				resolve(value);
			},
			error => {
				clearTimeout(timer);
				reject(error);
			},
		);
	});
}

/**
 * DNS resolver bound to explicit servers. Queries A then AAAA, retries across
 * all configured servers, and caches answers for min(cacheTtlSec, record TTL).
 */
export class DnsHostResolver {
	readonly servers: string[];
	readonly protocol: "udp" | "tcp";
	readonly timeoutMs: number;
	readonly cacheTtlSec: number;
	private readonly clock: Clock;
	private readonly cache = new Map<string, CacheEntry>();
	private nextQueryId = 1;

	private readonly parsedServers: DnsServerAddress[];

	constructor(options: DnsHostResolverOptions) {
		if (options.servers.length === 0) {
			throw new Error("DnsHostResolver requires at least one DNS server");
		}
		this.parsedServers = options.servers.map(server => parseDnsServer(server));
		this.servers = [...options.servers];
		this.protocol = options.protocol ?? "udp";
		this.timeoutMs = options.timeoutMs ?? 2500;
		this.cacheTtlSec = options.cacheTtlSec ?? 300;
		this.clock = options.clock ?? SYSTEM_CLOCK;
	}

	async resolve(hostname: string): Promise<ResolvedAddress[]> {
		const host = hostname
			.trim()
			.replace(/^\[|\]$/g, "")
			.toLowerCase();
		if (host.length === 0) throw new Error("empty hostname");
		const literalFamily = net.isIPv4(host) ? 4 : net.isIPv6(host) ? 6 : 0;
		if (literalFamily !== 0) {
			return [{ address: host, family: literalFamily as 4 | 6 }];
		}

		const cached = this.cacheGet(host);
		if (cached) return cached;

		const answers = await this.queryAll(host);
		if (answers.length === 0) throw new Error(`no A/AAAA records for ${host}`);
		const addresses: ResolvedAddress[] = answers.map(answer => ({ address: answer.address, family: answer.family }));
		this.cacheSet(host, addresses, answers);
		return addresses;
	}

	clearCache(): void {
		this.cache.clear();
	}

	private cacheGet(host: string): ResolvedAddress[] | null {
		const entry = this.cache.get(host);
		if (!entry) return null;
		if (entry.expiresAt <= this.clock.now()) {
			this.cache.delete(host);
			return null;
		}
		return entry.addresses;
	}

	private cacheSet(host: string, addresses: ResolvedAddress[], answers: DnsAnswer[]): void {
		if (this.cacheTtlSec <= 0) return;
		const recordTtl = Math.min(...answers.map(answer => answer.ttl));
		const ttlMs = Math.min(this.cacheTtlSec * 1000, Math.max(0, recordTtl) * 1000);
		if (ttlMs <= 0) return;
		if (this.cache.size >= MAX_CACHE_ENTRIES) {
			const oldest = this.cache.keys().next().value;
			if (oldest !== undefined) this.cache.delete(oldest);
		}
		this.cache.set(host, { addresses, expiresAt: this.clock.now() + ttlMs });
	}

	private async queryAll(host: string): Promise<DnsAnswer[]> {
		const errors: string[] = [];
		for (const server of this.parsedServers) {
			const label = server.port === 53 ? server.host : `${server.host}:${server.port}`;
			try {
				const ipv4 = await this.queryServer(server, host, TYPE_A);
				if (ipv4.length > 0) return ipv4;
				const ipv6 = await this.queryServer(server, host, TYPE_AAAA);
				if (ipv6.length > 0) return ipv6;
			} catch (error) {
				errors.push(`${label}: ${error instanceof Error ? error.message : String(error)}`);
			}
		}
		throw new Error(`DNS query failed for ${host} (${errors.join("; ") || "no answers"})`);
	}

	private async queryServer(server: DnsServerAddress, host: string, type: number): Promise<DnsAnswer[]> {
		const id = this.nextQueryId;
		this.nextQueryId = (this.nextQueryId + 1) & 0xffff;
		const query = buildDnsQuery(host, type, id);
		const timeoutMessage = `DNS timeout (${this.timeoutMs}ms)`;
		if (this.protocol === "tcp") {
			return withTimeout(this.queryTcp(server, query, id), this.timeoutMs, timeoutMessage);
		}
		try {
			return await withTimeout(this.queryUdp(server, query, id), this.timeoutMs, timeoutMessage);
		} catch (error) {
			if (error instanceof DnsTruncatedError) {
				return withTimeout(this.queryTcp(server, query, id), this.timeoutMs, timeoutMessage);
			}
			throw error;
		}
	}

	private queryUdp(server: DnsServerAddress, query: Buffer, id: number): Promise<DnsAnswer[]> {
		const family = net.isIPv6(server.host) ? "udp6" : "udp4";
		return new Promise<DnsAnswer[]>((resolve, reject) => {
			const socket = dgram.createSocket(family);
			let settled = false;
			const finish = (error: Error | null, answers?: DnsAnswer[]) => {
				if (settled) return;
				settled = true;
				socket.close();
				if (error) reject(error);
				else resolve(answers ?? []);
			};
			socket.on("error", error => finish(error));
			socket.on("message", message => {
				try {
					const parsed = parseDnsResponse(message);
					if (parsed.id !== id) return; // stale/spoofed response; keep waiting
					if (parsed.truncated) {
						finish(new DnsTruncatedError());
						return;
					}
					if (parsed.rcode !== 0 && parsed.rcode !== 3) {
						finish(new Error(`DNS rcode ${parsed.rcode}`));
						return;
					}
					finish(null, parsed.answers);
				} catch (error) {
					finish(error instanceof Error ? error : new Error(String(error)));
				}
			});
			socket.send(query, 0, query.length, server.port, server.host, error => {
				if (error) finish(error);
			});
		});
	}

	private queryTcp(server: DnsServerAddress, query: Buffer, id: number): Promise<DnsAnswer[]> {
		return new Promise<DnsAnswer[]>((resolve, reject) => {
			const socket = net.connect({ host: server.host, port: server.port });
			let buffer = Buffer.alloc(0);
			let settled = false;
			const finish = (error: Error | null, answers?: DnsAnswer[]) => {
				if (settled) return;
				settled = true;
				socket.destroy();
				if (error) reject(error);
				else resolve(answers ?? []);
			};
			socket.setTimeout(this.timeoutMs, () => finish(new Error("DNS TCP timeout")));
			socket.on("error", error => finish(error));
			socket.on("connect", () => {
				const framed = Buffer.alloc(2 + query.length);
				framed.writeUInt16BE(query.length, 0);
				query.copy(framed, 2);
				socket.write(framed);
			});
			socket.on("data", chunk => {
				buffer = Buffer.concat([buffer, typeof chunk === "string" ? Buffer.from(chunk) : chunk]);
				if (buffer.length < 2) return;
				const length = buffer.readUInt16BE(0);
				if (buffer.length < 2 + length) return;
				try {
					const parsed = parseDnsResponse(buffer.subarray(2, 2 + length));
					if (parsed.id !== id) return;
					if (parsed.rcode !== 0 && parsed.rcode !== 3) {
						finish(new Error(`DNS rcode ${parsed.rcode}`));
						return;
					}
					finish(null, parsed.answers);
				} catch (error) {
					finish(error instanceof Error ? error : new Error(String(error)));
				}
			});
		});
	}
}
