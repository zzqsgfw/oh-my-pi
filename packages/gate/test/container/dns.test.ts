import { afterEach, describe, expect, it } from "bun:test";
import * as dgram from "node:dgram";
import * as net from "node:net";
import {
	DnsHostResolver,
	buildDnsQuery,
	isForbiddenAddress,
	parseDnsResponse,
	parseDnsServer,
	targetProblems,
} from "../../src/container/dns";

const closers: Array<() => Promise<void>> = [];

afterEach(async () => {
	while (closers.length > 0) {
		const close = closers.pop();
		if (close) await close();
	}
});

function ipv4Bytes(ip: string): Buffer {
	return Buffer.from(ip.split(".").map(Number));
}

function buildResponse(
	query: Buffer,
	ips: readonly string[],
	options: { truncated?: boolean; ttl?: number } = {},
): Buffer {
	const id = query.readUInt16BE(0);
	const qtype = query.readUInt16BE(query.length - 4);
	const question = query.subarray(12);
	const header = Buffer.alloc(12);
	header.writeUInt16BE(id, 0);
	header.writeUInt16BE(0x8180 | (options.truncated ? 0x0200 : 0), 2);
	header.writeUInt16BE(1, 4);
	const selected = options.truncated ? [] : ips;
	header.writeUInt16BE(selected.length, 6);
	const ttl = options.ttl ?? 60;
	const answers: Buffer[] = [];
	for (const ip of selected) {
		const family = net.isIPv6(ip) ? 28 : 1;
		if (family !== qtype) continue;
		const rdata = family === 28 ? ipv6Bytes(ip) : ipv4Bytes(ip);
		const answer = Buffer.alloc(12 + rdata.length);
		answer.writeUInt16BE(0xc00c, 0);
		answer.writeUInt16BE(family, 2);
		answer.writeUInt16BE(1, 4);
		answer.writeUInt32BE(ttl, 6);
		answer.writeUInt16BE(rdata.length, 10);
		rdata.copy(answer, 12);
		answers.push(answer);
	}
	header.writeUInt16BE(answers.length, 6);
	return Buffer.concat([header, question, ...answers]);
}

function ipv6Bytes(ip: string): Buffer {
	const [head, tail] = ip.split("::") as [string, string | undefined];
	const headGroups = head.length > 0 ? head.split(":") : [];
	const tailGroups = tail && tail.length > 0 ? tail.split(":") : [];
	const fill = 8 - headGroups.length - tailGroups.length;
	const groups = [...headGroups, ...Array.from({ length: fill }, () => "0"), ...tailGroups];
	const buffer = Buffer.alloc(16);
	groups.forEach((group, index) => buffer.writeUInt16BE(Number.parseInt(group, 16), index * 2));
	return buffer;
}

async function startUdpDns(
	handler: (query: Buffer) => Buffer | null,
): Promise<{ port: number; queries: () => number }> {
	const socket = dgram.createSocket("udp4");
	let count = 0;
	socket.on("message", (message, rinfo) => {
		count += 1;
		const response = handler(Buffer.from(message));
		if (response) socket.send(response, rinfo.port, rinfo.address);
	});
	await new Promise<void>((resolve, reject) => {
		socket.once("error", reject);
		socket.bind(0, "127.0.0.1", () => resolve());
	});
	const address = socket.address();
	closers.push(() => new Promise<void>(resolve => socket.close(() => resolve())));
	return { port: address.port, queries: () => count };
}

async function startTcpDnsOnPort(port: number, handler: (query: Buffer) => Buffer | null): Promise<{ port: number }> {
	const server = net.createServer(socket => {
		socket.on("error", () => {});
		let buffer = Buffer.alloc(0);
		socket.on("data", chunk => {
			buffer = Buffer.concat([buffer, typeof chunk === "string" ? Buffer.from(chunk) : chunk]);
			while (buffer.length >= 2) {
				const length = buffer.readUInt16BE(0);
				if (buffer.length < 2 + length) return;
				const query = buffer.subarray(2, 2 + length);
				buffer = buffer.subarray(2 + length);
				const response = handler(query);
				if (response) {
					const framed = Buffer.alloc(2 + response.length);
					framed.writeUInt16BE(response.length, 0);
					response.copy(framed, 2);
					socket.write(framed);
				}
			}
		});
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	const boundPort = address && typeof address === "object" ? address.port : port;
	closers.push(() => new Promise<void>(resolve => server.close(() => resolve())));
	return { port: boundPort };
}

async function startTcpDns(handler: (query: Buffer) => Buffer | null): Promise<{ port: number }> {
	return startTcpDnsOnPort(0, handler);
}

describe("address safety", () => {
	it("rejects private, loopback, metadata, and mapped forms", () => {
		const forbidden = [
			"127.0.0.1",
			"10.1.2.3",
			"172.16.0.1",
			"172.31.255.255",
			"192.168.1.1",
			"169.254.169.254",
			"100.100.100.200",
			"0.0.0.0",
			"224.0.0.1",
			"255.255.255.255",
			"::1",
			"::",
			"fe80::1",
			"fd00:ec2::254",
			"::ffff:127.0.0.1",
			"::ffff:169.254.169.254",
			"not-an-ip",
		];
		for (const address of forbidden) {
			expect(isForbiddenAddress(address)).toBe(true);
		}
		const allowed = ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2001:4860:4860::8888", "2606:4700::1111"];
		for (const address of allowed) {
			expect(isForbiddenAddress(address)).toBe(false);
		}
	});
});

describe("target policy", () => {
	it("checks ports, domains, and every resolved address", () => {
		const allowed = targetProblems({ host: "api.openai.com", port: 443 }, [{ address: "93.184.216.34", family: 4 }], {
			allowedPorts: [443],
			allowedDomains: ["openai.com"],
		});
		expect(allowed.ok).toBe(true);

		const port = targetProblems({ host: "api.openai.com", port: 22 }, null, { allowedPorts: [443] });
		expect(port.ok).toBe(false);
		expect(port.problems[0]).toContain("port 22");

		const domain = targetProblems({ host: "evil.example", port: 443 }, null, {
			allowedDomains: ["openai.com"],
		});
		expect(domain.ok).toBe(false);

		const denied = targetProblems({ host: "tracker.openai.com", port: 443 }, null, {
			deniedDomains: ["openai.com"],
		});
		expect(denied.ok).toBe(false);

		const mixed = targetProblems({ host: "rebind.test", port: 443 }, [
			{ address: "93.184.216.34", family: 4 },
			{ address: "10.0.0.1", family: 4 },
		]);
		expect(mixed.ok).toBe(false);
		expect(mixed.reason).toBe("forbidden_target");

		const empty = targetProblems({ host: "gone.test", port: 443 }, []);
		expect(empty.ok).toBe(false);
	});
});

describe("DNS wire format", () => {
	it("parses a generated response", () => {
		const query = buildDnsQuery("example.test", 1, 7);
		const response = buildResponse(query, ["93.184.216.34"]);
		const parsed = parseDnsResponse(response);
		expect(parsed.id).toBe(7);
		expect(parsed.answers[0].address).toBe("93.184.216.34");
		expect(parsed.answers[0].family).toBe(4);
	});

	it("rejects short or truncated packets", () => {
		expect(() => parseDnsResponse(Buffer.from([0, 1, 2]))).toThrow();
		const query = buildDnsQuery("example.test", 1, 7);
		expect(() => parseDnsResponse(buildResponse(query, ["93.184.216.34"]).subarray(0, 20))).toThrow();
	});

	it("parses server addresses with and without ports", () => {
		expect(parseDnsServer("1.1.1.1")).toEqual({ host: "1.1.1.1", port: 53 });
		expect(parseDnsServer("1.1.1.1:5353")).toEqual({ host: "1.1.1.1", port: 5353 });
		expect(parseDnsServer("[2001:db8::1]:5353")).toEqual({ host: "2001:db8::1", port: 5353 });
		expect(parseDnsServer("2001:db8::1")).toEqual({ host: "2001:db8::1", port: 53 });
		expect(() => parseDnsServer("not-a-dns")).toThrow();
	});
});

describe("DnsHostResolver", () => {
	it("resolves over UDP and caches the answer", async () => {
		const udp = await startUdpDns(query => buildResponse(query, ["93.184.216.34"]));
		const resolver = new DnsHostResolver({ servers: [`127.0.0.1:${udp.port}`], timeoutMs: 500, cacheTtlSec: 300 });
		const first = await resolver.resolve("example.test");
		expect(first).toEqual([{ address: "93.184.216.34", family: 4 }]);
		const queries = udp.queries();
		const second = await resolver.resolve("example.test");
		expect(second).toEqual(first);
		expect(udp.queries()).toBe(queries);
	});

	it("falls back to AAAA when there is no A record", async () => {
		const udp = await startUdpDns(query => {
			const qtype = query.readUInt16BE(query.length - 4);
			return qtype === 1 ? buildResponse(query, []) : buildResponse(query, ["2606:4700::1111"]);
		});
		const resolver = new DnsHostResolver({ servers: [`127.0.0.1:${udp.port}`], timeoutMs: 500 });
		const addresses = await resolver.resolve("v6.test");
		expect(addresses).toEqual([{ address: "2606:4700::1111", family: 6 }]);
	});

	it("retries truncated UDP answers over TCP", async () => {
		const tcp = await startTcpDns(query => buildResponse(query, ["93.184.216.34"]));
		const port = tcp.port;
		// Same numeric port on UDP and TCP: UDP answers with TC, forcing the
		// resolver to retry over TCP.
		const udpSocket = dgram.createSocket("udp4");
		udpSocket.on("message", (message, rinfo) => {
			udpSocket.send(buildResponse(Buffer.from(message), [], { truncated: true }), rinfo.port, rinfo.address);
		});
		await new Promise<void>((resolve, reject) => {
			udpSocket.once("error", reject);
			udpSocket.bind(port, "127.0.0.1", () => resolve());
		});
		closers.push(() => new Promise<void>(resolve => udpSocket.close(() => resolve())));

		const resolver = new DnsHostResolver({ servers: [`127.0.0.1:${port}`], timeoutMs: 500 });
		const addresses = await resolver.resolve("truncated.test");
		expect(addresses).toEqual([{ address: "93.184.216.34", family: 4 }]);
	});

	it("supports TCP-only resolution", async () => {
		const tcp = await startTcpDns(query => buildResponse(query, ["93.184.216.34"]));
		const resolver = new DnsHostResolver({
			servers: [`127.0.0.1:${tcp.port}`],
			protocol: "tcp",
			timeoutMs: 500,
		});
		const addresses = await resolver.resolve("tcp.test");
		expect(addresses).toEqual([{ address: "93.184.216.34", family: 4 }]);
	});

	it("times out when the server never answers", async () => {
		const udp = await startUdpDns(() => null);
		const resolver = new DnsHostResolver({ servers: [`127.0.0.1:${udp.port}`], timeoutMs: 80 });
		await expect(resolver.resolve("silent.test")).rejects.toThrow(/DNS/);
	});

	it("returns private answers unchanged so target policy can reject them", async () => {
		const udp = await startUdpDns(query => buildResponse(query, ["127.0.0.1"]));
		const resolver = new DnsHostResolver({ servers: [`127.0.0.1:${udp.port}`], timeoutMs: 500 });
		const addresses = await resolver.resolve("rebind.test");
		const check = targetProblems({ host: "rebind.test", port: 443 }, addresses);
		expect(check.ok).toBe(false);
		expect(check.reason).toBe("forbidden_target");
	});

	it("requires at least one server", () => {
		expect(() => new DnsHostResolver({ servers: [] })).toThrow();
	});
});
