import { afterEach, describe, expect, it } from "bun:test";
import * as dgram from "node:dgram";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { readPersistedMode, resolveStartupMode, startGateRuntime } from "../../src/container/runtime";
import { createDefaultGateConfig } from "../../src/shared/types";
import type { GateConfig } from "../../src/shared/types";
import { FakeProbe } from "./fakes";

const tempDirs: string[] = [];

async function tempDir(): Promise<string> {
	const dir = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-runtime-"));
	tempDirs.push(dir);
	return dir;
}

afterEach(async () => {
	for (const dir of tempDirs.splice(0)) await fs.rm(dir, { recursive: true, force: true });
});

describe("startup mode persistence", () => {
	it("prefers the env override, then the persisted mode, then the config default", () => {
		const config = createDefaultGateConfig();
		config.gate.defaultMode = "dry-run";
		expect(resolveStartupMode(config, {}, "off")).toBe("off");
		expect(resolveStartupMode(config, { OMP_GATE_MODE: "on" }, "off")).toBe("on");
		expect(resolveStartupMode(config, { OMP_GATE_MODE: "bogus" }, "off")).toBe("off");
		expect(resolveStartupMode(config, {}, null)).toBe("dry-run");
	});

	it("reads a persisted mode and treats a corrupt state file as absent", async () => {
		const dir = await tempDir();
		const file = path.join(dir, "state.json");
		await fs.writeFile(file, `${JSON.stringify({ mode: "off" })}\n`);
		expect(await readPersistedMode(file)).toBe("off");
		await fs.writeFile(file, "{not json");
		expect(await readPersistedMode(file)).toBeNull();
		expect(await readPersistedMode(path.join(dir, "missing.json"))).toBeNull();
	});
});

describe("gate runtime", () => {
	it("serves an ephemeral loopback gate and stops cleanly", async () => {
		const config: GateConfig = createDefaultGateConfig();
		config.gate.port = 0;
		config.egress = {
			probeUrls: ["https://probe.test/trace"],
			allowed: ["93.184.216.34"],
			intervalMs: 3_600_000,
			freshnessMs: 10_000,
			failClosed: true,
		};
		const probe = new FakeProbe();
		const runtime = await startGateRuntime({
			config,
			configHash: "runtime-test",
			mode: "dry-run",
			adminToken: "runtime-token",
			port: 0,
			probe,
		});
		try {
			expect(runtime.server.port).toBeGreaterThan(0);
			const health = await fetch(`${runtime.server.url}/healthz`);
			expect(health.status).toBe(200);
			const body = (await health.json()) as { mode: string };
			expect(body.mode).toBe("dry-run");
		} finally {
			await runtime.stop();
		}
	});
});

/* ------------------------------------------------------------------------- */
/* DNS-bound egress probe                                                     */
/* ------------------------------------------------------------------------- */

interface DnsMock {
	port: number;
	queries(): number;
	names(): string[];
	close(): Promise<void>;
}

/** Minimal loopback DNS server: answers every A query with 127.0.0.1. */
async function startDnsMock(): Promise<DnsMock> {
	const socket = dgram.createSocket("udp4");
	const names: string[] = [];
	socket.on("message", (message, rinfo) => {
		const query = Buffer.from(message);
		names.push(queryName(query));
		socket.send(buildDnsResponse(query, "127.0.0.1"), rinfo.port, rinfo.address);
	});
	await new Promise<void>((resolve, reject) => {
		socket.once("error", reject);
		socket.bind(0, "127.0.0.1", () => resolve());
	});
	const address = socket.address();
	return {
		port: address.port,
		queries: () => names.length,
		names: () => [...names],
		close: () => new Promise<void>(resolve => socket.close(() => resolve())),
	};
}

function queryName(query: Buffer): string {
	const labels: string[] = [];
	let offset = 12;
	while (query[offset] !== 0) {
		const length = query[offset];
		labels.push(query.toString("utf8", offset + 1, offset + 1 + length));
		offset += 1 + length;
	}
	return labels.join(".");
}

function buildDnsResponse(query: Buffer, ip: string): Buffer {
	const id = query.readUInt16BE(0);
	const qtype = query.readUInt16BE(query.length - 4);
	const header = Buffer.alloc(12);
	header.writeUInt16BE(id, 0);
	header.writeUInt16BE(0x8180, 2);
	header.writeUInt16BE(1, 4);
	const answers: Buffer[] = [];
	if (qtype === 1) {
		const rdata = Buffer.from(ip.split(".").map(Number));
		const answer = Buffer.alloc(12 + rdata.length);
		answer.writeUInt16BE(0xc00c, 0);
		answer.writeUInt16BE(1, 2);
		answer.writeUInt16BE(1, 4);
		answer.writeUInt32BE(60, 6);
		answer.writeUInt16BE(rdata.length, 10);
		rdata.copy(answer, 12);
		answers.push(answer);
	}
	header.writeUInt16BE(answers.length, 6);
	return Buffer.concat([header, query.subarray(12), ...answers]);
}

interface ProbeHttpServer {
	port: number;
	close(): Promise<void>;
}

/** Loopback endpoint that answers every request with a fixed egress IP. */
async function startProbeHttpServer(ip: string): Promise<ProbeHttpServer> {
	const server = http.createServer((_req, res) => {
		res.writeHead(200, { "content-type": "text/plain" });
		res.end(`${ip}\n`);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	const port = address && typeof address === "object" ? address.port : 0;
	return { port, close: () => new Promise<void>(resolve => server.close(() => resolve())) };
}

function probeConfig(dnsPort: number, probeUrl: string): GateConfig {
	const config = createDefaultGateConfig();
	config.gate.port = 0;
	config.dns.servers = [`127.0.0.1:${dnsPort}`];
	config.dns.timeoutMs = 500;
	config.egress = {
		probeUrls: [probeUrl],
		allowed: ["203.0.113.7"],
		intervalMs: 3_600_000,
		freshnessMs: 10_000,
		failClosed: true,
	};
	return config;
}

describe("egress probe DNS binding", () => {
	it("resolves the probe URL host through the configured DNS servers", async () => {
		const dns = await startDnsMock();
		const httpServer = await startProbeHttpServer("203.0.113.7");
		const config = probeConfig(dns.port, `http://probe.gate.test:${httpServer.port}/trace`);
		const runtime = await startGateRuntime({
			config,
			configHash: "runtime-dns-probe",
			mode: "dry-run",
			adminToken: "runtime-token",
			port: 0,
		});
		try {
			expect(dns.names()).toContain("probe.gate.test");
			const egress = runtime.server.getState().egress;
			expect(egress?.state).toBe("ok");
			expect(egress?.ip).toBe("203.0.113.7");
		} finally {
			await runtime.stop();
			await httpServer.close();
			await dns.close();
		}
	});

	it("rebinds the probe to the reloaded DNS servers instead of reusing the old resolver", async () => {
		const firstDns = await startDnsMock();
		const secondDns = await startDnsMock();
		const httpServer = await startProbeHttpServer("203.0.113.7");
		const config = probeConfig(firstDns.port, `http://first.probe.test:${httpServer.port}/trace`);
		const runtime = await startGateRuntime({
			config,
			configHash: "runtime-dns-probe-reload",
			mode: "dry-run",
			adminToken: "runtime-token",
			port: 0,
		});
		try {
			expect(firstDns.names()).toContain("first.probe.test");
			expect(secondDns.queries()).toBe(0);
			expect(runtime.server.getState().egress?.state).toBe("ok");
			const firstQueriesBeforeReload = firstDns.queries();

			const reloaded = probeConfig(secondDns.port, `http://second.probe.test:${httpServer.port}/trace`);
			await runtime.server.reloadConfig(reloaded, "runtime-dns-probe-reload-2");

			// The rebuilt watcher probes through the new config's resolver...
			expect(secondDns.names()).toContain("second.probe.test");
			expect(runtime.server.getState().egress?.state).toBe("ok");
			// ...and the old resolver is no longer consulted.
			expect(firstDns.queries()).toBe(firstQueriesBeforeReload);
			expect(firstDns.names()).not.toContain("second.probe.test");
		} finally {
			await runtime.stop();
			await httpServer.close();
			await firstDns.close();
			await secondDns.close();
		}
	});
});
