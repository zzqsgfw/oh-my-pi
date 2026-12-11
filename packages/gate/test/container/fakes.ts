/**
 * Deterministic fakes for container gate tests. Everything binds 127.0.0.1 on
 * ephemeral ports; no test touches Docker or the real network.
 */

import * as net from "node:net";
import type {
	ConnectRequest,
	Connector,
	DnsLeakProbe,
	HostResolver,
	ResolvedAddress,
} from "../../src/shared/interfaces";
import {
	type Clock,
	type DnsSnapshot,
	type EgressProbe,
	type EgressProbeRequest,
	type EgressProbeResult,
	type GateConfig,
	type GateMode,
	type PurityEvaluator,
	type PurityEvaluationInput,
	type PuritySnapshot,
	type PurityVerdict,
	createDefaultGateConfig,
} from "../../src/shared/types";
import type { ContainerGateServerOptions, FullCheckProvider, PuritySnapshotProvider } from "../../src/container/server";
import { ContainerGateServer } from "../../src/container/server";
import type { TargetPolicy } from "../../src/container/dns";

export class FakeClock implements Clock {
	private currentMs: number;

	constructor(startMs = 1_700_000_000_000) {
		this.currentMs = startMs;
	}

	now(): number {
		return this.currentMs;
	}

	isoNow(): string {
		return new Date(this.currentMs).toISOString();
	}

	sleep(ms: number): Promise<void> {
		// Park on a real (unref'd) timer so the shared watcher's poll loop does
		// not spin; tests drive time through advance()/check() instead.
		return new Promise<void>(resolve => {
			const timer = setTimeout(() => {
				this.currentMs += ms;
				resolve();
			}, ms);
			timer.unref?.();
		});
	}

	advance(ms: number): void {
		this.currentMs += ms;
	}
}

export type ProbeResponder = (request: EgressProbeRequest) => EgressProbeResult | Promise<EgressProbeResult>;

export class FakeProbe implements EgressProbe {
	calls: EgressProbeRequest[] = [];
	responder: ProbeResponder;

	constructor(responder?: ProbeResponder) {
		this.responder = responder ?? (() => okResult("93.184.216.34"));
	}

	async probe(request: EgressProbeRequest): Promise<EgressProbeResult> {
		this.calls.push(request);
		return await this.responder(request);
	}

	setIp(ip: string): void {
		this.responder = () => okResult(ip);
	}

	setFailure(error = "probe unavailable"): void {
		this.responder = () => ({
			ok: false,
			ip: null,
			url: null,
			at: new Date().toISOString(),
			error,
		});
	}
}

export function okResult(ip: string): EgressProbeResult {
	return { ok: true, ip, url: "https://probe.test/trace", at: new Date().toISOString(), error: null };
}

export class FakeResolver implements HostResolver {
	calls: string[] = [];
	answers = new Map<string, ResolvedAddress[] | Error>();
	defaultAnswers: ResolvedAddress[] = [{ address: "93.184.216.34", family: 4 }];

	async resolve(hostname: string): Promise<ResolvedAddress[]> {
		this.calls.push(hostname);
		const entry = this.answers.get(hostname);
		if (entry instanceof Error) throw entry;
		return entry ?? this.defaultAnswers;
	}
}

export class FakeConnector implements Connector {
	requests: ConnectRequest[] = [];

	constructor(private readonly localPort: number) {}

	async connect(request: ConnectRequest): Promise<net.Socket> {
		this.requests.push({ host: request.host, port: request.port });
		return await new Promise<net.Socket>((resolve, reject) => {
			const socket = net.connect({ host: "127.0.0.1", port: this.localPort });
			const onAbort = () => {
				socket.destroy();
				reject(new Error("aborted"));
			};
			if (request.signal?.aborted) {
				onAbort();
				return;
			}
			request.signal?.addEventListener("abort", onAbort, { once: true });
			socket.once("connect", () => {
				request.signal?.removeEventListener("abort", onAbort);
				resolve(socket);
			});
			socket.once("error", error => {
				request.signal?.removeEventListener("abort", onAbort);
				reject(error);
			});
		});
	}
}

export interface EchoServer {
	port: number;
	connections: () => number;
	openSockets: () => number;
	close(): Promise<void>;
}

export async function startEchoServer(): Promise<EchoServer> {
	let total = 0;
	const sockets = new Set<net.Socket>();
	const server = net.createServer(socket => {
		total += 1;
		sockets.add(socket);
		socket.on("error", () => {});
		socket.on("close", () => sockets.delete(socket));
		socket.on("data", chunk => socket.write(chunk));
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	const port = address && typeof address === "object" ? address.port : 0;
	return {
		port,
		connections: () => total,
		openSockets: () => sockets.size,
		async close() {
			for (const socket of sockets) socket.destroy();
			await new Promise<void>(resolve => server.close(() => resolve()));
		},
	};
}

export function fakePurityEvaluator(verdict: Omit<PurityVerdict, "snapshot">): PurityEvaluator {
	return {
		config: createDefaultGateConfig().purity,
		evaluate(input: PurityEvaluationInput): PurityVerdict {
			return { ...verdict, snapshot: input.snapshot };
		},
	};
}

export class FakePurityProbe implements PuritySnapshotProvider {
	snapshot: PuritySnapshot | null = {
		at: new Date().toISOString(),
		ip: "93.184.216.34",
		cdnping: null,
		ip125: null,
		risk: null,
		errors: [],
	};

	async probe(): Promise<PuritySnapshot | null> {
		return this.snapshot;
	}
}

export class FakeDnsLeakProbe implements DnsLeakProbe {
	snapshot: DnsSnapshot | null = {
		resolvers: ["1.1.1.1"],
		geo: [{ ip: "1.1.1.1", countryCode: "SG", isp: "Cloudflare" }],
		hasChinaResolver: false,
		ispSet: ["Cloudflare"],
		at: new Date().toISOString(),
	};

	async probe(): Promise<DnsSnapshot | null> {
		return this.snapshot;
	}
}

export interface HarnessOptions {
	mode?: GateMode;
	probe?: FakeProbe;
	resolver?: FakeResolver;
	targetPolicy?: TargetPolicy;
	purity?: PurityEvaluator;
	purityProbe?: PuritySnapshotProvider;
	dnsLeakProbe?: DnsLeakProbe;
	fullCheck?: FullCheckProvider;
	checkCacheMs?: number;
	allowedIps?: string[];
	configOverrides?: (config: GateConfig) => void;
	/** Extra server options (e.g. reload factories); overrides the defaults. */
	serverOptions?: Partial<ContainerGateServerOptions>;
}

export interface Harness {
	gate: ContainerGateServer;
	clock: FakeClock;
	probe: FakeProbe;
	resolver: FakeResolver;
	connector: FakeConnector;
	echo: EchoServer;
	config: GateConfig;
	close(): Promise<void>;
}

export async function startHarness(options: HarnessOptions = {}): Promise<Harness> {
	const clock = new FakeClock();
	const echo = await startEchoServer();
	const probe = options.probe ?? new FakeProbe();
	const resolver = options.resolver ?? new FakeResolver();
	const connector = new FakeConnector(echo.port);
	const config = createDefaultGateConfig();
	config.gate.port = 0;
	config.egress = {
		probeUrls: ["https://probe.test/trace"],
		allowed: options.allowedIps ?? ["93.184.216.34"],
		intervalMs: 3_600_000,
		freshnessMs: 10_000,
		failClosed: true,
	};
	options.configOverrides?.(config);
	const gate = new ContainerGateServer({
		config,
		configHash: "test-config-hash",
		mode: options.mode ?? "on",
		adminToken: "test-admin-token",
		probe,
		resolver,
		connector,
		purity: options.purity,
		purityProbe: options.purityProbe,
		dnsLeakProbe: options.dnsLeakProbe,
		fullCheck: options.fullCheck,
		clock,
		checkCacheMs: options.checkCacheMs,
		targetPolicy: options.targetPolicy,
		connectTimeoutMs: 2000,
		...options.serverOptions,
	});
	await gate.start();
	return {
		gate,
		clock,
		probe,
		resolver,
		connector,
		echo,
		config,
		async close() {
			await gate.stop();
			await echo.close();
		},
	};
}

export interface ConnectResult {
	socket: net.Socket;
	statusLine: string;
	headers: Record<string, string>;
	rest: Buffer;
}

/** Raw HTTP CONNECT client; resolves once response headers are in. */
export function connectThrough(port: number, authority: string): Promise<ConnectResult> {
	return new Promise((resolve, reject) => {
		const socket = net.connect(port, "127.0.0.1");
		let buffer = Buffer.alloc(0);
		const timer = setTimeout(() => {
			socket.destroy();
			reject(new Error(`CONNECT ${authority} timed out`));
		}, 5000);
		const onData = (chunk: Buffer) => {
			buffer = Buffer.concat([buffer, chunk]);
			const end = buffer.indexOf("\r\n\r\n");
			if (end < 0) return;
			clearTimeout(timer);
			socket.off("data", onData);
			const head = buffer.subarray(0, end).toString("utf8");
			const [statusLine, ...lines] = head.split("\r\n");
			const headers: Record<string, string> = {};
			for (const line of lines) {
				const index = line.indexOf(":");
				if (index > 0) headers[line.slice(0, index).trim().toLowerCase()] = line.slice(index + 1).trim();
			}
			resolve({ socket, statusLine, headers, rest: buffer.subarray(end + 4) });
		};
		socket.on("data", onData);
		socket.on("error", error => {
			clearTimeout(timer);
			reject(error);
		});
		socket.on("connect", () => {
			socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
		});
	});
}

/** Reads until the predicate matches or the socket closes/times out. */
export function readUntil(socket: net.Socket, predicate: (text: string) => boolean, timeoutMs = 5000): Promise<string> {
	return new Promise((resolve, reject) => {
		let text = "";
		const timer = setTimeout(() => {
			socket.off("data", onData);
			reject(new Error(`read timed out; got ${JSON.stringify(text)}`));
		}, timeoutMs);
		const onData = (chunk: Buffer) => {
			text += chunk.toString("utf8");
			if (predicate(text)) {
				clearTimeout(timer);
				socket.off("data", onData);
				resolve(text);
			}
		};
		socket.on("data", onData);
		socket.on("close", () => {
			clearTimeout(timer);
			socket.off("data", onData);
			if (predicate(text)) resolve(text);
			else reject(new Error(`socket closed; got ${JSON.stringify(text)}`));
		});
	});
}

export function waitForClose(socket: net.Socket, timeoutMs = 3000): Promise<void> {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("socket did not close")), timeoutMs);
		socket.once("close", () => {
			clearTimeout(timer);
			resolve();
		});
	});
}

export function sleep(ms: number): Promise<void> {
	return new Promise(resolve => setTimeout(resolve, ms));
}
