import { afterEach, describe, expect, it } from "bun:test";
import * as net from "node:net";
import type {
	DockerBuildSpec,
	DockerContainerInfo,
	DockerExecResult,
	DockerRunner,
	DockerRunSpec,
	GateLogger,
} from "@oh-my-pi/omp-gate";
import { DockerCliError } from "@oh-my-pi/omp-gate/host/docker";
import {
	DockerProxyFallbackError,
	type LoopbackProxyEndpoint,
	type LoopbackProxyHost,
	parseDeadDockerProxyEndpoint,
	startDirectConnectProxy,
} from "@oh-my-pi/omp-gate/host/docker-proxy-fallback";
import { runDockerBuildWithProxyFallback } from "@oh-my-pi/omp-gate/host/launcher";

const servers: net.Server[] = [];
const sockets: net.Socket[] = [];
const proxies: Awaited<ReturnType<typeof startDirectConnectProxy>>[] = [];

const SPEC: DockerBuildSpec = {
	contextDir: "/tmp/gate-context",
	dockerfile: "/tmp/gate-context/Dockerfile",
	tag: "omp-gate:test",
};

afterEach(async () => {
	for (const proxy of proxies.splice(0)) {
		await proxy.close().catch(() => {});
	}
	for (const socket of sockets.splice(0)) {
		socket.destroy();
	}
	for (const server of servers.splice(0)) {
		if (!server.listening) continue;
		await new Promise<void>(resolve => server.close(() => resolve()));
	}
});

async function listen(server: net.Server, host = "127.0.0.1"): Promise<number> {
	servers.push(server);
	const { promise, resolve, reject } = Promise.withResolvers<number>();
	server.once("error", reject);
	server.listen({ host, port: 0, exclusive: true }, () => {
		server.off("error", reject);
		const address = server.address();
		if (typeof address !== "object" || address === null) {
			reject(new Error("server did not expose an address"));
			return;
		}
		resolve(address.port);
	});
	return promise;
}

async function startEchoServer(): Promise<number> {
	const server = net.createServer({ allowHalfOpen: false }, socket => {
		sockets.push(socket);
		socket.on("error", () => {});
		socket.on("data", chunk => socket.write(chunk));
	});
	return listen(server);
}

/** Reserve a loopback port, then release it so the fallback can bind it. */
async function reserveClosedLoopbackPort(): Promise<number> {
	const server = net.createServer();
	const port = await listen(server);
	await new Promise<void>(resolve => server.close(() => resolve()));
	const index = servers.indexOf(server);
	if (index >= 0) servers.splice(index, 1);
	return port;
}

interface RawConnectResult {
	socket: net.Socket;
	statusLine: string;
	rest: Buffer;
}

/** Raw CONNECT client; resolves once the response head is in. */
async function rawConnect(port: number, authority: string): Promise<RawConnectResult> {
	const { promise, resolve, reject } = Promise.withResolvers<RawConnectResult>();
	const socket = net.connect({ host: "127.0.0.1", port });
	sockets.push(socket);
	let buffer = Buffer.alloc(0);
	const timer = setTimeout(() => {
		socket.destroy();
		reject(new Error(`timed out waiting for CONNECT ${authority}`));
	}, 5_000);
	const onData = (chunk: Buffer) => {
		buffer = Buffer.concat([buffer, chunk]);
		const end = buffer.indexOf("\r\n\r\n");
		if (end < 0) return;
		clearTimeout(timer);
		socket.off("data", onData);
		const [statusLine = ""] = buffer.subarray(0, end).toString("latin1").split("\r\n", 1);
		resolve({ socket, statusLine, rest: Buffer.from(buffer.subarray(end + 4)) });
	};
	socket.on("data", onData);
	socket.on("error", error => {
		clearTimeout(timer);
		reject(error);
	});
	socket.once("connect", () => socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`));
	return promise;
}

function readBytes(socket: net.Socket, length: number): Promise<Buffer> {
	const { promise, resolve, reject } = Promise.withResolvers<Buffer>();
	let buffer = Buffer.alloc(0);
	const cleanup = () => {
		clearTimeout(timer);
		socket.off("data", onData);
		socket.off("error", onError);
	};
	const onData = (chunk: Buffer) => {
		buffer = Buffer.concat([buffer, chunk]);
		if (buffer.length >= length) {
			cleanup();
			resolve(buffer.subarray(0, length));
		}
	};
	const onError = (error: Error) => {
		cleanup();
		reject(error);
	};
	const timer = setTimeout(() => {
		cleanup();
		reject(new Error(`timed out reading ${length} bytes`));
	}, 5_000);
	socket.on("data", onData);
	socket.on("error", onError);
	return promise;
}

async function sendRequestAndReadStatusLine(port: number, request: string): Promise<string> {
	const socket = net.connect({ host: "127.0.0.1", port });
	sockets.push(socket);
	const { promise, resolve, reject } = Promise.withResolvers<string>();
	let buffer = "";
	const timer = setTimeout(() => {
		socket.destroy();
		reject(new Error("timed out waiting for a response status line"));
	}, 5_000);
	const onData = (chunk: Buffer) => {
		buffer += chunk.toString("latin1");
		const end = buffer.indexOf("\r\n");
		if (end < 0) return;
		clearTimeout(timer);
		socket.off("data", onData);
		resolve(buffer.slice(0, end));
	};
	socket.on("data", onData);
	socket.on("error", error => {
		clearTimeout(timer);
		reject(error);
	});
	socket.once("connect", () => socket.write(request));
	return promise;
}

function canConnect(port: number): Promise<boolean> {
	const { promise, resolve } = Promise.withResolvers<boolean>();
	const socket = net.connect({ host: "127.0.0.1", port });
	sockets.push(socket);
	const timer = setTimeout(() => {
		socket.destroy();
		resolve(false);
	}, 2_000);
	socket.once("connect", () => {
		clearTimeout(timer);
		socket.destroy();
		resolve(true);
	});
	socket.once("error", () => {
		clearTimeout(timer);
		resolve(false);
	});
	return promise;
}

function waitForClose(socket: net.Socket, timeoutMs = 3_000): Promise<void> {
	if (socket.destroyed) return Promise.resolve();
	const { promise, resolve, reject } = Promise.withResolvers<void>();
	const timer = setTimeout(() => reject(new Error("socket did not close")), timeoutMs);
	socket.once("close", () => {
		clearTimeout(timer);
		resolve();
	});
	return promise;
}

function wireHost(host: string): string {
	return host.includes(":") ? `[${host}]` : host;
}

function deadProxyStderr(host: string, port: number): string {
	return `ERROR: failed to solve: failed to resolve source metadata for docker.io/library/oven/bun:1.4.4-slim: proxyconnect tcp: dial tcp ${wireHost(host)}:${port}: connect: connection refused`;
}

class ScriptedDockerRunner implements DockerRunner {
	readonly calls: DockerBuildSpec[] = [];
	#build: (spec: DockerBuildSpec, call: number) => Promise<void>;

	constructor(build: (spec: DockerBuildSpec, call: number) => Promise<void>) {
		this.#build = build;
	}

	async build(spec: DockerBuildSpec): Promise<void> {
		this.calls.push(spec);
		await this.#build(spec, this.calls.length);
	}

	async version(): Promise<string> {
		throw new Error("unexpected DockerRunner.version call");
	}

	async inspect(): Promise<DockerContainerInfo | null> {
		throw new Error("unexpected DockerRunner.inspect call");
	}

	async run(_spec: DockerRunSpec): Promise<string> {
		throw new Error("unexpected DockerRunner.run call");
	}

	async start(): Promise<void> {
		throw new Error("unexpected DockerRunner.start call");
	}

	async stop(): Promise<void> {
		throw new Error("unexpected DockerRunner.stop call");
	}

	async remove(): Promise<void> {
		throw new Error("unexpected DockerRunner.remove call");
	}

	async logs(): Promise<string> {
		throw new Error("unexpected DockerRunner.logs call");
	}

	async exec(): Promise<DockerExecResult> {
		throw new Error("unexpected DockerRunner.exec call");
	}

	async imageExists(): Promise<boolean> {
		throw new Error("unexpected DockerRunner.imageExists call");
	}
}

interface LoggedEvent {
	level: "debug" | "info" | "warn" | "error";
	message: string;
	fields?: Record<string, unknown>;
}

class RecordingLogger implements GateLogger {
	readonly events: LoggedEvent[] = [];

	debug(message: string, fields?: Record<string, unknown>): void {
		this.events.push({ level: "debug", message, fields });
	}

	info(message: string, fields?: Record<string, unknown>): void {
		this.events.push({ level: "info", message, fields });
	}

	warn(message: string, fields?: Record<string, unknown>): void {
		this.events.push({ level: "warn", message, fields });
	}

	error(message: string, fields?: Record<string, unknown>): void {
		this.events.push({ level: "error", message, fields });
	}
}

describe("dead docker proxy detection", () => {
	it("parses loopback endpoints from proxyconnect connection-refused errors", () => {
		// `wire` is the unbracketed host; `deadProxyStderr` adds IPv6 brackets.
		const cases: Array<{ host: LoopbackProxyHost; wire: string; port: number }> = [
			{ host: "127.0.0.1", wire: "127.0.0.1", port: 7897 },
			{ host: "localhost", wire: "localhost", port: 3128 },
			{ host: "::1", wire: "::1", port: 7897 },
		];
		for (const { host, wire, port } of cases) {
			const stderr = deadProxyStderr(wire, port);
			const error = new DockerCliError("command_failed", `docker build exited with code 1: ${stderr}`, {
				exitCode: 1,
				stderr,
			});
			expect(parseDeadDockerProxyEndpoint(error)).toEqual({ host, port });
		}
	});

	it("parses generic errors that carry the docker message", () => {
		const error = new Error(
			'Get "https://registry-1.docker.io/v2/": proxyconnect tcp: dial tcp 127.0.0.1:8080: connect: connection refused',
		);
		expect(parseDeadDockerProxyEndpoint(error)).toEqual({ host: "127.0.0.1", port: 8080 });
	});

	it("ignores unrelated failures and non-loopback endpoints", () => {
		expect(parseDeadDockerProxyEndpoint(new Error("no space left on device"))).toBeNull();
		expect(
			parseDeadDockerProxyEndpoint(
				new Error("proxyconnect tcp: dial tcp 10.0.0.1:7897: connect: connection refused"),
			),
		).toBeNull();
		expect(
			parseDeadDockerProxyEndpoint(
				new Error("proxyconnect tcp: dial tcp 127.0.0.1:7897: connect: connection timed out"),
			),
		).toBeNull();
		expect(
			parseDeadDockerProxyEndpoint(new Error("dial tcp 127.0.0.1:7897: connect: connection refused")),
		).toBeNull();
		expect(
			parseDeadDockerProxyEndpoint(new Error("proxyconnect tcp: dial tcp 127.0.0.1:0: connect: connection refused")),
		).toBeNull();
	});
});

describe("direct CONNECT proxy", () => {
	it("tunnels CONNECT requests to a local upstream and releases its port", async () => {
		const upstreamPort = await startEchoServer();
		const proxy = await startDirectConnectProxy({ host: "127.0.0.1", port: 0 });
		proxies.push(proxy);
		expect(proxy.port).toBeGreaterThan(0);

		const tunnel = await rawConnect(proxy.port, `127.0.0.1:${upstreamPort}`);
		expect(tunnel.statusLine).toBe("HTTP/1.1 200 Connection Established");
		tunnel.socket.write("hello gate");
		expect((await readBytes(tunnel.socket, 10)).toString()).toBe("hello gate");
		tunnel.socket.destroy();

		await proxy.close();
		expect(await canConnect(proxy.port)).toBe(false);
	});

	it("closes an active tunnel on shutdown", async () => {
		const upstreamPort = await startEchoServer();
		const proxy = await startDirectConnectProxy({ host: "127.0.0.1", port: 0 });
		proxies.push(proxy);
		const tunnel = await rawConnect(proxy.port, `127.0.0.1:${upstreamPort}`);
		const closed = waitForClose(tunnel.socket);
		await proxy.close();
		await closed;
	});

	it("answers non-CONNECT requests with 405 and malformed CONNECT with 400", async () => {
		const proxy = await startDirectConnectProxy({ host: "127.0.0.1", port: 0 });
		proxies.push(proxy);
		expect(
			await sendRequestAndReadStatusLine(
				proxy.port,
				"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
			),
		).toBe("HTTP/1.1 405 Method Not Allowed");
		expect(await sendRequestAndReadStatusLine(proxy.port, "CONNECT nonsense HTTP/1.1\r\n\r\n")).toBe(
			"HTTP/1.1 400 Bad Request",
		);
	});

	it("answers 502 when the CONNECT target refuses the connection", async () => {
		const upstreamPort = await reserveClosedLoopbackPort();
		const proxy = await startDirectConnectProxy({ host: "127.0.0.1", port: 0 });
		proxies.push(proxy);
		const tunnel = await rawConnect(proxy.port, `127.0.0.1:${upstreamPort}`);
		expect(tunnel.statusLine).toBe("HTTP/1.1 502 Bad Gateway");
		tunnel.socket.destroy();
	});

	it("fails clearly when the endpoint cannot be bound", async () => {
		const blocker = net.createServer();
		const port = await listen(blocker);
		let caught: unknown;
		try {
			await startDirectConnectProxy({ host: "127.0.0.1", port });
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(DockerProxyFallbackError);
		expect((caught as Error).message).toContain(`cannot bind direct CONNECT proxy on 127.0.0.1:${port}`);
	});

	it("refuses non-loopback bind requests", async () => {
		let caught: unknown;
		try {
			await startDirectConnectProxy({ host: "10.0.0.1" as LoopbackProxyHost, port: 1234 });
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(DockerProxyFallbackError);
		expect((caught as Error).message).toContain("non-loopback endpoint");
	});
});

describe("docker build proxy fallback", () => {
	it("retries once through the exact dead endpoint, tunnels CONNECT traffic, and closes the helper", async () => {
		const upstreamPort = await startEchoServer();
		const deadPort = await reserveClosedLoopbackPort();
		let tunneled = false;
		const runner = new ScriptedDockerRunner(async (_spec, call) => {
			if (call === 1) {
				const stderr = deadProxyStderr("127.0.0.1", deadPort);
				throw new DockerCliError("command_failed", `docker build exited with code 1: ${stderr}`, {
					exitCode: 1,
					stderr,
				});
			}
			expect(await canConnect(deadPort)).toBe(true);
			const tunnel = await rawConnect(deadPort, `127.0.0.1:${upstreamPort}`);
			expect(tunnel.statusLine).toBe("HTTP/1.1 200 Connection Established");
			tunnel.socket.write("ping");
			expect((await readBytes(tunnel.socket, 4)).toString()).toBe("ping");
			tunnel.socket.destroy();
			tunneled = true;
		});
		const logger = new RecordingLogger();

		const result = await runDockerBuildWithProxyFallback({ runner, spec: SPEC, logger });

		expect(result).toEqual({ proxyFallback: true, proxyEndpoint: { host: "127.0.0.1", port: deadPort } });
		expect(runner.calls).toHaveLength(2);
		expect(tunneled).toBe(true);
		const warnings = logger.events.filter(event => event.level === "warn");
		expect(warnings).toHaveLength(1);
		expect(warnings[0]?.fields).toEqual(expect.objectContaining({ proxy: `127.0.0.1:${deadPort}` }));
		expect(logger.events.some(event => event.level === "info" && event.message.includes("retrying"))).toBe(true);
		expect(await canConnect(deadPort)).toBe(false);
	});

	it("closes the helper when the retry also fails", async () => {
		const deadPort = await reserveClosedLoopbackPort();
		const runner = new ScriptedDockerRunner(async (_spec, call) => {
			if (call === 1) {
				const stderr = deadProxyStderr("127.0.0.1", deadPort);
				throw new DockerCliError("command_failed", `docker build exited with code 1: ${stderr}`, {
					exitCode: 1,
					stderr,
				});
			}
			throw new DockerCliError("command_failed", "docker build failed on retry", {
				exitCode: 1,
				stderr: "retry boom",
			});
		});

		await expect(runDockerBuildWithProxyFallback({ runner, spec: SPEC })).rejects.toThrow(
			"docker build failed on retry",
		);
		expect(runner.calls).toHaveLength(2);
		expect(await canConnect(deadPort)).toBe(false);
	});

	it("does not start a helper when the build succeeds", async () => {
		let started = 0;
		const runner = new ScriptedDockerRunner(async () => {});
		const result = await runDockerBuildWithProxyFallback({
			runner,
			spec: SPEC,
			startProxy: async () => {
				started += 1;
				throw new Error("helper must not start");
			},
		});
		expect(result).toEqual({ proxyFallback: false, proxyEndpoint: null });
		expect(started).toBe(0);
		expect(runner.calls).toHaveLength(1);
	});

	it("does not start a helper for unrelated build failures", async () => {
		let started = 0;
		const runner = new ScriptedDockerRunner(async () => {
			throw new DockerCliError("command_failed", "docker build exited with code 1: no space left on device", {
				exitCode: 1,
				stderr: "no space left on device",
			});
		});
		await expect(
			runDockerBuildWithProxyFallback({
				runner,
				spec: SPEC,
				startProxy: async (endpoint: LoopbackProxyEndpoint) => {
					started += 1;
					throw new Error(`helper must not start for ${endpoint.host}:${endpoint.port}`);
				},
			}),
		).rejects.toBeInstanceOf(DockerCliError);
		expect(started).toBe(0);
		expect(runner.calls).toHaveLength(1);
	});

	it("does not start a helper for non-loopback proxy endpoints", async () => {
		let started = 0;
		const stderr = deadProxyStderr("10.0.0.1", 7897);
		const runner = new ScriptedDockerRunner(async () => {
			throw new DockerCliError("command_failed", `docker build exited with code 1: ${stderr}`, {
				exitCode: 1,
				stderr,
			});
		});
		await expect(
			runDockerBuildWithProxyFallback({
				runner,
				spec: SPEC,
				startProxy: async () => {
					started += 1;
					throw new Error("helper must not start");
				},
			}),
		).rejects.toBeInstanceOf(DockerCliError);
		expect(started).toBe(0);
		expect(runner.calls).toHaveLength(1);
	});
});
