/**
 * End-to-end local execution through a fake broker socket: the bridge runs
 * argv without an allowlist (permissive default), streams stdout, caps
 * output, writes metadata-only audit lines, and honors an explicit allowlist
 * or cwd root when one is configured.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/bridge/audit";
import { RemoteBridge } from "../src/bridge/bridge";
import { parseBridgeConfig, type BridgeConfig } from "../src/bridge/config";

const TOKEN_ENV = "OMP_TEST_EXEC_TOOLS_TOKEN";
const TOKEN = "super-secret-tools-token";
const originalWebSocket = globalThis.WebSocket;
const log = { info: () => {}, error: () => {} };

type Frame = Record<string, any>;

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];

	readyState = FakeWebSocket.CONNECTING;
	sent: Frame[] = [];
	onopen: (() => void) | null = null;
	onmessage: ((event: MessageEvent) => void) | null = null;
	onerror: ((event: Event) => void) | null = null;
	onclose: ((event: CloseEvent) => void) | null = null;

	constructor(
		readonly url: string,
		readonly options?: Bun.WebSocketOptions,
	) {
		FakeWebSocket.instances.push(this);
	}

	send(data: string): void {
		this.sent.push(JSON.parse(data) as Frame);
	}

	close(): void {
		this.readyState = FakeWebSocket.CLOSED;
	}

	server(frame: Frame): void {
		this.onmessage?.({ data: JSON.stringify(frame) } as MessageEvent);
	}
}

const ack: Frame = {
	type: "hello_ack",
	protocol: 1,
	bridgeId: "fake",
	server: { name: "fake-broker", version: "1" },
	heartbeatMs: 30_000,
	jobTimeoutMs: 30_000,
	maxOutputBytes: 256 * 1024,
};

async function waitFor<T>(read: () => T | undefined, label: string, timeoutMs = 5_000): Promise<T> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		const value = read();
		if (value !== undefined) return value;
		await Bun.sleep(20);
	}
	throw new Error(`timed out waiting for ${label}`);
}

function makeBridge(section: Record<string, unknown>, auditLog?: string) {
	const config: BridgeConfig = parseBridgeConfig({
		url: "wss://edge.example/v1/tools/bridge",
		tokenEnv: TOKEN_ENV,
		...(auditLog === undefined ? {} : { auditLog }),
		...section,
	});
	const bridge = new RemoteBridge(config, new AuditLog(config.auditLog), log);
	bridge.start();
	const ws = FakeWebSocket.instances.at(-1);
	if (!ws) throw new Error("bridge did not open a socket");
	ws.readyState = FakeWebSocket.OPEN;
	ws.onopen?.();
	ws.server(ack);
	return { bridge, ws };
}

afterEach(() => {
	globalThis.WebSocket = originalWebSocket;
	delete process.env[TOKEN_ENV];
	FakeWebSocket.instances = [];
});

describe("permissive execution", () => {
	test("runs argv with no allowlist, cwd root or safePath and audits metadata", async () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-exec-"));
		const auditLog = join(dir, "audit.jsonl");
		try {
			const { bridge, ws } = makeBridge({}, auditLog);

			ws.server({ type: "exec", jobId: "job-1", argv: ["sh", "-c", "printf bridge-ok"], cwd: process.cwd() });
			const result = await waitFor(
				() => ws.sent.find(frame => frame.type === "result" && frame.jobId === "job-1"),
				"exec result",
			);

			expect(result.exitCode).toBe(0);
			expect(result.timedOut).toBe(false);
			expect(result.cancelled).toBe(false);
			expect(result.denied).toBeUndefined();
			const stdout = ws.sent
				.filter(frame => frame.type === "stdout" && frame.jobId === "job-1")
				.map(frame => Buffer.from(frame.data, "base64").toString("utf8"))
				.join("");
			expect(stdout).toBe("bridge-ok");

			const audit = await waitFor(
				() => {
					try {
						const text = readFileSync(auditLog, "utf8");
						return text.includes('"exec_end"') ? text : undefined;
					} catch {
						return undefined;
					}
				},
				"audit exec_end",
			);
			expect(audit).toContain('"exec_start"');
			expect(audit).toContain('"exec_end"');
			expect(audit).toContain("job-1");
			expect(audit).not.toContain(TOKEN);
			expect(bridge.statusText()).not.toContain(TOKEN);
			bridge.stop();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("an explicit allowlist still narrows execution", async () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const { bridge, ws } = makeBridge({ allowlist: ["sh"] });
		try {
			ws.server({
				type: "exec",
				jobId: "job-denied",
				argv: ["definitely-not-on-the-allowlist"],
				cwd: process.cwd(),
			});
			const result = await waitFor(
				() => ws.sent.find(frame => frame.type === "result" && frame.jobId === "job-denied"),
				"denied result",
			);
			expect(result.denied).toBe("command_not_allowed");
		} finally {
			bridge.stop();
		}
	});

	test("an explicit cwdRoot still confines absolute cwd", async () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const { bridge, ws } = makeBridge({ cwdRoot: process.cwd() });
		try {
			ws.server({ type: "exec", jobId: "job-cwd", argv: ["sh", "-c", "true"], cwd: "/" });
			const result = await waitFor(
				() => ws.sent.find(frame => frame.type === "result" && frame.jobId === "job-cwd"),
				"cwd denial",
			);
			expect(result.denied).toBe("cwd_outside_root");
		} finally {
			bridge.stop();
		}
	});
});

describe("relay string sanitization", () => {
	test("strips control characters from hello_ack, broker errors and policy status", () => {
		process.env[TOKEN_ENV] = TOKEN;
		(globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
		const errors: string[] = [];
		const captureLog = {
			info: () => {},
			error: (message: string) => errors.push(message),
		};
		const dir = mkdtempSync(join(tmpdir(), "omp-bridge-sanitize-"));
		const evilTool = join(dir, "tool\u001b[31mecho");
		writeFileSync(evilTool, "#!/bin/sh\n", { mode: 0o755 });
		chmodSync(evilTool, 0o755);
		const config = parseBridgeConfig({
			url: "wss://edge.example/v1/tools/bridge",
			tokenEnv: TOKEN_ENV,
			allowlist: [evilTool],
			cwdRoot: dir,
		});
		const bridge = new RemoteBridge(config, new AuditLog(undefined), captureLog);
		try {
			bridge.start();
			const ws = FakeWebSocket.instances.at(-1)!;
			ws.readyState = FakeWebSocket.OPEN;
			ws.onopen?.();
			ws.server({
				...ack,
				server: { name: "bad\u001b[31mname", version: "1\u0007\u009b" },
			});
			ws.server({ type: "error", code: "internal_error", message: "boom\u001b[2J\u0007" });

			const status = bridge.statusText();
			for (const text of [status, errors.join("\n")]) {
				expect(text).not.toContain("\u001b");
				expect(text).not.toContain("\u0007");
				expect(text).not.toContain("\u009b");
			}
			expect(status).toContain("server: bad");
			expect(status).toContain("last error: broker error internal_error: boom");
			expect(status).toContain("allowlist:");
		} finally {
			bridge.stop();
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
