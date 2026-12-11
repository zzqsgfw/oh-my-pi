import type { ServerWebSocket } from "bun";
import { randomUUID } from "node:crypto";
import {
	isErrorCode,
	isRecord,
	PROTOCOL_VERSION,
	SERVER_NAME,
	SERVER_VERSION,
	type CancelFrame,
	type ClientFrame,
	type ErrorCode,
	type ExecFrame,
	type HelloFrame,
	type PingFrame,
	type ResultFrame,
	type ServerFrame,
	type StreamFrame,
} from "./protocol";

export interface BrokerSettings {
	heartbeatMs: number;
	helloTimeoutMs: number;
	jobTimeoutMs: number;
	maxOutputBytes: number;
	maxConcurrentJobs: number;
}

export interface ExecRequest {
	argv: string[];
	cwd?: string;
	timeoutMs?: number;
	env?: Record<string, string>;
	maxOutputBytes?: number;
}

export interface ExecOutcome {
	ok: boolean;
	status: number;
	jobId?: string;
	code?: ErrorCode;
	message?: string;
	exitCode?: number | null;
	signal?: string | number | null;
	durationMs?: number;
	stdout?: string;
	stderr?: string;
	stdoutBytes?: number;
	stderrBytes?: number;
	truncated?: boolean;
	timedOut?: boolean;
	cancelled?: boolean;
}

export interface ExecHandle {
	jobId?: string;
	result: Promise<ExecOutcome>;
}

export interface BrokerLog {
	(entry: Record<string, unknown>): void;
}

export interface WsData {
	id: string;
	helloDeadline?: ReturnType<typeof setTimeout>;
}

export type Ws = ServerWebSocket<WsData>;

interface Bridge {
	ws: Ws;
	bridgeId: string;
	client: string;
	connectedAt: number;
	lastSeen: number;
}

interface PendingJob {
	jobId: string;
	bridgeId: string;
	timeoutMs: number;
	maxOutputBytes: number;
	startedAt: number;
	stdout: Buffer[];
	stderr: Buffer[];
	stdoutSeen: number;
	stderrSeen: number;
	keptBytes: number;
	truncated: boolean;
	timer: ReturnType<typeof setTimeout>;
	resolve: (outcome: ExecOutcome) => void;
	settled: boolean;
}

const MAX_FRAME_CHARS = 2 * 1024 * 1024;
const MAX_BRIDGE_ID = 128;

/**
 * Owns the single local bridge socket and the jobs it is running.
 * Output is kept in memory only, is never logged, and dies with the job.
 */
export class ToolBroker {
	readonly #settings: BrokerSettings;
	readonly #log: BrokerLog;
	readonly #heartbeatTimer: ReturnType<typeof setInterval>;
	readonly #jobs = new Map<string, PendingJob>();
	#active: Bridge | undefined;
	#closed = false;

	constructor(settings: BrokerSettings, log: BrokerLog) {
		this.#settings = settings;
		this.#log = log;
		this.#heartbeatTimer = setInterval(() => this.#tick(), settings.heartbeatMs);
	}

	get bridgeOnline(): boolean {
		return this.#active !== undefined;
	}

	health(): { bridgeOnline: boolean; bridgeId?: string; jobs: number } {
		return {
			bridgeOnline: this.#active !== undefined,
			bridgeId: this.#active?.bridgeId,
			jobs: this.#jobs.size,
		};
	}

	handleOpen(ws: Ws): void {
		ws.data.helloDeadline = setTimeout(() => {
			this.#send(ws, {
				type: "error",
				code: "bridge_protocol_error",
				message: "hello was not received in time",
			});
			ws.close(4400, "hello timeout");
		}, this.#settings.helloTimeoutMs);
	}

	handleMessage(ws: Ws, raw: string | Buffer): void {
		if (typeof raw !== "string") {
			ws.close(4400, "binary frames are not used");
			return;
		}
		const frame = parseClientFrame(raw);
		if (frame === undefined) {
			this.#send(ws, {
				type: "error",
				code: "bridge_protocol_error",
				message: "malformed frame",
			});
			ws.close(4400, "malformed frame");
			return;
		}

		if (frame.type === "hello") {
			this.#handleHello(ws, frame);
			return;
		}

		if (this.#active?.ws !== ws) {
			this.#send(ws, {
				type: "error",
				code: "bridge_protocol_error",
				message: "send hello before other frames",
			});
			ws.close(4400, "hello required");
			return;
		}
		this.#active.lastSeen = Date.now();

		switch (frame.type) {
			case "pong":
				return;
			case "stdout":
			case "stderr":
				this.#handleStream(ws, frame);
				return;
			case "result":
				this.#handleResult(ws, frame);
				return;
			case "error":
				this.#log({
					event: "bridge_error",
					bridgeId: this.#active.bridgeId,
					code: frame.code,
					jobId: frame.jobId,
				});
				if (frame.jobId) {
					this.#settle(
						frame.jobId,
						this.#partialOutcome(frame.jobId, 502, "bridge_disconnected", frame.message || "bridge error"),
					);
				}
				return;
		}
	}

	handleClose(ws: Ws, code: number): void {
		if (ws.data.helloDeadline) {
			clearTimeout(ws.data.helloDeadline);
			ws.data.helloDeadline = undefined;
		}
		const active = this.#active;
		if (!active || active.ws !== ws) return;
		this.#active = undefined;
		this.#failJobs(active.bridgeId, 502, "bridge_disconnected", "local bridge disconnected");
		this.#log({
			event: "bridge_offline",
			bridgeId: active.bridgeId,
			code,
			lifetimeMs: Date.now() - active.connectedAt,
		});
	}

	exec(request: ExecRequest): ExecHandle {
		if (this.#closed) {
			return {
				result: Promise.resolve({
					ok: false,
					status: 503,
					code: "no_bridge_online",
					message: "broker is shutting down",
				}),
			};
		}
		const bridge = this.#active;
		if (!bridge) {
			return {
				result: Promise.resolve({
					ok: false,
					status: 503,
					code: "no_bridge_online",
					message: "no local OMP bridge is connected",
				}),
			};
		}
		if (this.#jobs.size >= this.#settings.maxConcurrentJobs) {
			return {
				result: Promise.resolve({
					ok: false,
					status: 429,
					code: "too_many_jobs",
					message: "the bridge is running too many jobs",
				}),
			};
		}

		const jobId = randomUUID();
		const timeoutMs = Math.min(request.timeoutMs ?? this.#settings.jobTimeoutMs, this.#settings.jobTimeoutMs);
		const maxOutputBytes = Math.min(
			request.maxOutputBytes ?? this.#settings.maxOutputBytes,
			this.#settings.maxOutputBytes,
		);
		const result = Promise.withResolvers<ExecOutcome>();
		const job: PendingJob = {
			jobId,
			bridgeId: bridge.bridgeId,
			timeoutMs,
			maxOutputBytes,
			startedAt: Date.now(),
			stdout: [],
			stderr: [],
			stdoutSeen: 0,
			stderrSeen: 0,
			keptBytes: 0,
			truncated: false,
			timer: setTimeout(() => this.#handleJobTimeout(jobId), timeoutMs + 2_000),
			resolve: result.resolve,
			settled: false,
		};
		this.#jobs.set(jobId, job);

		const frame: ExecFrame = {
			type: "exec",
			jobId,
			argv: request.argv,
			cwd: request.cwd,
			timeoutMs,
			env: request.env,
			maxOutputBytes,
		};
		if (!this.#send(bridge.ws, frame)) {
			this.#settle(jobId, {
				ok: false,
				status: 502,
				jobId,
				code: "bridge_disconnected",
				message: "could not send the job to the bridge",
			});
			return { jobId, result: result.promise };
		}

		this.#log({
			event: "job_dispatched",
			jobId,
			bridgeId: bridge.bridgeId,
			timeoutMs,
			maxOutputBytes,
		});
		return { jobId, result: result.promise };
	}

	cancel(jobId: string): boolean {
		const job = this.#jobs.get(jobId);
		if (!job) return false;
		this.#sendCancel(jobId, "cancelled by caller");
		this.#settle(
			jobId,
			this.#partialOutcome(jobId, 409, "cancelled", "job cancelled by caller", { cancelled: true }),
		);
		this.#log({ event: "job_cancelled", jobId, bridgeId: job.bridgeId });
		return true;
	}

	close(): void {
		this.#closed = true;
		clearInterval(this.#heartbeatTimer);
		if (this.#active) {
			this.#active.ws.close(1001, "broker shutting down");
			this.#active = undefined;
		}
		this.#failJobs(undefined, 503, "no_bridge_online", "broker is shutting down");
	}

	#handleHello(ws: Ws, frame: HelloFrame): void {
		if (ws.data.helloDeadline) {
			clearTimeout(ws.data.helloDeadline);
			ws.data.helloDeadline = undefined;
		}
		if (frame.protocol !== PROTOCOL_VERSION) {
			this.#send(ws, {
				type: "error",
				code: "bridge_protocol_error",
				message: `protocol ${frame.protocol} is not supported; expected ${PROTOCOL_VERSION}`,
			});
			ws.close(4426, "protocol mismatch");
			return;
		}

		const previous = this.#active;
		if (previous && previous.ws !== ws) {
			if (previous.bridgeId !== frame.bridgeId) {
				this.#send(ws, {
					type: "error",
					code: "bridge_protocol_error",
					message: "another bridge is already online",
				});
				ws.close(4429, "bridge limit reached");
				return;
			}
			this.#active = undefined;
			this.#failJobs(previous.bridgeId, 502, "bridge_disconnected", "bridge replaced by a newer connection");
			try {
				previous.ws.close(4409, "replaced by a new connection");
			} catch {
				// Already closed.
			}
		}

		this.#active = {
			ws,
			bridgeId: frame.bridgeId,
			client: `${frame.client.name}/${frame.client.version}`,
			connectedAt: Date.now(),
			lastSeen: Date.now(),
		};
		this.#send(ws, {
			type: "hello_ack",
			protocol: PROTOCOL_VERSION,
			server: { name: SERVER_NAME, version: SERVER_VERSION },
			bridgeId: frame.bridgeId,
			heartbeatMs: this.#settings.heartbeatMs,
			jobTimeoutMs: this.#settings.jobTimeoutMs,
			maxOutputBytes: this.#settings.maxOutputBytes,
		});
		this.#log({
			event: "bridge_online",
			bridgeId: frame.bridgeId,
			client: this.#active.client,
		});
	}

	#handleStream(ws: Ws, frame: StreamFrame): void {
		const job = this.#jobs.get(frame.jobId);
		if (!job || job.bridgeId !== this.#active?.bridgeId) return;
		if (frame.data.length > MAX_FRAME_CHARS) {
			ws.close(4400, "stream frame is too large");
			return;
		}
		const totalBytes = Buffer.byteLength(frame.data, "base64");
		if (frame.type === "stdout") job.stdoutSeen += totalBytes;
		else job.stderrSeen += totalBytes;

		const remaining = job.maxOutputBytes - job.keptBytes;
		if (remaining <= 0) {
			job.truncated = true;
			return;
		}
		const buffer = Buffer.from(frame.data, "base64");
		const keep = Math.min(remaining, buffer.length);
		if (keep > 0) {
			(frame.type === "stdout" ? job.stdout : job.stderr).push(buffer.subarray(0, keep));
			job.keptBytes += keep;
		}
		if (keep < buffer.length) job.truncated = true;
	}

	#handleResult(_ws: Ws, frame: ResultFrame): void {
		const job = this.#jobs.get(frame.jobId);
		if (!job) return;
		const base = {
			jobId: job.jobId,
			...this.#partialOutput(job),
			durationMs: frame.durationMs,
			exitCode: frame.exitCode,
			signal: frame.signal,
			stdoutBytes: Math.max(job.stdoutSeen, frame.stdoutBytes),
			stderrBytes: Math.max(job.stderrSeen, frame.stderrBytes),
			truncated: job.truncated || frame.truncated,
			timedOut: frame.timedOut,
			cancelled: frame.cancelled,
		};
		let outcome: ExecOutcome;
		if (frame.denied) {
			outcome = {
				ok: false,
				status: 403,
				code: frame.denied,
				message: frame.error ?? "local bridge denied the request",
				...base,
			};
		} else if (frame.failed) {
			outcome = {
				ok: false,
				status: failedStatus(frame.failed),
				code: frame.failed,
				message: frame.error ?? "local bridge could not run the job",
				...base,
			};
		} else if (frame.timedOut) {
			outcome = {
				ok: false,
				status: 504,
				code: "timeout",
				message: frame.error ?? "local exec timed out",
				...base,
			};
		} else if (frame.cancelled) {
			outcome = {
				ok: false,
				status: 409,
				code: "cancelled",
				message: frame.error ?? "local exec was cancelled",
				...base,
			};
		} else {
			outcome = { ok: true, status: 200, ...base };
		}
		this.#settle(job.jobId, outcome);
		this.#log({
			event: "job_finished",
			jobId: job.jobId,
			bridgeId: job.bridgeId,
			status: outcome.status,
			code: outcome.code,
			exitCode: frame.exitCode,
			durationMs: frame.durationMs,
			timedOut: frame.timedOut,
			cancelled: frame.cancelled,
			truncated: base.truncated,
		});
	}

	#handleJobTimeout(jobId: string): void {
		const job = this.#jobs.get(jobId);
		if (!job) return;
		this.#sendCancel(jobId, "timeout");
		this.#settle(
			jobId,
			this.#partialOutcome(jobId, 504, "timeout", "local exec did not finish in time", {
				timedOut: true,
			}),
		);
		this.#log({
			event: "job_timeout",
			jobId,
			bridgeId: job.bridgeId,
			timeoutMs: job.timeoutMs,
			durationMs: Date.now() - job.startedAt,
		});
	}

	#sendCancel(jobId: string, reason: string): void {
		const bridge = this.#active;
		if (!bridge) return;
		const frame: CancelFrame = { type: "cancel", jobId, reason };
		this.#send(bridge.ws, frame);
	}

	#settle(jobId: string, outcome: ExecOutcome): void {
		const job = this.#jobs.get(jobId);
		if (!job || job.settled) return;
		job.settled = true;
		clearTimeout(job.timer);
		this.#jobs.delete(jobId);
		job.resolve(outcome);
	}

	#failJobs(bridgeId: string | undefined, status: number, code: ErrorCode, message: string): void {
		for (const job of [...this.#jobs.values()]) {
			if (bridgeId !== undefined && job.bridgeId !== bridgeId) continue;
			this.#settle(job.jobId, this.#partialOutcome(job.jobId, status, code, message));
		}
	}

	#partialOutcome(
		jobId: string,
		status: number,
		code: ErrorCode,
		message: string,
		extra: Partial<ExecOutcome> = {},
	): ExecOutcome {
		const job = this.#jobs.get(jobId);
		return {
			ok: false,
			status,
			code,
			message,
			jobId,
			...(job ? this.#partialOutput(job) : {}),
			...extra,
		};
	}

	#partialOutput(job: PendingJob): { stdout: string; stderr: string; truncated: boolean } {
		return {
			stdout: Buffer.concat(job.stdout).toString("utf8"),
			stderr: Buffer.concat(job.stderr).toString("utf8"),
			truncated: job.truncated,
		};
	}

	#send(ws: Ws, frame: ServerFrame): boolean {
		try {
			ws.send(JSON.stringify(frame));
			return true;
		} catch {
			return false;
		}
	}

	#tick(): void {
		const bridge = this.#active;
		if (!bridge) return;
		const now = Date.now();
		if (now - bridge.lastSeen > this.#settings.heartbeatMs * 3) {
			this.#log({ event: "bridge_heartbeat_timeout", bridgeId: bridge.bridgeId });
			bridge.ws.close(4408, "heartbeat timeout");
			this.#active = undefined;
			this.#failJobs(bridge.bridgeId, 502, "bridge_disconnected", "local bridge stopped responding");
			return;
		}
		const ping: PingFrame = { type: "ping", ts: now };
		this.#send(bridge.ws, ping);
	}
}

function failedStatus(code: ErrorCode): number {
	if (code === "too_many_jobs") return 429;
	if (code === "duplicate_job") return 409;
	return 502;
}

function parseClientFrame(raw: string): ClientFrame | undefined {
	if (raw.length > MAX_FRAME_CHARS) return undefined;
	let value: unknown;
	try {
		value = JSON.parse(raw);
	} catch {
		return undefined;
	}
	if (!isRecord(value) || typeof value.type !== "string") return undefined;

	switch (value.type) {
		case "hello": {
			if (
				typeof value.protocol !== "number" ||
				typeof value.bridgeId !== "string" ||
				value.bridgeId.length === 0 ||
				value.bridgeId.length > MAX_BRIDGE_ID ||
				!/^[A-Za-z0-9._:-]+$/.test(value.bridgeId)
			) {
				return undefined;
			}
			const client = isRecord(value.client) ? value.client : {};
			return {
				type: "hello",
				protocol: value.protocol,
				bridgeId: value.bridgeId,
				client: {
					name: typeof client.name === "string" ? client.name : "unknown",
					version: typeof client.version === "string" ? client.version : "unknown",
				},
			};
		}
		case "stdout":
		case "stderr": {
			if (
				typeof value.jobId !== "string" ||
				typeof value.data !== "string" ||
				typeof value.seq !== "number" ||
				!Number.isInteger(value.seq) ||
				value.seq < 0
			) {
				return undefined;
			}
			return { type: value.type, jobId: value.jobId, data: value.data, seq: value.seq };
		}
		case "result": {
			if (
				typeof value.jobId !== "string" ||
				typeof value.durationMs !== "number" ||
				typeof value.stdoutBytes !== "number" ||
				typeof value.stderrBytes !== "number" ||
				typeof value.truncated !== "boolean" ||
				typeof value.timedOut !== "boolean" ||
				typeof value.cancelled !== "boolean" ||
				!(value.exitCode === null || (typeof value.exitCode === "number" && Number.isInteger(value.exitCode))) ||
				!(
					value.signal === null ||
					typeof value.signal === "string" ||
					(typeof value.signal === "number" && Number.isInteger(value.signal))
				)
			) {
				return undefined;
			}
			if (value.denied !== undefined && !isErrorCode(value.denied)) return undefined;
			if (value.failed !== undefined && !isErrorCode(value.failed)) return undefined;
			if (value.error !== undefined && typeof value.error !== "string") return undefined;
			return {
				type: "result",
				jobId: value.jobId,
				exitCode: value.exitCode as number | null,
				signal: value.signal as string | number | null,
				durationMs: value.durationMs,
				stdoutBytes: value.stdoutBytes,
				stderrBytes: value.stderrBytes,
				truncated: value.truncated,
				timedOut: value.timedOut,
				cancelled: value.cancelled,
				denied: value.denied,
				failed: value.failed,
				error: typeof value.error === "string" ? value.error.slice(0, 1000) : undefined,
			};
		}
		case "pong": {
			if (typeof value.ts !== "number") return undefined;
			return { type: "pong", ts: value.ts };
		}
		case "error": {
			if (!isErrorCode(value.code) || typeof value.message !== "string") return undefined;
			if (value.jobId !== undefined && typeof value.jobId !== "string") return undefined;
			return {
				type: "error",
				code: value.code,
				message: value.message.slice(0, 1000),
				jobId: value.jobId,
			};
		}
		default:
			return undefined;
	}
}
