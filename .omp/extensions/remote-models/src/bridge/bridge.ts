/**
 * Process-level outbound tool bridge.
 *
 * Migrated from extensions/uk-tools. One RemoteBridge owns one WebSocket to
 * the tool broker and enforces the local policy (allowlist, cwd root, timeouts,
 * output cap, env filter) on every exec frame. A BridgeManager (./manager.ts)
 * shares one instance and connection across sessions in a process.
 */
import { X509Certificate, createPrivateKey, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import { buildCertPinCheck, readPinFileSync } from "../cert-pin";
import { AuditLog } from "./audit";
import { bridgeTlsConfigured, type BridgeConfig, type BridgeTlsConfig } from "./config";
import { sanitizeRelayText } from "./sanitize";
import { prepareExec, resolvePolicy, type Policy, type PreparedExec } from "./policy";
import {
	CLIENT_NAME,
	CLIENT_VERSION,
	PROTOCOL_VERSION,
	parseServerFrame,
	type ClientFrame,
	type ErrorCode,
	type ExecFrame,
	type HelloFrame,
	type ResultFrame,
} from "./protocol";

export type BridgeState = "stopped" | "connecting" | "online" | "disconnected" | "error";

export interface BridgeLogger {
	info(message: string): void;
	error(message: string): void;
}

export interface BridgeStatus {
	state: BridgeState;
	/** Manager-level pause: the socket is closed and start/acquire will not reconnect. */
	paused: boolean;
	url: string;
	bridgeId: string;
	server?: string;
	connectedAt?: number;
	lastError?: string;
	activeJobs: number;
	jobsCompleted: number;
	jobsFailed: number;
	reconnectAttempts: number;
	tokenSet: boolean;
}

type KillReason = "timeout" | "cancel" | "disconnect" | "stop";

interface ActiveJob {
	jobId: string;
	startedAt: number;
	timedOut: boolean;
	cancelled: boolean;
	cancelReason?: KillReason;
	exited: boolean;
	kill?: (reason: KillReason) => void;
}

const HELLO_TIMEOUT_MS = 8_000;
const MAX_FRAME_CHARS = 2 * 1024 * 1024;

/**
 * Certificate verification failures cannot heal by retrying (wrong CA, an
 * expired/hostname-mismatched broker certificate), so the first one stops the
 * reconnect loop. Generic TLS handshake failures (Bun reports a rejected
 * client certificate or a plaintext listener as EPROTO) are retried once so a
 * single mid-restart alert is not latched. Transient network failures
 * (ECONNRESET/ETIMEDOUT/... or no errno at all) never count: their errno wins
 * over Bun's "TLS handshake failed" wording, and a non-TLS failure resets the
 * streak.
 */
const MAX_GENERIC_TLS_HANDSHAKE_FAILURES = 2;

/**
 * Bun exposes a failed dial through `onerror` (an ErrorEvent whose `error`
 * is an Error carrying the OpenSSL/network code) and only then closes with
 * 1006 and an empty reason. The classified failure is kept until `onclose`
 * decides whether a retry could ever succeed.
 */
type SocketFailure =
	| { kind: "certificate"; code?: string; pin?: boolean }
	| { kind: "tls"; code?: string }
	| { kind: "transient" };

/**
 * One outbound WSS connection to the tool broker. The broker creates jobs;
 * this class enforces the local policy and runs them, streaming base64 output
 * back. It never listens for inbound connections.
 */
export class RemoteBridge {
	readonly #config: BridgeConfig;
	readonly #audit: AuditLog;
	readonly #log: BridgeLogger;
	readonly #bridgeId: string;
	readonly #jobs = new Map<string, ActiveJob>();

	#policy: Policy | undefined;
	#ws: WebSocket | undefined;
	#state: BridgeState = "stopped";
	#stopped = true;
	#paused = false;
	#serverName: string | undefined;
	#connectedAt: number | undefined;
	#lastMessageAt = 0;
	#lastError: string | undefined;
	#heartbeatMs = 30_000;
	#reconnectAttempts = 0;
	#jobsCompleted = 0;
	#jobsFailed = 0;
	#tlsHandshakeFailures = 0;
	#socketFailure: SocketFailure | undefined;
	#socketOpened = false;

	#reconnectTimer: ReturnType<typeof setTimeout> | undefined;
	#watchdog: ReturnType<typeof setInterval> | undefined;
	#helloAckTimer: ReturnType<typeof setTimeout> | undefined;

	constructor(config: BridgeConfig, audit: AuditLog, log: BridgeLogger) {
		this.#config = config;
		this.#audit = audit;
		this.#log = log;
		this.#bridgeId = config.bridgeId ?? randomUUID();
	}

	get state(): BridgeState {
		return this.#state;
	}

	status(): BridgeStatus {
		return {
			state: this.#state,
			paused: this.#paused,
			url: this.#config.url,
			bridgeId: this.#bridgeId,
			server: this.#serverName,
			connectedAt: this.#connectedAt,
			lastError: this.#lastError,
			activeJobs: this.#jobs.size,
			jobsCompleted: this.#jobsCompleted,
			jobsFailed: this.#jobsFailed,
			reconnectAttempts: this.#reconnectAttempts,
			tokenSet: this.#tokenSet(),
		};
	}

	start(): void {
		// `bridge.enabled: false` opts this remote out entirely; pause/resume
		// still work, but neither ever dials a disabled bridge.
		if (!this.#config.enabled) return;
		this.#begin();
	}

	/** Explicit shutdown; clears a manager pause and forgets the start intent. */
	stop(): void {
		this.#stopped = true;
		this.#paused = false;
		this.#disconnect("bridge stopped", "stop");
	}

	/**
	 * Manager-level hold: close the socket (blocking new jobs) and refuse to
	 * reconnect via start/acquire until resume. The start intent is kept so
	 * resume reconnects, which is what makes session_start a no-op while
	 * paused.
	 */
	pause(): void {
		if (this.#paused) return;
		this.#paused = true;
		this.#stopped = true;
		this.#disconnect("bridge paused", "stop");
		void this.#audit.write("bridge_paused", { bridgeId: this.#bridgeId });
	}

	/** Clear the hold and reconnect when a start was requested. */
	resume(): void {
		if (!this.#paused) {
			this.start();
			return;
		}
		this.#paused = false;
		void this.#audit.write("bridge_resumed", { bridgeId: this.#bridgeId });
		this.start();
	}

	#begin(): void {
		if (this.#paused) return;
		if (this.#ws !== undefined || this.#reconnectTimer !== undefined) return;
		this.#stopped = false;
		this.#lastError = undefined;
		if (!this.#policy) {
			try {
				this.#policy = resolvePolicy(this.#config);
			} catch (error) {
				this.#setError(error instanceof Error ? error.message : String(error));
				return;
			}
		}
		this.#connect();
	}

	#disconnect(reason: string, killReason: KillReason): void {
		this.#clearTimers();
		const ws = this.#ws;
		this.#ws = undefined;
		this.#socketFailure = undefined;
		this.#socketOpened = false;
		if (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN)) {
			try {
				ws.close(1000, reason);
			} catch {
				// Already closing.
			}
		}
		this.#killJobs(killReason);
		if (this.#state !== "error") this.#state = "stopped";
	}

	statusText(): string {
		const status = this.status();
		const lines = [`remote-models bridge: ${status.state}${status.paused ? " (paused)" : ""}`];
		lines.push(`  url: ${displayUrl(status.url)}`);
		lines.push(`  tls: ${bridgeTlsStatusText(this.#config.tls)}`);
		lines.push(`  bridge id: ${sanitizeRelayText(status.bridgeId, 64)}`);
		if (status.server) lines.push(`  server: ${sanitizeRelayText(status.server, 128)}`);
		if (status.connectedAt) lines.push(`  connected: ${new Date(status.connectedAt).toISOString()}`);
		// Only the token source and presence are shown; the env name, file
		// path and value never reach a status string.
		const tokenSource = this.#tokenSource();
		lines.push(
			`  token: ${tokenSource} (${status.tokenSet ? "set" : "missing"}; edge tools token, separate from the model token)`,
		);
		if (status.lastError) lines.push(`  last error: ${sanitizeRelayText(status.lastError, 300)}`);
		const permissive = this.#config.allowlist.length === 0 && this.#config.cwdRoot === undefined;
		if (permissive) {
			lines.push("  policy: permissive (no allowlist, no cwdRoot)");
		} else {
			const allowlist =
				this.#config.allowlist.length > 0
					? this.#config.allowlist.map(entry => sanitizeRelayText(entry, 80)).join(", ")
					: "(none)";
			lines.push(`  allowlist: ${allowlist}`);
			lines.push(
				`  cwd root: ${
					this.#config.cwdRoot === undefined ? "(none - unrestricted)" : sanitizeRelayText(this.#config.cwdRoot, 200)
				}`,
			);
		}
		lines.push(
			`  guard: classifier ${this.#config.guard?.classifier.mode ?? "off"} (reserved; no classifier runs in v1)`,
		);
		lines.push(`  timeout: ${this.#config.defaultTimeoutMs} ms default, ${this.#config.maxTimeoutMs} ms max`);
		lines.push(`  output cap: ${this.#config.maxOutputBytes} bytes`);
		lines.push(`  jobs: ${status.activeJobs} active, ${status.jobsCompleted} completed, ${status.jobsFailed} failed`);
		if (this.#config.auditLog) lines.push(`  audit: ${sanitizeRelayText(this.#config.auditLog, 200)}`);
		if (status.reconnectAttempts > 0) lines.push(`  reconnect attempts: ${status.reconnectAttempts}`);
		return lines.join("\n");
	}

	#connect(): void {
		if (this.#stopped || this.#paused) return;
		const token = this.#resolveToken();
		if (token === undefined) return;
		const tlsError = this.#tlsCertificateError();
		if (tlsError !== undefined) {
			this.#stopped = true;
			this.#setError(tlsError);
			return;
		}

		const tls = this.#config.tls;
		if (tls?.pinFile !== undefined && tls.rejectUnauthorized === false) {
			this.#stopped = true;
			this.#setError("tls.pinFile is set but tls.rejectUnauthorized is false; refusing to connect with the pin bypassed");
			return;
		}
		let pin: string | undefined;
		if (tls?.pinFile !== undefined) {
			try {
				pin = readPinFileSync(tls.pinFile, "tls.pinFile");
			} catch (error) {
				// A configured pin is mandatory: a missing, unreadable or
				// malformed file must never downgrade the bridge to CA-only
				// trust. This is a permanent configuration error, not a
				// transient dial failure, so no reconnect is scheduled.
				this.#stopped = true;
				this.#setError(
					`${error instanceof Error ? error.message : String(error)}; refusing to connect without the certificate pin`,
				);
				return;
			}
		}

		this.#state = "connecting";
		this.#socketFailure = undefined;
		this.#socketOpened = false;
		let ws: WebSocket;
		try {
			ws = new WebSocket(this.#config.url, {
				// The edge tools token authenticates this device; it is a
				// different credential from the model token and is never part
				// of a model request.
				headers: { Authorization: `Bearer ${token}` },
				tls: tls
					? {
							rejectUnauthorized: tls.rejectUnauthorized !== false,
							ca: tls.caFile ? Bun.file(tls.caFile) : undefined,
							cert: tls.certFile ? Bun.file(tls.certFile) : undefined,
							key: tls.keyFile ? Bun.file(tls.keyFile) : undefined,
							...(pin === undefined ? {} : { checkServerIdentity: buildCertPinCheck(pin) }),
						}
					: undefined,
			});
		} catch (error) {
			this.#setError(`could not create the WebSocket: ${error instanceof Error ? error.message : String(error)}`);
			this.#scheduleReconnect();
			return;
		}
		this.#ws = ws;
		this.#helloAckTimer = setTimeout(() => {
			if (this.#ws !== ws || this.#state === "online") return;
			this.#lastError = "the broker did not send hello_ack";
			try {
				ws.close(4400, "hello timeout");
			} catch {
				// Already closing.
			}
		}, HELLO_TIMEOUT_MS);

		ws.onopen = () => {
			if (this.#ws !== ws) return;
			// The TLS handshake has completed: any earlier certificate or
			// protocol failure is no longer part of a current streak.
			this.#socketOpened = true;
			this.#socketFailure = undefined;
			this.#tlsHandshakeFailures = 0;
			const hello: HelloFrame = {
				type: "hello",
				protocol: PROTOCOL_VERSION,
				bridgeId: this.#bridgeId,
				client: { name: CLIENT_NAME, version: CLIENT_VERSION },
				limits: { maxOutputBytes: this.#config.maxOutputBytes, maxTimeoutMs: this.#config.maxTimeoutMs },
			};
			this.#send(hello);
		};
		ws.onmessage = event => {
			if (this.#ws !== ws) return;
			if (typeof event.data !== "string") return;
			if (event.data.length > MAX_FRAME_CHARS) {
				ws.close(4400, "server frame is too large");
				return;
			}
			this.#lastMessageAt = Date.now();
			const frame = parseServerFrame(event.data);
			if (!frame) {
				this.#lastError = "the broker sent a malformed frame";
				ws.close(4400, "malformed frame");
				return;
			}
			this.#handleFrame(frame, ws);
		};
		ws.onerror = event => {
			if (this.#ws !== ws) return;
			// After onopen the TLS handshake already succeeded; a later error
			// is transport-level and must stay reconnectable.
			const failure: SocketFailure = this.#socketOpened
				? { kind: "transient" }
				: classifySocketFailure(event, this.#config.url);
			// Bun wraps an error returned by checkServerIdentity as a generic
			// hostname failure (ERR_TLS_CERT_ALTNAME_INVALID), so the pin code is
			// lost. When a pin is configured, a pre-open certificate failure is
			// still a pin-relevant failure; report it as such.
			if (!this.#socketOpened && failure.kind === "certificate" && this.#config.tls?.pinFile !== undefined) {
				failure.pin = true;
			}
			this.#socketFailure = failure;
			this.#lastError = sanitizeRelayText(describeSocketFailure(failure), 300);
		};
		ws.onclose = event => {
			if (this.#ws !== ws) return;
			const opened = this.#socketOpened;
			const failure = this.#socketFailure;
			this.#socketOpened = false;
			this.#socketFailure = undefined;
			this.#ws = undefined;
			this.#clearTimers();
			this.#killJobs("disconnect");
			if (this.#state === "online") this.#state = "disconnected";
			if (event.code !== 1000 && !this.#lastError) {
				this.#lastError = `websocket closed with code ${event.code}`;
			}
			if (this.#stopped) {
				if (this.#state !== "error") this.#state = "stopped";
				return;
			}
			if (
				event.code === 4426 ||
				event.code === 4401 ||
				event.code === 4403 ||
				event.code === 4409 ||
				event.code === 4429
			) {
				this.#stopped = true;
				const reason =
					event.code === 4409
						? "another connection replaced this bridge"
						: event.code === 4429
							? "another bridge is already active on the broker"
							: "the broker rejected the bridge permanently";
				this.#setError(`${reason} (code ${event.code})`);
				return;
			}
			// A failure before onopen that Bun identified as TLS/certificate
			// is a configuration problem, not a transient network fault.
			// Certificate errors are definitive immediately; generic TLS
			// handshake errors need a second consecutive attempt so a single
			// server-restart alert does not stop the bridge for good.
			if (!opened && failure !== undefined && failure.kind !== "transient") {
				this.#tlsHandshakeFailures++;
				const limit = failure.kind === "certificate" ? 1 : MAX_GENERIC_TLS_HANDSHAKE_FAILURES;
				if (this.#tlsHandshakeFailures >= limit) {
					this.#stopped = true;
					this.#setError(describeTlsFailure(failure, this.#tlsHandshakeFailures));
					return;
				}
			} else {
				this.#tlsHandshakeFailures = 0;
			}
			this.#scheduleReconnect();
		};
	}

	/**
	 * A locally unreadable, date-invalid or key-mismatched client certificate
	 * cannot be fixed by retrying. A file that does not exist yet is left to
	 * the reconnect loop: a secret or certificate may be provisioned after
	 * the bridge starts.
	 */
	#tlsCertificateError(): string | undefined {
		const tls = this.#config.tls;
		const certFile = tls?.certFile;
		if (certFile === undefined) return undefined;
		if (!fs.existsSync(certFile)) return undefined;
		let cert: X509Certificate;
		try {
			cert = new X509Certificate(fs.readFileSync(certFile));
		} catch {
			return "client certificate is unreadable";
		}
		const now = Date.now();
		const notAfter = Date.parse(cert.validTo);
		const notBefore = Date.parse(cert.validFrom);
		if (Number.isFinite(notAfter) && notAfter < now) return "client certificate is expired";
		if (Number.isFinite(notBefore) && notBefore > now) return "client certificate is not valid yet";
		const keyFile = tls?.keyFile;
		if (keyFile !== undefined && fs.existsSync(keyFile)) {
			try {
				const key = createPrivateKey(fs.readFileSync(keyFile));
				// `checkPrivateKey` exists in Bun's node:crypto; skip the
				// check rather than fail closed if a runtime lacks it.
				if (typeof cert.checkPrivateKey === "function" && !cert.checkPrivateKey(key)) {
					return "client certificate does not match tls.keyFile";
				}
			} catch {
				return "client certificate key is unreadable or does not match tls.certFile";
			}
		}
		return undefined;
	}

	#handleFrame(frame: ReturnType<typeof parseServerFrame>, ws: WebSocket): void {
		if (!frame) return;
		switch (frame.type) {
			case "hello_ack": {
				if (frame.protocol !== PROTOCOL_VERSION) {
					this.#stopped = true;
					this.#setError(`broker protocol ${frame.protocol} is not supported`);
					ws.close(4426, "protocol mismatch");
					return;
				}
				if (this.#helloAckTimer) {
					clearTimeout(this.#helloAckTimer);
					this.#helloAckTimer = undefined;
				}
				this.#state = "online";
				this.#connectedAt = Date.now();
				this.#lastMessageAt = Date.now();
				const serverName = sanitizeRelayText(frame.server.name, 64) || "unknown";
				const serverVersion = sanitizeRelayText(frame.server.version, 64) || "unknown";
				this.#serverName = `${serverName}/${serverVersion}`;
				this.#heartbeatMs = clamp(frame.heartbeatMs, 1_000, 5 * 60_000);
				this.#reconnectAttempts = 0;
				this.#tlsHandshakeFailures = 0;
				this.#lastError = undefined;
				this.#startWatchdog();
				this.#log.info(`[remote-models] bridge online (${this.#serverName})`);
				void this.#audit.write("bridge_online", { bridgeId: this.#bridgeId, server: this.#serverName });
				return;
			}
			case "exec":
				this.#handleExec(frame);
				return;
			case "cancel":
				this.#handleCancel(frame.jobId);
				return;
			case "ping":
				this.#send({ type: "pong", ts: frame.ts });
				return;
			case "error": {
				const message = sanitizeRelayText(frame.message, 300);
				this.#lastError = `broker error ${frame.code}: ${message}`;
				this.#log.error(`[remote-models] ${this.#lastError}`);
				if (frame.jobId) this.#failJob(frame.jobId, "bridge_protocol_error", message);
				return;
			}
		}
	}

	#handleExec(frame: ExecFrame): void {
		if (this.#state !== "online") return;
		if (this.#paused) {
			this.#sendDenied(frame.jobId, "bridge_disconnected", "bridge is paused");
			return;
		}
		const policy = this.#policy;
		if (!policy) {
			this.#sendDenied(frame.jobId, "internal_error", "bridge has no policy loaded");
			return;
		}
		if (this.#jobs.has(frame.jobId)) {
			this.#sendResult({
				type: "result",
				jobId: frame.jobId,
				exitCode: null,
				signal: null,
				durationMs: 0,
				stdoutBytes: 0,
				stderrBytes: 0,
				truncated: false,
				timedOut: false,
				cancelled: false,
				failed: "duplicate_job",
				error: "job id is already running",
			});
			return;
		}
		if (this.#jobs.size >= policy.maxConcurrentJobs) {
			this.#sendFailed(frame.jobId, "too_many_jobs", "bridge is already running too many jobs");
			return;
		}

		const decision = prepareExec(policy, frame);
		if (!decision.ok) {
			void this.#audit.write("exec_denied", {
				jobId: frame.jobId,
				argv: frame.argv,
				cwd: frame.cwd ?? ".",
				code: decision.code,
				message: decision.message,
			});
			this.#sendDenied(frame.jobId, decision.code, decision.message);
			return;
		}

		const job: ActiveJob = {
			jobId: frame.jobId,
			startedAt: Date.now(),
			timedOut: false,
			cancelled: false,
			exited: false,
		};
		this.#jobs.set(frame.jobId, job);
		void this.#audit.write("exec_start", {
			jobId: frame.jobId,
			argv: decision.exec.argv,
			cwd: decision.exec.relativeCwd,
			timeoutMs: decision.exec.timeoutMs,
			maxOutputBytes: decision.exec.maxOutputBytes,
		});
		void this.#runJob(job, decision.exec);
	}

	#handleCancel(jobId: string): void {
		const job = this.#jobs.get(jobId);
		if (!job || job.exited) return;
		job.cancelled = true;
		job.cancelReason = "cancel";
		job.kill?.("cancel");
	}

	async #runJob(job: ActiveJob, exec: PreparedExec): Promise<void> {
		const startedAt = performance.now();
		let stdoutSeen = 0;
		let stderrSeen = 0;
		let keptBytes = 0;
		let truncated = false;
		let stdoutSeq = 0;
		let stderrSeq = 0;

		let proc: Bun.Subprocess<"ignore", "pipe", "pipe">;
		try {
			proc = Bun.spawn({
				cmd: exec.argv,
				cwd: exec.cwd,
				env: exec.env,
				stdin: "ignore",
				stdout: "pipe",
				stderr: "pipe",
			});
		} catch (error) {
			this.#jobs.delete(job.jobId);
			this.#jobsFailed++;
			const message = error instanceof Error ? error.message : String(error);
			this.#log.error(`[remote-models] spawn failed: ${message}`);
			void this.#audit.write("exec_end", {
				jobId: job.jobId,
				exitCode: null,
				error: "spawn_failed",
				message,
				durationMs: Math.round(performance.now() - startedAt),
			});
			this.#sendResult({
				type: "result",
				jobId: job.jobId,
				exitCode: null,
				signal: null,
				durationMs: Math.round(performance.now() - startedAt),
				stdoutBytes: 0,
				stderrBytes: 0,
				truncated: false,
				timedOut: false,
				cancelled: false,
				failed: "spawn_failed",
				error: "the local process could not be started",
			});
			return;
		}

		job.kill = (reason: KillReason): void => {
			if (job.exited) return;
			if (reason === "timeout") job.timedOut = true;
			if (reason === "cancel") job.cancelled = true;
			if (reason === "disconnect" || reason === "stop") job.cancelled = true;
			try {
				proc.kill("SIGKILL");
			} catch {
				// Already gone.
			}
		};
		if (job.cancelReason) job.kill(job.cancelReason);

		const timeout = setTimeout(() => job.kill?.("timeout"), exec.timeoutMs);

		const pump = async (stream: ReadableStream<Uint8Array>, kind: "stdout" | "stderr"): Promise<void> => {
			const reader = stream.getReader();
			try {
				while (true) {
					const { done, value } = await reader.read();
					if (done) break;
					if (!value) continue;
					const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
					if (kind === "stdout") stdoutSeen += bytes.length;
					else stderrSeen += bytes.length;

					const remaining = exec.maxOutputBytes - keptBytes;
					if (remaining <= 0) {
						truncated = true;
						continue;
					}
					const keep = bytes.length <= remaining ? bytes : bytes.subarray(0, remaining);
					if (keep.length < bytes.length) truncated = true;
					keptBytes += keep.length;
					if (keep.length === 0) continue;
					const seq = kind === "stdout" ? ++stdoutSeq : ++stderrSeq;
					this.#send({
						type: kind,
						jobId: job.jobId,
						seq,
						data: Buffer.from(keep).toString("base64"),
					});
				}
			} catch {
				// The process was killed and the pipe closed.
			}
		};

		const pumps = Promise.all([pump(proc.stdout, "stdout"), pump(proc.stderr, "stderr")]);
		const exitCode = await proc.exited;
		clearTimeout(timeout);
		await pumps;
		job.exited = true;
		this.#jobs.delete(job.jobId);

		const durationMs = Math.round(performance.now() - startedAt);
		const signal = proc.signalCode ?? null;
		const result: ResultFrame = {
			type: "result",
			jobId: job.jobId,
			exitCode,
			signal,
			durationMs,
			stdoutBytes: stdoutSeen,
			stderrBytes: stderrSeen,
			truncated,
			timedOut: job.timedOut,
			cancelled: job.cancelled,
		};
		if (job.timedOut) result.error = `timed out after ${exec.timeoutMs} ms`;
		else if (job.cancelled) result.error = "cancelled";
		this.#sendResult(result);

		if (job.timedOut || job.cancelled) this.#jobsFailed++;
		else this.#jobsCompleted++;
		void this.#audit.write("exec_end", {
			jobId: job.jobId,
			exitCode,
			signal,
			durationMs,
			stdoutBytes: stdoutSeen,
			stderrBytes: stderrSeen,
			truncated,
			timedOut: job.timedOut,
			cancelled: job.cancelled,
		});
	}

	#failJob(jobId: string, code: ErrorCode, message: string): void {
		const job = this.#jobs.get(jobId);
		if (!job) return;
		job.cancelled = true;
		job.cancelReason = "cancel";
		job.kill?.("cancel");
		this.#sendFailed(jobId, code, message);
	}

	#killJobs(reason: KillReason): void {
		const jobs = [...this.#jobs.values()];
		this.#jobs.clear();
		for (const job of jobs) {
			job.cancelReason = reason;
			job.kill?.(reason);
		}
	}

	#sendDenied(jobId: string, code: ErrorCode, message: string): void {
		this.#sendResult({
			type: "result",
			jobId,
			exitCode: null,
			signal: null,
			durationMs: 0,
			stdoutBytes: 0,
			stderrBytes: 0,
			truncated: false,
			timedOut: false,
			cancelled: false,
			denied: code,
			error: message,
		});
	}

	#sendFailed(jobId: string, code: ErrorCode, message: string): void {
		this.#sendResult({
			type: "result",
			jobId,
			exitCode: null,
			signal: null,
			durationMs: 0,
			stdoutBytes: 0,
			stderrBytes: 0,
			truncated: false,
			timedOut: false,
			cancelled: false,
			failed: code,
			error: message,
		});
	}

	#sendResult(frame: ResultFrame): void {
		this.#send(frame);
	}

	#send(frame: ClientFrame): boolean {
		const ws = this.#ws;
		if (!ws || ws.readyState !== WebSocket.OPEN) return false;
		try {
			ws.send(JSON.stringify(frame));
			return true;
		} catch {
			return false;
		}
	}

	#startWatchdog(): void {
		this.#stopWatchdog();
		const period = clamp(Math.round(this.#heartbeatMs / 2), 1_000, 10_000);
		this.#watchdog = setInterval(() => {
			if (this.#state !== "online" || !this.#ws) return;
			if (Date.now() - this.#lastMessageAt > this.#heartbeatMs * 3) {
				this.#lastError = "heartbeat timeout";
				try {
					this.#ws.close(4000, "heartbeat timeout");
				} catch {
					// Already closing.
				}
			}
		}, period);
	}

	#scheduleReconnect(): void {
		if (this.#stopped || this.#paused || this.#reconnectTimer) return;
		this.#reconnectAttempts++;
		const exponent = Math.min(this.#reconnectAttempts - 1, 10);
		const base = Math.min(this.#config.reconnectMaxMs, this.#config.reconnectMinMs * 2 ** exponent);
		const delay = Math.round(base * (0.8 + Math.random() * 0.4));
		this.#state = "connecting";
		this.#reconnectTimer = setTimeout(() => {
			this.#reconnectTimer = undefined;
			this.#connect();
		}, delay);
	}

	#clearTimers(): void {
		if (this.#reconnectTimer) {
			clearTimeout(this.#reconnectTimer);
			this.#reconnectTimer = undefined;
		}
		if (this.#helloAckTimer) {
			clearTimeout(this.#helloAckTimer);
			this.#helloAckTimer = undefined;
		}
		this.#stopWatchdog();
	}

	#stopWatchdog(): void {
		if (this.#watchdog) {
			clearInterval(this.#watchdog);
			this.#watchdog = undefined;
		}
	}

	#setError(message: string): void {
		const clean = sanitizeRelayText(message, 300);
		this.#state = "error";
		this.#lastError = clean;
		this.#log.error(`[remote-models] ${clean}`);
		void this.#audit.write("bridge_error", { message: clean });
	}

	/** Token provenance for status: env, file, or none. The name/path is not shown. */
	#tokenSource(): "env" | "file" | "none" {
		if (this.#config.tokenEnv !== undefined) return "env";
		if (this.#config.tokenFile !== undefined) return "file";
		return this.#config.resolvedToken !== undefined ? "env" : "none";
	}

	/** Edge tools token from the runtime, its env var or private tokenFile; never logged. */
	#resolveToken(): string | undefined {
		const { tokenEnv, tokenFile, resolvedToken } = this.#config;
		if (resolvedToken !== undefined) return resolvedToken;
		if (tokenEnv !== undefined) {
			const value = process.env[tokenEnv];
			if (!value) {
				this.#setError(`environment variable ${tokenEnv} is not set`);
				return undefined;
			}
			return value;
		}
		if (tokenFile !== undefined) {
			try {
				const value = fs.readFileSync(tokenFile, "utf8").trim();
				if (value.length === 0) throw new Error("file is empty");
				if (/[\x00-\x1f\x7f]/.test(value)) throw new Error("file contains control characters");
				return value;
			} catch (error) {
				this.#setError(
					`tokenFile cannot be read: ${error instanceof Error ? error.message : String(error)}`,
				);
				return undefined;
			}
		}
		this.#setError("bridge has no token source");
		return undefined;
	}

	#tokenSet(): boolean {
		if (this.#config.resolvedToken !== undefined) return this.#config.resolvedToken.length > 0;
		if (this.#config.tokenEnv !== undefined) return Boolean(process.env[this.#config.tokenEnv]);
		if (this.#config.tokenFile !== undefined) {
			try {
				fs.accessSync(this.#config.tokenFile, fs.constants.R_OK);
				return true;
			} catch {
				return false;
			}
		}
		return false;
	}
}

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

/** Certificate verification codes (OpenSSL/BoringSSL) that retrying cannot fix. */
const CERTIFICATE_FAILURE_PREFIX = /^(CERT_|X509_|DEPTH_ZERO_|SELF_SIGNED_|ERR_TLS_CERT_)/;
const CERTIFICATE_FAILURE_NAMES = new Set([
	"CERT_PIN_MISMATCH",
	"CERT_PIN_MISSING",
	"HOSTNAME_MISMATCH",
	"UNABLE_TO_VERIFY_LEAF_SIGNATURE",
	"UNABLE_TO_GET_ISSUER_CERT",
	"UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
	"UNABLE_TO_DECRYPT_CERT_SIGNATURE",
	"UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
]);
const GENERIC_TLS_FAILURE_CODE = /^ERR_(SSL|TLS)_/;
const TLS_HANDSHAKE_MESSAGE = /TLS handshake failed/i;
/**
 * Text that identifies a server-leaf pin failure even when the runtime drops
 * the `CERT_PIN_*` code. A pin mismatch is a certificate failure, never a
 * transient dial fault.
 */
const CERTIFICATE_PIN_MESSAGE = /CERT_PIN_(MISMATCH|MISSING)|tls\.pinFile/i;
/**
 * Network errnos that Bun may attach to a failure that happened during the
 * TLS phase (e.g. a peer resetting mid-handshake still reads "TLS handshake
 * failed"). They are never evidence of a certificate problem.
 */
const TRANSIENT_NETWORK_CODES = new Set([
	"ECONNREFUSED",
	"ECONNRESET",
	"ECONNABORTED",
	"ETIMEDOUT",
	"ENOTFOUND",
	"EAI_AGAIN",
	"EHOSTUNREACH",
	"ENETUNREACH",
	"ENETDOWN",
	"EPIPE",
	"EADDRNOTAVAIL",
	"ESRCH",
	"ECANCELED",
	"ERR_TLS_HANDSHAKE_TIMEOUT",
]);

interface SocketErrorDetail {
	code?: string;
	message: string;
}

/**
 * Read the failure Bun stores on the WebSocket `error` event. Bun 1.4.x puts
 * an Error with `.code` (OpenSSL or network errno) in `event.error`; the same
 * text is exposed as `event.message`. Either may be absent, so both are
 * optional and a missing detail is treated as transient (keep reconnecting).
 */
function socketErrorDetail(event: Event): SocketErrorDetail {
	const source = event as { error?: unknown; message?: unknown };
	const messages: string[] = [];
	let code: string | undefined;
	const error = source.error;
	if (typeof error === "object" && error !== null) {
		const record = error as { code?: unknown; message?: unknown; cause?: unknown };
		if (typeof record.message === "string") messages.push(record.message);
		if (typeof record.code === "string" && record.code.length > 0) code = record.code;
		if (typeof record.cause === "object" && record.cause !== null) {
			const cause = record.cause as { code?: unknown; message?: unknown };
			if (code === undefined && typeof cause.code === "string" && cause.code.length > 0) code = cause.code;
			if (typeof cause.message === "string") messages.push(cause.message);
		}
	}
	if (typeof source.message === "string") messages.push(source.message);
	return code === undefined ? { message: messages.join(" ") } : { code, message: messages.join(" ") };
}

/**
 * Classify a pre-open WebSocket failure conservatively:
 * - certificate verification codes are permanent;
 * - TLS alerts / plaintext-on-TLS-port (EPROTO on wss) and explicit "TLS
 *   handshake failed" text are generic TLS failures (retried once);
 * - everything else, including unknown errors from another runtime, stays a
 *   transient network failure.
 */
function classifySocketFailure(event: Event, url: string): SocketFailure {
	const detail = socketErrorDetail(event);
	if (detail.code !== undefined) {
		// A network errno wins over the message: Bun labels a mid-handshake
		// reset "TLS handshake failed", but the fault is still the network.
		if (TRANSIENT_NETWORK_CODES.has(detail.code)) return { kind: "transient" };
		if (CERTIFICATE_FAILURE_PREFIX.test(detail.code) || CERTIFICATE_FAILURE_NAMES.has(detail.code)) {
			return {
				kind: "certificate",
				code: detail.code,
				pin: CERTIFICATE_PIN_MESSAGE.test(detail.message) || isPinCode(detail.code),
			};
		}
		if (GENERIC_TLS_FAILURE_CODE.test(detail.code)) return { kind: "tls", code: detail.code };
		if (CERTIFICATE_PIN_MESSAGE.test(detail.message)) return { kind: "certificate", code: detail.code, pin: true };
		// EPROTO is OpenSSL's protocol error for TLS alerts and for a
		// plaintext peer on a TLS port. On a plaintext `ws:` bridge the same
		// errno is not evidence of a certificate problem, so keep it transient.
		if (detail.code === "EPROTO" && isSecureBridgeUrl(url)) return { kind: "tls", code: detail.code };
		// An unrecognized code is a transport failure we cannot attribute to
		// TLS; keep reconnecting rather than latching on a guess.
		return { kind: "transient" };
	}
	// No code at all: a pin message is still a definitive certificate
	// failure; explicit TLS handshake text needs a second consecutive
	// failure before the bridge stops.
	if (CERTIFICATE_PIN_MESSAGE.test(detail.message)) return { kind: "certificate", pin: true };
	if (TLS_HANDSHAKE_MESSAGE.test(detail.message)) return { kind: "tls" };
	return { kind: "transient" };
}

function isSecureBridgeUrl(url: string): boolean {
	try {
		return new URL(url).protocol === "wss:";
	} catch {
		return false;
	}
}

/** True for the two pin-specific certificate codes (never chain errors). */
function isPinCode(code: string | undefined): boolean {
	return code === "CERT_PIN_MISMATCH" || code === "CERT_PIN_MISSING";
}

/** True when a certificate failure came from the configured leaf pin. */
function isPinFailure(failure: { code?: string; pin?: boolean }): boolean {
	return failure.pin === true || isPinCode(failure.code);
}

/** Last-error line for a pre-open socket failure (status and audit safe). */
function describeSocketFailure(failure: SocketFailure): string {
	if (failure.kind === "transient") return "websocket error (handshake or transport failure)";
	const detail = failure.code === undefined ? "" : ` (${failure.code})`;
	if (failure.kind === "certificate") {
		return isPinFailure(failure)
			? `TLS certificate verification failed${detail}: the broker certificate does not match tls.pinFile (possible MITM)`
			: `TLS certificate verification failed${detail}`;
	}
	return `TLS handshake failed${detail}`;
}

function describeTlsFailure(
	failure: { kind: "certificate" | "tls"; code?: string; pin?: boolean },
	count: number,
): string {
	const detail = failure.code === undefined ? "" : ` (${failure.code})`;
	if (failure.kind === "certificate") {
		if (isPinFailure(failure)) {
			return `TLS certificate verification failed${detail}: the broker certificate does not match tls.pinFile (possible MITM); reconnect cannot succeed until tls.pinFile is updated to the broker leaf certificate`;
		}
		return `TLS certificate verification failed${detail}; reconnect cannot succeed until tls.caFile/tls.pinFile or the broker certificate is fixed`;
	}
	return `TLS handshake failed${detail} ${count} times in a row; reconnect cannot succeed until tls.pinFile, the client certificate or the broker TLS listener is fixed`;
}

/** Status line for the configured bridge TLS material, including a pin. */
function bridgeTlsStatusText(tls: BridgeTlsConfig | undefined): string {
	if (!bridgeTlsConfigured(tls)) return "system trust; no client certificate";
	const parts: string[] = [];
	if (tls?.caFile !== undefined) parts.push("CA");
	if (tls?.certFile !== undefined && tls?.keyFile !== undefined) parts.push("client certificate");
	if (tls?.pinFile !== undefined) parts.push("leaf pin (tls.pinFile)");
	const summary = parts.join(" + ");
	if (tls?.certFile !== undefined && tls?.keyFile !== undefined) {
		return `${summary} configured (mTLS at the edge; bridge.tls or top-level tls)`;
	}
	return `${summary} configured`;
}

/** Display-only URL: credentials, query and fragment are dropped. */
function displayUrl(value: string): string {
	try {
		const url = new URL(value);
		url.username = "";
		url.password = "";
		url.search = "";
		url.hash = "";
		return sanitizeRelayText(url.toString(), 512);
	} catch {
		return "<invalid-url>";
	}
}
