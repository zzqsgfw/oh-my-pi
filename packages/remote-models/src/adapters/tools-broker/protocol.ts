/**
 * Protocol between the UK tool-broker (server) and one local OMP bridge
 * (client), version 1.
 *
 * Transport: one WebSocket at /v1/tools/bridge, dialled by the local bridge
 * through an SSH local forward. The broker never dials the local machine.
 *
 * Frames are JSON text. Stream chunks carry base64 so a chunk boundary never
 * splits a UTF-8 sequence. `hello` / `hello_ack` bind a socket to a bridge id;
 * `exec` names one job; `stdout` / `stderr` stream output; `result` closes the
 * job; `cancel` asks the bridge to kill it; `ping` / `pong` keep liveness.
 */
export const PROTOCOL_VERSION = 1;
export const SERVER_NAME = "omp-remote-tools";
export const SERVER_VERSION = "0.1.0";

export type ErrorCode =
	| "bad_request"
	| "unauthorized"
	| "no_bridge_online"
	| "bridge_disconnected"
	| "bridge_protocol_error"
	| "too_many_jobs"
	| "timeout"
	| "cancelled"
	| "command_not_allowed"
	| "argv_invalid"
	| "cwd_not_allowed"
	| "cwd_not_found"
	| "cwd_not_directory"
	| "cwd_outside_root"
	| "timeout_not_allowed"
	| "env_invalid"
	| "output_limit_invalid"
	| "duplicate_job"
	| "spawn_failed"
	| "internal_error";

export interface HelloFrame {
	type: "hello";
	protocol: number;
	bridgeId: string;
	client: { name: string; version: string };
	limits?: { maxOutputBytes?: number; maxTimeoutMs?: number };
}

export interface HelloAckFrame {
	type: "hello_ack";
	protocol: number;
	server: { name: string; version: string };
	bridgeId: string;
	heartbeatMs: number;
	jobTimeoutMs: number;
	maxOutputBytes: number;
}

export interface ExecFrame {
	type: "exec";
	jobId: string;
	argv: string[];
	cwd?: string;
	timeoutMs?: number;
	env?: Record<string, string>;
	maxOutputBytes?: number;
}

export interface StreamFrame {
	type: "stdout" | "stderr";
	jobId: string;
	seq: number;
	/** Base64 of the raw bytes. */
	data: string;
}

export interface ResultFrame {
	type: "result";
	jobId: string;
	exitCode: number | null;
	signal: string | number | null;
	durationMs: number;
	stdoutBytes: number;
	stderrBytes: number;
	truncated: boolean;
	timedOut: boolean;
	cancelled: boolean;
	/** Set when the local policy refused the request before spawning. */
	denied?: ErrorCode;
	/** Set when the bridge could not run the job for an infrastructure reason. */
	failed?: ErrorCode;
	error?: string;
}

export interface PingFrame {
	type: "ping";
	ts: number;
}

export interface PongFrame {
	type: "pong";
	ts: number;
}

export interface CancelFrame {
	type: "cancel";
	jobId: string;
	reason?: string;
}

export interface ErrorFrame {
	type: "error";
	code: ErrorCode;
	message: string;
	jobId?: string;
}

export type ClientFrame = HelloFrame | StreamFrame | ResultFrame | PongFrame | ErrorFrame;
export type ServerFrame = HelloAckFrame | ExecFrame | PingFrame | CancelFrame | ErrorFrame;

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isErrorCode(value: unknown): value is ErrorCode {
	return typeof value === "string" && ERROR_CODES.has(value as ErrorCode);
}

const ERROR_CODES = new Set<ErrorCode>([
	"bad_request",
	"unauthorized",
	"no_bridge_online",
	"bridge_disconnected",
	"bridge_protocol_error",
	"too_many_jobs",
	"timeout",
	"cancelled",
	"command_not_allowed",
	"argv_invalid",
	"cwd_not_allowed",
	"cwd_not_found",
	"cwd_not_directory",
	"cwd_outside_root",
	"timeout_not_allowed",
	"env_invalid",
	"output_limit_invalid",
	"duplicate_job",
	"spawn_failed",
	"internal_error",
]);
