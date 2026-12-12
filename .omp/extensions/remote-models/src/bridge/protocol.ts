import { sanitizeRelayText } from "./sanitize";

/**
 * Local end of the tool-broker protocol, version 1.
 * Mirrors packages/remote-models/src/adapters/tools-broker/protocol.ts; keep both in sync.
 */
export const PROTOCOL_VERSION = 1;
export const CLIENT_NAME = "omp-remote-models";
export const CLIENT_VERSION = "0.1.0";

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
	limits: { maxOutputBytes: number; maxTimeoutMs: number };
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
	denied?: ErrorCode;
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

export type ServerFrame = HelloAckFrame | ExecFrame | PingFrame | CancelFrame | ErrorFrame;
export type ClientFrame = HelloFrame | StreamFrame | ResultFrame | PongFrame | ErrorFrame;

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

export function parseServerFrame(raw: string): ServerFrame | undefined {
	let value: unknown;
	try {
		value = JSON.parse(raw);
	} catch {
		return undefined;
	}
	if (!isRecord(value) || typeof value.type !== "string") return undefined;

	switch (value.type) {
		case "hello_ack": {
			const server = isRecord(value.server) ? value.server : {};
			if (
				typeof value.protocol !== "number" ||
				typeof value.bridgeId !== "string" ||
				typeof value.heartbeatMs !== "number" ||
				typeof value.jobTimeoutMs !== "number" ||
				typeof value.maxOutputBytes !== "number"
			) {
				return undefined;
			}
			return {
				type: "hello_ack",
				protocol: value.protocol,
				bridgeId: value.bridgeId,
				server: {
					name: sanitizeRelayText(typeof server.name === "string" ? server.name : "unknown", 64) || "unknown",
					version:
						sanitizeRelayText(typeof server.version === "string" ? server.version : "unknown", 64) || "unknown",
				},
				heartbeatMs: value.heartbeatMs,
				jobTimeoutMs: value.jobTimeoutMs,
				maxOutputBytes: value.maxOutputBytes,
			};
		}
		case "exec": {
			if (!Array.isArray(value.argv) || !value.argv.every(item => typeof item === "string")) return undefined;
			if (typeof value.jobId !== "string" || value.jobId.length === 0) return undefined;
			if (value.cwd !== undefined && typeof value.cwd !== "string") return undefined;
			if (
				value.timeoutMs !== undefined &&
				(typeof value.timeoutMs !== "number" || !Number.isInteger(value.timeoutMs))
			) {
				return undefined;
			}
			if (value.maxOutputBytes !== undefined && typeof value.maxOutputBytes !== "number") return undefined;
			let env: Record<string, string> | undefined;
			if (value.env !== undefined) {
				if (!isRecord(value.env)) return undefined;
				env = {};
				for (const [key, item] of Object.entries(value.env)) {
					if (typeof item !== "string") return undefined;
					env[key] = item;
				}
			}
			return {
				type: "exec",
				jobId: value.jobId,
				argv: value.argv as string[],
				cwd: value.cwd as string | undefined,
				timeoutMs: value.timeoutMs as number | undefined,
				env,
				maxOutputBytes: value.maxOutputBytes as number | undefined,
			};
		}
		case "ping": {
			if (typeof value.ts !== "number") return undefined;
			return { type: "ping", ts: value.ts };
		}
		case "cancel": {
			if (typeof value.jobId !== "string") return undefined;
			return {
				type: "cancel",
				jobId: value.jobId,
				reason: typeof value.reason === "string" ? sanitizeRelayText(value.reason, 200) : undefined,
			};
		}
		case "error": {
			if (!isErrorCode(value.code) || typeof value.message !== "string") return undefined;
			return {
				type: "error",
				code: value.code,
				message: sanitizeRelayText(value.message, 1000),
				jobId: typeof value.jobId === "string" ? value.jobId : undefined,
			};
		}
		default:
			return undefined;
	}
}
