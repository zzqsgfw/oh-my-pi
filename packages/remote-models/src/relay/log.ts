/**
 * Metadata-only JSON-lines logging.
 *
 * One line per event, e.g.
 *   {"ts":"2026-12-11T00:00:00.000Z","event":"chat.completions","client":"laptop",
 *    "upstream":"uk","model":"gpt-5","status":200,"durationMs":42}
 *
 * The entry type deliberately cannot carry request/response bodies,
 * `Authorization` headers, or tokens: only the fields below are serialized.
 * `remote` is the client socket address on rejected requests (auth failures,
 * rate limiting); deployment profiles use it for fail2ban-style bans.
 */

/** Allowed log metadata. Undefined fields are omitted from the JSON line. */
export interface LogEntry {
	ts: string;
	event: string;
	client?: string;
	upstream?: string;
	model?: string;
	status?: number;
	durationMs?: number;
	reason?: string;
	/** Socket peer address of a rejected request; metadata only. */
	remote?: string;
}

/** Metadata supplied by call sites; `ts` is stamped by `createLogger`. */
export type LogFields = Omit<LogEntry, "ts">;

export type LogSink = (entry: LogEntry) => void;

/** Default sink: one JSON object per line on stdout. */
export const consoleLogSink: LogSink = entry => {
	process.stdout.write(`${JSON.stringify(entry)}\n`);
};

export type LogFn = (fields: LogFields) => void;

/** Wrap a sink into the `log(fields)` function used across the server. */
export function createLogger(sink: LogSink = consoleLogSink): LogFn {
	return fields => {
		sink({
			ts: new Date().toISOString(),
			event: fields.event,
			client: fields.client,
			upstream: fields.upstream,
			model: fields.model,
			status: fields.status,
			durationMs: fields.durationMs,
			reason: fields.reason,
			remote: fields.remote,
		});
	};
}
