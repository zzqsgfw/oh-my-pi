/**
 * UK tool-broker.
 *
 * Entry point of the omp-remote-tools binary.
 *
 * HTTP API on a loopback bind (config file named by OMP_REMOTE_TOOLS_CONFIG;
 * legacy fallback UK_TOOLS_CONFIG), and one WebSocket that a local OMP bridge
 * dials out through an SSH forward. The broker never accepts an inbound
 * connection from the local machine except through that forward.
 *
 *   GET  /healthz             bridge liveness, no token
 *   POST /v1/tools/exec       run one structured argv on the bridge
 *   POST /v1/tools/cancel     ask the bridge to kill a job
 *   GET  /v1/tools/bridge     WebSocket upgrade (bridge dials this)
 *
 * Tokens come from environment variables named by the config; they are never
 * written to disk or to logs.
 */
import { randomUUID } from "node:crypto";
import { timingSafeEqual } from "../server/auth";
import { ToolBroker, type ExecOutcome, type ExecRequest, type WsData } from "./broker";
import { loadBrokerConfig, readToken } from "./config";
import { isRecord, SERVER_VERSION, type ErrorCode } from "./protocol";

const MAX_ARGV_BYTES = 32 * 1024;
const MAX_ARGV_ITEMS = 128;
const MAX_ENV_ITEMS = 32;
const MAX_ENV_VALUE = 4096;

function log(entry: Record<string, unknown>): void {
	entry.ts = new Date().toISOString();
	console.log(JSON.stringify(entry));
}

function json(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json; charset=utf-8" },
	});
}

function errorBody(code: ErrorCode | string, message: string): { error: { code: string; message: string } } {
	return { error: { code, message } };
}

/**
 * Constant-time token comparison that never short-circuits on a length
 * mismatch: both buffers are walked to the end of the longer one, so the
 * comparison does not leak token length through timing.
 */
function tokensEqual(presented: string, expected: string): boolean {
	return timingSafeEqual(Buffer.from(presented), Buffer.from(expected));
}

function bearerToken(request: Request): string | undefined {
	const header = request.headers.get("authorization");
	if (!header?.startsWith("Bearer ")) return undefined;
	return header.slice("Bearer ".length);
}

async function readJson(request: Request, maxBodyBytes: number): Promise<unknown | Response> {
	let text: string;
	try {
		text = await request.text();
	} catch {
		return json(400, errorBody("bad_request", "could not read the request body"));
	}
	if (Buffer.byteLength(text) > maxBodyBytes) {
		return json(413, errorBody("bad_request", "request body is too large"));
	}
	try {
		return JSON.parse(text);
	} catch {
		return json(400, errorBody("bad_request", "request body must be JSON"));
	}
}

function parseExecRequest(value: unknown, maxOutputBytes: number, jobTimeoutMs: number): ExecRequest | Response {
	if (!isRecord(value)) return json(400, errorBody("bad_request", "body must be a JSON object"));

	const argv = value.argv;
	if (!Array.isArray(argv) || argv.length === 0 || argv.length > MAX_ARGV_ITEMS) {
		return json(400, errorBody("argv_invalid", `argv must be an array of 1..${MAX_ARGV_ITEMS} strings`));
	}
	if (!argv.every((item): item is string => typeof item === "string" && item.length > 0 && !item.includes("\0"))) {
		return json(400, errorBody("argv_invalid", "every argv item must be a non-empty string without NUL"));
	}
	if (Buffer.byteLength(argv.join("\0")) > MAX_ARGV_BYTES) {
		return json(400, errorBody("argv_invalid", "argv is too large"));
	}

	const cwd = value.cwd;
	if (cwd !== undefined && (typeof cwd !== "string" || cwd.length > 4096 || cwd.includes("\0"))) {
		return json(400, errorBody("cwd_not_allowed", "cwd must be a string without NUL"));
	}

	const timeoutMs = value.timeoutMs;
	if (timeoutMs !== undefined) {
		if (typeof timeoutMs !== "number" || !Number.isInteger(timeoutMs) || timeoutMs <= 0) {
			return json(400, errorBody("timeout_not_allowed", "timeoutMs must be a positive integer"));
		}
		if (timeoutMs > jobTimeoutMs) {
			return json(400, errorBody("timeout_not_allowed", `timeoutMs must be at most ${jobTimeoutMs}`));
		}
	}

	const maxOutput = value.maxOutputBytes;
	if (maxOutput !== undefined) {
		if (typeof maxOutput !== "number" || !Number.isInteger(maxOutput) || maxOutput <= 0) {
			return json(400, errorBody("output_limit_invalid", "maxOutputBytes must be a positive integer"));
		}
		if (maxOutput > maxOutputBytes) {
			return json(400, errorBody("output_limit_invalid", `maxOutputBytes must be at most ${maxOutputBytes}`));
		}
	}

	let env: Record<string, string> | undefined;
	if (value.env !== undefined) {
		if (!isRecord(value.env)) return json(400, errorBody("env_invalid", "env must be a JSON object"));
		const entries = Object.entries(value.env);
		if (entries.length > MAX_ENV_ITEMS) return json(400, errorBody("env_invalid", "env has too many entries"));
		env = {};
		for (const [key, item] of entries) {
			if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || typeof item !== "string" || item.length > MAX_ENV_VALUE) {
				return json(400, errorBody("env_invalid", "env keys and values are invalid"));
			}
			env[key] = item;
		}
	}

	const request: ExecRequest = { argv: argv as string[] };
	if (typeof cwd === "string") request.cwd = cwd;
	if (typeof timeoutMs === "number") request.timeoutMs = timeoutMs;
	if (typeof maxOutput === "number") request.maxOutputBytes = maxOutput;
	if (env) request.env = env;
	return request;
}

function outcomeResponse(outcome: ExecOutcome): Response {
	if (outcome.ok) {
		return json(200, {
			ok: true,
			jobId: outcome.jobId,
			exitCode: outcome.exitCode ?? null,
			signal: outcome.signal ?? null,
			durationMs: outcome.durationMs ?? 0,
			stdout: outcome.stdout ?? "",
			stderr: outcome.stderr ?? "",
			stdoutBytes: outcome.stdoutBytes ?? 0,
			stderrBytes: outcome.stderrBytes ?? 0,
			truncated: outcome.truncated ?? false,
			timedOut: false,
			cancelled: false,
		});
	}
	return json(outcome.status, {
		ok: false,
		jobId: outcome.jobId,
		error: { code: outcome.code ?? "internal_error", message: outcome.message ?? "request failed" },
		stdout: outcome.stdout ?? "",
		stderr: outcome.stderr ?? "",
		stdoutBytes: outcome.stdoutBytes ?? 0,
		stderrBytes: outcome.stderrBytes ?? 0,
		truncated: outcome.truncated ?? false,
		timedOut: outcome.timedOut ?? false,
		cancelled: outcome.cancelled ?? false,
	});
}

async function main(): Promise<void> {
	const config = await loadBrokerConfig();
	const bridgeToken = readToken(process.env, config.tokenEnv);
	const execToken = config.execTokenEnv ? readToken(process.env, config.execTokenEnv) : bridgeToken;

	const broker = new ToolBroker(
		{
			heartbeatMs: config.heartbeatMs,
			helloTimeoutMs: config.helloTimeoutMs,
			jobTimeoutMs: config.jobTimeoutMs,
			maxOutputBytes: config.maxOutputBytes,
			maxConcurrentJobs: config.maxConcurrentJobs,
		},
		log,
	);

	const tls = config.tls
		? {
				cert: Bun.file(config.tls.certPath),
				key: Bun.file(config.tls.keyPath),
			}
		: undefined;

	const server = Bun.serve<WsData>({
		hostname: config.bind.hostname,
		port: config.bind.port,
		tls,
		idleTimeout: 0,
		maxRequestBodySize: config.maxBodyBytes,
		fetch: async (request, bunServer): Promise<Response | undefined> => {
			const url = new URL(request.url);
			const path = url.pathname;

			if (request.method === "GET" && path === "/healthz") {
				return json(200, { ok: true, version: SERVER_VERSION, ...broker.health() });
			}

			if (path === "/v1/tools/bridge") {
				if (request.method !== "GET") return json(405, errorBody("bad_request", "use a WebSocket upgrade"));
				const presented = bearerToken(request);
				if (!presented || !tokensEqual(presented, bridgeToken)) {
					console.log(JSON.stringify({ event: "bridge_unauthorized", ts: new Date().toISOString() }));
					return json(401, errorBody("unauthorized", "bridge token is missing or invalid"));
				}
				const upgraded = bunServer.upgrade(request, { data: { id: randomUUID() } });
				return upgraded ? undefined : json(400, errorBody("bad_request", "expected a WebSocket upgrade"));
			}

			if (path === "/v1/tools/exec") {
				if (request.method !== "POST") return json(405, errorBody("bad_request", "use POST"));
				const presented = bearerToken(request);
				if (!presented || !tokensEqual(presented, execToken)) {
					return json(401, errorBody("unauthorized", "exec token is missing or invalid"));
				}
				const body = await readJson(request, config.maxBodyBytes);
				if (body instanceof Response) return body;
				const execRequest = parseExecRequest(body, config.maxOutputBytes, config.jobTimeoutMs);
				if (execRequest instanceof Response) return execRequest;

				const handle = broker.exec(execRequest);
				const onAbort = (): void => {
					if (handle.jobId) broker.cancel(handle.jobId);
				};
				request.signal.addEventListener("abort", onAbort, { once: true });
				try {
					const outcome = await handle.result;
					return outcomeResponse(outcome);
				} finally {
					request.signal.removeEventListener("abort", onAbort);
				}
			}

			if (path === "/v1/tools/cancel") {
				if (request.method !== "POST") return json(405, errorBody("bad_request", "use POST"));
				const presented = bearerToken(request);
				if (!presented || !tokensEqual(presented, execToken)) {
					return json(401, errorBody("unauthorized", "exec token is missing or invalid"));
				}
				const body = await readJson(request, config.maxBodyBytes);
				if (body instanceof Response) return body;
				if (!isRecord(body) || typeof body.jobId !== "string" || body.jobId.length === 0) {
					return json(400, errorBody("bad_request", "jobId is required"));
				}
				if (!broker.cancel(body.jobId)) {
					return json(404, errorBody("bad_request", "unknown or finished job"));
				}
				return json(202, { ok: true, jobId: body.jobId });
			}

			return json(404, errorBody("bad_request", "no such route"));
		},
		websocket: {
			open: ws => broker.handleOpen(ws),
			message: (ws, message) => broker.handleMessage(ws, message),
			close: (ws, code) => broker.handleClose(ws, code),
		},
	});

	const scheme = config.tls ? "https" : "http";
	console.log(
		JSON.stringify({
			event: "listening",
			ts: new Date().toISOString(),
			url: `${scheme}://${server.hostname}:${server.port}`,
			version: SERVER_VERSION,
		}),
	);

	const shutdown = (signal: string): void => {
		console.log(JSON.stringify({ event: "shutdown", ts: new Date().toISOString(), signal }));
		broker.close();
		server.stop(true);
		process.exit(0);
	};
	process.on("SIGINT", () => shutdown("SIGINT"));
	process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch(error => {
	console.error(`omp-remote-tools: ${error instanceof Error ? error.message : String(error)}`);
	process.exit(1);
});
