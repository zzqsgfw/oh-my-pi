/** In-process fake gate used by host client/bench/launcher unit tests. */

import { GATE_ADMIN_ROUTES, GATE_ADMIN_TOKEN_HEADER, emptyGateState } from "@oh-my-pi/omp-gate";
import type {
	Clock,
	FullCheck,
	GateHealthResponse,
	GateMode,
	GateState,
	GateVerdict,
	TraceSnapshot,
} from "@oh-my-pi/omp-gate";

export interface FakeGateRequest {
	method: string;
	path: string;
	token: string | null;
	body: unknown;
}

export interface FakeGateOptions {
	token?: string;
	mode?: GateMode;
	state?: GateState;
	health?: GateHealthResponse;
	verdict?: GateVerdict;
	/** Set `state.lastCheck` after every /admin/check call. */
	lastCheckAfterCheck?: FullCheck | null;
	checkDelayMs?: number;
}

export interface FakeGate {
	url: string;
	port: number;
	state: GateState;
	requests: FakeGateRequest[];
	stop(): Promise<void>;
}

export function makeTrace(at: string): TraceSnapshot {
	return { ip: "203.0.113.7", loc: "SG", colo: "SIN", warp: "off", gateway: "off", at };
}

export function makeFullCheck(at: string, overrides: Partial<FullCheck> = {}): FullCheck {
	return {
		at,
		traces: { cloudflare: makeTrace(at) },
		traceErrors: {},
		risks: {},
		purity: null,
		dns: null,
		apiOpenai: true,
		...overrides,
	};
}

export function makeVerdict(mode: GateMode, checkedAt = "2026-12-10T00:00:01.000Z"): GateVerdict {
	return {
		ok: true,
		mode,
		checkedAt,
		fromCache: false,
		problems: [],
		warnings: [],
		egress: null,
		traces: { cloudflare: makeTrace(checkedAt) },
		purity: null,
		dns: null,
		apiOpenai: true,
	};
}

export function makeState(mode: GateMode = "dry-run"): GateState {
	const state = emptyGateState(mode, "hash-live", "2026-12-10T00:00:00.000Z");
	state.pid = 4242;
	state.configPath = "/home/test/.config/omp/gate/config.json";
	state.health = { status: "ok", healthy: true, checkedAt: "2026-12-10T00:00:00.000Z", reasons: [], egress: null };
	return state;
}

function json(body: unknown, status = 200): Response {
	return Response.json(body, { status });
}

export function startFakeGate(options: FakeGateOptions = {}): FakeGate {
	const state = options.state ?? makeState(options.mode);
	const requests: FakeGateRequest[] = [];
	const defaultHealth: GateHealthResponse = options.health ?? {
		ok: true,
		mode: state.mode,
		version: "test-gate",
		pid: state.pid,
		uptimeMs: 1234,
	};

	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		async fetch(request) {
			const url = new URL(request.url);
			const token = request.headers.get(GATE_ADMIN_TOKEN_HEADER);
			let body: unknown = null;
			if (request.method === "POST") {
				const text = await request.text();
				body = text.trim().length > 0 ? JSON.parse(text) : null;
			}
			requests.push({ method: request.method, path: url.pathname, token, body });

			if (url.pathname === GATE_ADMIN_ROUTES.health) {
				return json(defaultHealth);
			}
			if (url.pathname === GATE_ADMIN_ROUTES.state) {
				return json(state);
			}
			if (url.pathname === GATE_ADMIN_ROUTES.mode && request.method === "POST") {
				const mode = (body as { mode?: GateMode } | null)?.mode;
				if (mode) {
					state.mode = mode;
				}
				return json(state);
			}
			if (url.pathname === GATE_ADMIN_ROUTES.check && request.method === "POST") {
				if (options.checkDelayMs && options.checkDelayMs > 0) {
					await Bun.sleep(options.checkDelayMs);
				}
				const verdict = options.verdict ?? makeVerdict(state.mode);
				state.lastVerdict = verdict;
				if (options.lastCheckAfterCheck !== undefined) {
					state.lastCheck = options.lastCheckAfterCheck;
				}
				return json(verdict);
			}
			if (url.pathname === GATE_ADMIN_ROUTES.reload && request.method === "POST") {
				const reload = body as { configHash?: string } | null;
				if (reload?.configHash) {
					state.configHash = reload.configHash;
				}
				return json(state);
			}
			return json({ error: "not found" }, 404);
		},
	});

	const port = server.port;
	if (port === undefined) {
		throw new Error("fake gate did not bind a TCP port");
	}
	return {
		url: `http://127.0.0.1:${port}`,
		port,
		state,
		requests,
		async stop() {
			await server.stop(true);
		},
	};
}

/** Deterministic clock whose `sleep` advances the wall clock instantly. */
export function createFakeClock(startMs = Date.parse("2026-12-10T00:00:00.000Z")): {
	clock: Clock;
	advance(ms: number): void;
} {
	let now = startMs;
	return {
		clock: {
			now: () => now,
			isoNow: () => new Date(now).toISOString(),
			sleep: async (ms: number) => {
				now += ms;
			},
		},
		advance(ms: number) {
			now += ms;
		},
	};
}
