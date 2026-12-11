import * as fs from "node:fs";
import * as path from "node:path";
import type { BridgeConfig } from "./config";
import type { ErrorCode, ExecFrame } from "./protocol";

/**
 * Runtime policy for the permissive v1 bridge.
 *
 * `allowlist`/`cwdRoot`/`safePath` are optional: when the allowlist is empty
 * any executable reachable from PATH (or an absolute path) runs, and when
 * cwdRoot is absent no working-directory restriction applies. An explicit
 * allowlist or cwdRoot still narrows execution. Timeouts, output caps,
 * concurrency and env filtering are always enforced.
 */
export interface Policy {
	/** Resolved cwd root; undefined means no path restriction. */
	root?: string;
	/** argv[0] as written in the config -> resolved executable; empty = permissive. */
	executables: Map<string, string>;
	/** Concrete search path used for bare programs and as the child PATH. */
	safePath: string;
	defaultTimeoutMs: number;
	maxTimeoutMs: number;
	maxOutputBytes: number;
	maxConcurrentJobs: number;
	baseEnv: Record<string, string>;
	envAllowlist: Set<string>;
}

export interface PreparedExec {
	argv: string[];
	cwd: string;
	relativeCwd: string;
	timeoutMs: number;
	maxOutputBytes: number;
	env: Record<string, string>;
}

export type Decision = { ok: true; exec: PreparedExec } | { ok: false; code: ErrorCode; message: string };

const MAX_ARGV_BYTES = 16 * 1024;
const MAX_ARGV_ITEMS = 128;
const MAX_ENV_ITEMS = 32;
const FALLBACK_PATH = "/usr/local/bin:/usr/bin:/bin";

/**
 * Resolve the optional allowlist, cwd root and PATH once, at bridge start.
 * With an explicit allowlist every listed executable must resolve, so a typo
 * surfaces instead of silently shrinking execution.
 */
export function resolvePolicy(config: BridgeConfig): Policy {
	let root: string | undefined;
	if (config.cwdRoot !== undefined) {
		try {
			root = fs.realpathSync(config.cwdRoot);
		} catch {
			throw new Error("cwdRoot does not exist");
		}
		if (!fs.statSync(root).isDirectory()) throw new Error("cwdRoot is not a directory");
	}

	const safePath = config.safePath ?? process.env.PATH ?? FALLBACK_PATH;
	const executables = new Map<string, string>();
	for (const entry of config.allowlist) {
		let candidate: string | undefined;
		if (entry.includes("/")) {
			if (!path.isAbsolute(entry)) throw new Error(`allowlist entry "${entry}" must be absolute`);
			candidate = entry;
		} else {
			candidate = Bun.which(entry, { PATH: safePath }) ?? undefined;
			if (!candidate) throw new Error(`allowlist command "${entry}" was not found on PATH`);
		}
		let resolved: string;
		try {
			resolved = fs.realpathSync(candidate);
			fs.accessSync(resolved, fs.constants.X_OK);
		} catch {
			throw new Error(`allowlist entry "${entry}" is not an executable`);
		}
		executables.set(entry, resolved);
	}

	const baseEnv: Record<string, string> = { ...config.env, PATH: safePath };
	return {
		root,
		executables,
		safePath,
		defaultTimeoutMs: config.defaultTimeoutMs,
		maxTimeoutMs: config.maxTimeoutMs,
		maxOutputBytes: config.maxOutputBytes,
		maxConcurrentJobs: config.maxConcurrentJobs,
		baseEnv,
		envAllowlist: new Set(config.envAllowlist),
	};
}

/**
 * Apply the local policy to one exec frame. In the permissive default only
 * the argv shape, cwd existence, timeout, output and env rules apply.
 */
export function prepareExec(policy: Policy, frame: ExecFrame): Decision {
	const argv = frame.argv;
	if (!Array.isArray(argv) || argv.length === 0 || argv.length > MAX_ARGV_ITEMS) {
		return deny("argv_invalid", `argv must contain 1..${MAX_ARGV_ITEMS} items`);
	}
	if (!argv.every(item => typeof item === "string" && item.length > 0 && !item.includes("\0"))) {
		return deny("argv_invalid", "argv items must be non-empty strings without NUL");
	}
	if (Buffer.byteLength(argv.join("\0")) > MAX_ARGV_BYTES) {
		return deny("argv_invalid", "argv is too large");
	}

	const rawCwd = frame.cwd ?? ".";
	if (typeof rawCwd !== "string" || rawCwd.includes("\0")) {
		return deny("cwd_not_allowed", "cwd must be a path without NUL");
	}
	const base = policy.root ?? process.cwd();
	const candidateCwd = path.isAbsolute(rawCwd) ? rawCwd : path.resolve(base, rawCwd);
	let cwd: string;
	try {
		cwd = fs.realpathSync(candidateCwd);
	} catch {
		return deny("cwd_not_found", "cwd does not exist");
	}
	let stat: fs.Stats;
	try {
		stat = fs.statSync(cwd);
	} catch {
		return deny("cwd_not_found", "cwd cannot be read");
	}
	if (!stat.isDirectory()) return deny("cwd_not_directory", "cwd is not a directory");
	if (policy.root !== undefined && !isInside(policy.root, cwd)) {
		return deny("cwd_outside_root", "cwd escapes cwdRoot");
	}

	const program = resolveProgram(policy, argv[0]!, cwd);
	if (!program.ok) return deny(program.code, program.message);

	const timeoutMs = frame.timeoutMs ?? policy.defaultTimeoutMs;
	if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > policy.maxTimeoutMs) {
		return deny("timeout_not_allowed", `timeoutMs must be an integer between 1 and ${policy.maxTimeoutMs}`);
	}

	const requestedCap = frame.maxOutputBytes;
	if (requestedCap !== undefined && (!Number.isInteger(requestedCap) || requestedCap <= 0)) {
		return deny("output_limit_invalid", "maxOutputBytes must be a positive integer");
	}
	const maxOutputBytes = Math.min(policy.maxOutputBytes, requestedCap ?? policy.maxOutputBytes);

	const env: Record<string, string> = { ...policy.baseEnv };
	if (frame.env !== undefined) {
		const entries = Object.entries(frame.env);
		if (entries.length > MAX_ENV_ITEMS) return deny("env_invalid", "env has too many entries");
		for (const [key, value] of entries) {
			if (!policy.envAllowlist.has(key)) continue;
			if (typeof value !== "string" || value.length > 4096 || value.includes("\0")) {
				return deny("env_invalid", `env value for ${key} is invalid`);
			}
			env[key] = value;
		}
	}
	env.PATH = policy.safePath;

	return {
		ok: true,
		exec: {
			argv: [program.path, ...argv.slice(1)],
			cwd,
			relativeCwd: policy.root === undefined ? cwd : path.relative(policy.root, cwd) || ".",
			timeoutMs,
			maxOutputBytes,
			env,
		},
	};
}

/**
 * Resolve argv[0]. A configured allowlist is authoritative; otherwise bare
 * names are looked up on the child PATH and slash paths resolve against the
 * request cwd. Directories/non-executables are rejected either way.
 */
function resolveProgram(
	policy: Policy,
	name: string,
	cwd: string,
): { ok: true; path: string } | { ok: false; code: ErrorCode; message: string } {
	const listed = policy.executables.get(name);
	if (listed !== undefined) return { ok: true, path: listed };
	if (policy.executables.size > 0) {
		return { ok: false, code: "command_not_allowed", message: `command "${name}" is not on the allowlist` };
	}

	let candidate: string;
	if (name.includes("/")) {
		candidate = path.isAbsolute(name) ? name : path.resolve(cwd, name);
	} else {
		const found = Bun.which(name, { PATH: policy.safePath });
		if (!found) return { ok: false, code: "command_not_allowed", message: `command "${name}" was not found on PATH` };
		candidate = found;
	}
	try {
		const resolved = fs.realpathSync(candidate);
		fs.accessSync(resolved, fs.constants.X_OK);
		return { ok: true, path: resolved };
	} catch {
		return { ok: false, code: "command_not_allowed", message: `command "${name}" is not an executable` };
	}
}

export function isInside(root: string, target: string): boolean {
	const rel = path.relative(root, target);
	return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function deny(code: ErrorCode, message: string): Decision {
	return { ok: false, code, message };
}
