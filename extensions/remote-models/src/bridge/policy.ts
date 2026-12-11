import * as fs from "node:fs";
import * as path from "node:path";
import type { BridgeConfig } from "./config";
import type { ErrorCode, ExecFrame } from "./protocol";

export interface Policy {
	root: string;
	/** argv[0] as written in the config -> resolved executable. */
	executables: Map<string, string>;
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

/**
 * Resolve the allowlist and cwd root once, at bridge start. Any missing
 * executable fails the whole policy instead of silently shrinking it.
 */
export function resolvePolicy(config: BridgeConfig): Policy {
	let root: string;
	try {
		root = fs.realpathSync(config.cwdRoot);
	} catch {
		throw new Error("cwdRoot does not exist");
	}
	if (!fs.statSync(root).isDirectory()) throw new Error("cwdRoot is not a directory");

	const executables = new Map<string, string>();
	for (const entry of config.allowlist) {
		let candidate: string | undefined;
		if (entry.includes("/")) {
			if (!path.isAbsolute(entry)) throw new Error(`allowlist entry "${entry}" must be absolute`);
			candidate = entry;
		} else {
			candidate = Bun.which(entry, { PATH: config.safePath }) ?? undefined;
			if (!candidate) throw new Error(`allowlist command "${entry}" was not found on safePath`);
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

	const baseEnv: Record<string, string> = { ...config.env, PATH: config.safePath };
	return {
		root,
		executables,
		safePath: config.safePath,
		defaultTimeoutMs: config.defaultTimeoutMs,
		maxTimeoutMs: config.maxTimeoutMs,
		maxOutputBytes: config.maxOutputBytes,
		maxConcurrentJobs: config.maxConcurrentJobs,
		baseEnv,
		envAllowlist: new Set(config.envAllowlist),
	};
}

/** Apply the local allowlist, cwd, timeout, env and output rules to one exec frame. */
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

	const program = policy.executables.get(argv[0]!);
	if (!program) return deny("command_not_allowed", `command "${argv[0]}" is not on the allowlist`);

	const rawCwd = frame.cwd ?? ".";
	if (typeof rawCwd !== "string" || rawCwd.includes("\0") || path.isAbsolute(rawCwd)) {
		return deny("cwd_not_allowed", "cwd must be a relative path without NUL");
	}
	let cwd: string;
	try {
		cwd = fs.realpathSync(path.resolve(policy.root, rawCwd));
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
	if (!isInside(policy.root, cwd)) return deny("cwd_outside_root", "cwd escapes cwdRoot");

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
			argv: [program, ...argv.slice(1)],
			cwd,
			relativeCwd: path.relative(policy.root, cwd) || ".",
			timeoutMs,
			maxOutputBytes,
			env,
		},
	};
}

export function isInside(root: string, target: string): boolean {
	const rel = path.relative(root, target);
	return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function deny(code: ErrorCode, message: string): Decision {
	return { ok: false, code, message };
}
