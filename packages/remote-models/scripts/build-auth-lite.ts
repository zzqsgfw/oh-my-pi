#!/usr/bin/env bun
/**
 * Build `build/omp-auth` (single-file, Bun-compiled) and audit its module
 * closure against the agent runtime.
 *
 * The metafile emitted by `bun build --compile` lists every module that made
 * it into the binary. The audit reports forbidden agent modules (entry
 * point, TUI, modes, tools, session outside the whitelisted
 * auth-broker-config leaf). Policy (v7): the auth CLI reuses coding-agent's
 * serve/login wiring, so the closure includes the agent config graph; the
 * audit is a warning by default and `--strict` fails for future lite work.
 *
 *   bun scripts/build-auth-lite.ts [--outdir <dir>]
 */

import { mkdir, stat } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

const SCRIPT_DIR = import.meta.dir;
const PACKAGE_DIR = resolve(SCRIPT_DIR, "..");
const REPO_ROOT = resolve(PACKAGE_DIR, "../..");
const outdirIndex = process.argv.indexOf("--outdir");
const outdirArg = outdirIndex >= 0 ? process.argv[outdirIndex + 1] : undefined;
const BUILD_DIR = resolve(
	PACKAGE_DIR,
	outdirArg?.trim() || process.env.OMP_REMOTE_BUILD_DIR?.trim() || "build",
);
const OUTFILE = join(BUILD_DIR, "omp-auth");
const METAFILE = join(BUILD_DIR, "omp-auth.meta.json");
const MAX_REPORTED_VIOLATIONS = 40;

interface MetafileInput {
	bytes: number;
	imports?: Array<{ path: string; external?: boolean }>;
}

interface Metafile {
	inputs: Record<string, MetafileInput>;
	outputs?: Record<string, { bytes: number }>;
}

interface ForbiddenRule {
	label: string;
	matches: (repoRelativePath: string) => boolean;
}

// `session/auth-broker-config` is the one allowed session leaf: the broker CLI
// loads it to resolve broker settings.
const ALLOWED_SESSION = "packages/coding-agent/src/session/auth-broker-config";

const FORBIDDEN: readonly ForbiddenRule[] = [
	{
		label: "agent entry point",
		matches: path => path === "packages/coding-agent/src/main.ts",
	},
	{
		label: "agent modes",
		matches: path => path.startsWith("packages/coding-agent/src/modes/"),
	},
	{
		label: "agent tui",
		matches: path => path.startsWith("packages/coding-agent/src/tui/"),
	},
	{
		label: "agent tools",
		matches: path => path.startsWith("packages/coding-agent/src/tools/"),
	},
	{
		label: "agent session (only session/auth-broker-config is allowed)",
		matches: path => path.startsWith("packages/coding-agent/src/session/") && !path.startsWith(ALLOWED_SESSION),
	},
	{
		label: "agent sdk",
		matches: path => path === "packages/coding-agent/src/sdk.ts",
	},
];

function toRepoRelative(input: string): string {
	const absolute = isAbsolute(input) ? input : resolve(PACKAGE_DIR, input);
	return relative(REPO_ROOT, absolute).split(sep).join("/");
}

function isForbidden(path: string): string | undefined {
	return FORBIDDEN.find(rule => rule.matches(path))?.label;
}

function formatBytes(bytes: number): string {
	const mib = bytes / (1024 * 1024);
	return `${bytes} bytes (${mib.toFixed(2)} MiB)`;
}

// The coding-agent source tree expects a virtual module that its own build
// supplies through a Bun plugin (`scripts/legacy-pi-virtual-module.ts`).
// `omp-auth` never loads legacy PI extensions, so the module is left external
// instead of vendoring the plugin; the import sits behind
// `USE_BUNDLED_PI_MODULES` in `legacy-pi-compat.ts` and is not executed by
// the broker/gateway/login paths.
const args = [
	process.execPath,
	"build",
	"src/auth/index.ts",
	"--compile",
	"--target=bun-linux-x64",
	"--outfile",
	OUTFILE,
	`--metafile=${METAFILE}`,
	"--external",
	"omp-legacy-pi-modules",
];

await mkdir(BUILD_DIR, { recursive: true });

console.log(`[build-auth-lite] bun ${args.slice(1).join(" ")}`);
const proc = Bun.spawn(args, { cwd: PACKAGE_DIR, stdout: "inherit", stderr: "inherit" });
const exitCode = await proc.exited;
if (exitCode !== 0) {
	console.error(`[build-auth-lite] build FAILED (exit ${exitCode})`);
	process.exit(1);
}

const metaPath = METAFILE;
let metafile: Metafile;
try {
	metafile = (await Bun.file(metaPath).json()) as Metafile;
} catch (error) {
	console.error(`[build-auth-lite] cannot read metafile ${metaPath}: ${(error as Error).message}`);
	process.exit(1);
}

const outPath = OUTFILE;
let outSize: number;
try {
	outSize = (await stat(outPath)).size;
} catch (error) {
	console.error(`[build-auth-lite] missing build artifact ${outPath}: ${(error as Error).message}`);
	process.exit(1);
}

const inputs = Object.keys(metafile.inputs);
const violations: Array<{ path: string; label: string }> = [];
const categoryCounts = new Map<string, number>();
for (const input of inputs) {
	const repoPath = toRepoRelative(input);
	const label = isForbidden(repoPath);
	if (!label) continue;
	violations.push({ path: repoPath, label });
	categoryCounts.set(label, (categoryCounts.get(label) ?? 0) + 1);
}

const codingAgentInputs = inputs
	.map(toRepoRelative)
	.filter(path => path.startsWith("packages/coding-agent/src/"));

console.log(`[build-auth-lite] closure: ${inputs.length} modules (${codingAgentInputs.length} coding-agent src)`);
console.log(`[build-auth-lite] artifact: ${relative(PACKAGE_DIR, OUTFILE)} ${formatBytes(outSize)}`);

if (violations.length > 0) {
	const strict = process.argv.includes("--strict");
	const log = strict ? console.error : console.warn;
	log(
		`[build-auth-lite] audit ${strict ? "FAILED" : "WARNING"}: ${violations.length} forbidden agent module(s) in the closure`,
	);
	for (const [label, count] of [...categoryCounts].sort((a, b) => b[1] - a[1])) {
		log(`  [${label}] ${count}`);
	}
	for (const violation of violations.slice(0, MAX_REPORTED_VIOLATIONS)) {
		log(`  - ${violation.path}  [${violation.label}]`);
	}
	if (violations.length > MAX_REPORTED_VIOLATIONS) {
		log(`  ... ${violations.length - MAX_REPORTED_VIOLATIONS} more`);
	}
	if (strict) process.exit(1);
	console.warn("[build-auth-lite] accepted by policy (larger binary; coding-agent left untouched)");
} else {
	console.log("[build-auth-lite] audit OK: no forbidden agent modules in the closure");
}
