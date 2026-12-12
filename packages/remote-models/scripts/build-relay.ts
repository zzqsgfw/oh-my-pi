#!/usr/bin/env bun
/**
 * Build `build/omp-relay` (single-file, Bun-compiled).
 *
 *   bun scripts/build-relay.ts [--outdir <dir>]
 *
 * `--outdir` is used by `build:local` so every uploadable artifact lands under
 * one build root; the package script defaults that root to `build/`.
 */
import { mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";

const SCRIPT_DIR = import.meta.dir;
const PACKAGE_DIR = resolve(SCRIPT_DIR, "..");
const outdirIndex = process.argv.indexOf("--outdir");
const outdirArg = outdirIndex >= 0 ? process.argv[outdirIndex + 1] : undefined;
const buildDir = resolve(
	PACKAGE_DIR,
	outdirArg?.trim() || process.env.OMP_REMOTE_BUILD_DIR?.trim() || "build",
);
const outfile = join(buildDir, "omp-relay");
const metafile = join(buildDir, "omp-relay.meta.json");

await mkdir(buildDir, { recursive: true });
const proc = Bun.spawn(
	[
		process.execPath,
		"build",
		"src/relay/cli.ts",
		"--compile",
		"--target=bun-linux-x64",
		"--outfile",
		outfile,
		`--metafile=${metafile}`,
	],
	{ cwd: PACKAGE_DIR, stdout: "inherit", stderr: "inherit" },
);
const exitCode = await proc.exited;
if (exitCode !== 0) {
	console.error(`[build-relay] build FAILED (exit ${exitCode})`);
	process.exit(exitCode || 1);
}
