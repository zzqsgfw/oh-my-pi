/**
 * Local build-artifact freshness for `connect`.
 *
 * `connect` uploads precompiled `omp-relay`/`omp-auth` binaries plus the
 * `pi_natives` addon; there is no remote build. Before any upload this module
 * verifies each artifact against `packages/remote-models/build/build.json`:
 *
 * - relay/auth artifacts carry the sha256 of every repo-local source file from
 *   their Bun metafile, so a dirty or committed source edit marks only that
 *   target stale;
 * - the addon is verified by its file hash and embedded pi-natives stamp.
 *
 * A missing/invalid manifest marks every target stale and invokes the local
 * builder (`bun run build:local --targets <stale>`) by default. The builder
 * writes the manifest only after its requested builds succeed, so a failed
 * build never leaves a fresh-looking manifest behind. Tests and embedders
 * inject `gitHead`/`buildArtifacts` and use explicit artifact paths.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";

/** Schema written by packages/remote-models/scripts/build-artifacts.ts. */
export const BUILD_MANIFEST_SCHEMA = 2;
export const BUILD_MANIFEST_FILENAME = "build.json";
/** Post-link version stamp linked into every shipping pi_natives addon. */
export const NATIVE_VERSION_STAMP_MAGIC = "PI_NATIVES_VERSION_STAMP:";
export const BUILD_TARGETS = ["relay", "auth"] as const;
export type BuildTarget = (typeof BUILD_TARGETS)[number];
export type StaleTarget = BuildTarget | "addon";

const SHA256_HEX = /^[0-9a-f]{64}$/i;
const GIT_SHA = /^[0-9a-f]{7,64}$/i;
const BUILD_OUTPUT_TAIL = 8_000;
const DEFAULT_BUILD_TIMEOUT_MS = 30 * 60_000;

/** Absolute artifact locations for one checkout. */
export interface LocalArtifactPaths {
	repoRoot: string;
	packageDir: string;
	buildDir: string;
	relay: string;
	auth: string;
	addon: string;
	manifest: string;
}

export function localArtifactPaths(input: {
	repoRoot: string;
	packageDir: string;
	buildDir?: string;
	addonFile: string;
}): LocalArtifactPaths {
	const buildDir = input.buildDir ?? path.join(input.packageDir, "build");
	return {
		repoRoot: input.repoRoot,
		packageDir: input.packageDir,
		buildDir,
		relay: path.join(buildDir, "omp-relay"),
		auth: path.join(buildDir, "omp-auth"),
		addon: path.join(buildDir, input.addonFile),
		manifest: path.join(buildDir, BUILD_MANIFEST_FILENAME),
	};
}

/** One repo-local source file that participated in a target build. */
export interface BuildInputFile {
	path: string;
	sha256: string;
}

export interface BuildManifestArtifact {
	/** Basename inside the build directory. Never a path. */
	file: string;
	sha256: string;
	bytes?: number;
	/** relay/auth only: the Bun build's source inputs. */
	inputs?: BuildInputFile[];
}

/** `packages/remote-models/build/build.json`. */
export interface BuildManifest {
	schema: typeof BUILD_MANIFEST_SCHEMA;
	/** `git rev-parse HEAD` at build time; informational for freshness. */
	sourceSha: string;
	/** Tracked working-tree changes at build time (informational). */
	sourceDirty: boolean;
	/** `@oh-my-pi/pi-natives` version the addon was built/stamped for. */
	addonVersion: string;
	addonFile: string;
	artifacts: {
		relay: BuildManifestArtifact;
		auth: BuildManifestArtifact;
		addon: BuildManifestArtifact;
	};
	/** ISO-8601 UTC timestamp. */
	builtAt: string;
	/** Toolchain metadata; informational only. */
	build: {
		bun?: string;
		platform?: string;
		arch?: string;
		target?: string;
	};
}

export type BuildManifestRead = { ok: true; manifest: BuildManifest } | { ok: false; error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A manifest artifact file is a plain basename, never a traversal path. */
function isBasename(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value !== "." &&
		value !== ".." &&
		!value.includes("/") &&
		!value.includes("\\") &&
		!value.includes("\0")
	);
}

function isRepoRelativePath(value: unknown): value is string {
	if (typeof value !== "string" || value.length === 0) return false;
	if (value.startsWith("/") || value.includes("\\") || value.includes("\0")) return false;
	const parts = value.split("/");
	return parts.every(part => part.length > 0 && part !== "." && part !== "..");
}

function parseInputs(value: unknown, field: string): BuildInputFile[] | string {
	if (!Array.isArray(value) || value.length === 0) return `${field}.inputs must be a non-empty array`;
	const inputs: BuildInputFile[] = [];
	const seen = new Set<string>();
	for (const [index, entry] of value.entries()) {
		if (!isRecord(entry)) return `${field}.inputs[${index}] must be an object`;
		if (!isRepoRelativePath(entry.path)) return `${field}.inputs[${index}].path must be a repo-relative path`;
		if (typeof entry.sha256 !== "string" || !SHA256_HEX.test(entry.sha256)) {
			return `${field}.inputs[${index}].sha256 must be a 64-character hex digest`;
		}
		if (seen.has(entry.path)) return `${field}.inputs[${index}].path is duplicated`;
		seen.add(entry.path);
		inputs.push({ path: entry.path, sha256: entry.sha256.toLowerCase() });
	}
	return inputs;
}

function parseArtifact(value: unknown, field: string, requireInputs: boolean): BuildManifestArtifact | string {
	if (!isRecord(value)) return `${field} must be an object`;
	if (!isBasename(value.file)) return `${field}.file must be a plain file name`;
	if (typeof value.sha256 !== "string" || !SHA256_HEX.test(value.sha256)) {
		return `${field}.sha256 must be a 64-character hex digest`;
	}
	if (
		value.bytes !== undefined &&
		(typeof value.bytes !== "number" || !Number.isFinite(value.bytes) || value.bytes < 0)
	) {
		return `${field}.bytes must be a non-negative number`;
	}
	let inputs: BuildInputFile[] | undefined;
	if (value.inputs !== undefined || requireInputs) {
		const parsed = parseInputs(value.inputs, field);
		if (typeof parsed === "string") return parsed;
		inputs = parsed;
	}
	return {
		file: value.file,
		sha256: value.sha256.toLowerCase(),
		...(value.bytes === undefined ? {} : { bytes: value.bytes }),
		...(inputs === undefined ? {} : { inputs }),
	};
}

/** Validate `build.json`. Unknown fields are ignored; known fields are strict. */
export function parseBuildManifest(text: string): BuildManifestRead {
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch (error) {
		return { ok: false, error: `not valid JSON (${error instanceof Error ? error.message : String(error)})` };
	}
	if (!isRecord(raw)) return { ok: false, error: "must be a JSON object" };
	if (raw.schema !== BUILD_MANIFEST_SCHEMA) {
		return { ok: false, error: `schema ${String(raw.schema)} is not supported (expected ${BUILD_MANIFEST_SCHEMA})` };
	}
	if (typeof raw.sourceSha !== "string" || !GIT_SHA.test(raw.sourceSha)) {
		return { ok: false, error: "sourceSha must be a git object id" };
	}
	if (typeof raw.addonVersion !== "string" || raw.addonVersion.trim().length === 0) {
		return { ok: false, error: "addonVersion must be a non-empty string" };
	}
	if (!isBasename(raw.addonFile)) return { ok: false, error: "addonFile must be a plain file name" };
	if (typeof raw.builtAt !== "string" || raw.builtAt.trim().length === 0) {
		return { ok: false, error: "builtAt must be a non-empty string" };
	}
	if (!isRecord(raw.artifacts)) return { ok: false, error: "artifacts must be an object" };
	const relay = parseArtifact(raw.artifacts.relay, "artifacts.relay", true);
	if (typeof relay === "string") return { ok: false, error: relay };
	const auth = parseArtifact(raw.artifacts.auth, "artifacts.auth", true);
	if (typeof auth === "string") return { ok: false, error: auth };
	const addon = parseArtifact(raw.artifacts.addon, "artifacts.addon", false);
	if (typeof addon === "string") return { ok: false, error: addon };
	const buildRaw = isRecord(raw.build) ? raw.build : {};
	const build: BuildManifest["build"] = {};
	for (const key of ["bun", "platform", "arch", "target"] as const) {
		const value = buildRaw[key];
		if (typeof value === "string" && value.length > 0) build[key] = value;
	}
	return {
		ok: true,
		manifest: {
			schema: BUILD_MANIFEST_SCHEMA,
			sourceSha: raw.sourceSha.toLowerCase(),
			sourceDirty: raw.sourceDirty === true,
			addonVersion: raw.addonVersion,
			addonFile: raw.addonFile,
			artifacts: { relay, auth, addon },
			builtAt: raw.builtAt,
			build,
		},
	};
}

export async function sha256File(file: string): Promise<string> {
	const hash = createHash("sha256");
	const { createReadStream } = await import("node:fs");
	const stream = createReadStream(file);
	await new Promise<void>((resolve, reject) => {
		stream.on("data", chunk => hash.update(chunk));
		stream.on("error", reject);
		stream.on("end", resolve);
	});
	return hash.digest("hex");
}

/** Version strings embedded in an addon's post-link stamp slot(s). */
export function addonStamps(bytes: Uint8Array): string[] {
	const needle = Buffer.from(NATIVE_VERSION_STAMP_MAGIC, "latin1");
	const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const versions: string[] = [];
	for (let at = buffer.indexOf(needle); at !== -1; at = buffer.indexOf(needle, at + needle.length)) {
		const start = at + needle.length;
		const end = buffer.indexOf(0, start);
		if (end === -1) continue;
		const version = buffer.toString("utf8", start, end);
		if (version.length > 0 && !versions.includes(version)) versions.push(version);
	}
	return versions;
}

/** Pre-stamp releases exported `__piNativesV{major}_{minor}_{patch}` instead. */
function hasLegacySentinel(bytes: Uint8Array, version: string): boolean {
	const needle = Buffer.from(`__piNativesV${version.replace(/[^A-Za-z0-9]/g, "_")}`, "latin1");
	const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	for (let at = buffer.indexOf(needle); at !== -1; at = buffer.indexOf(needle, at + 1)) {
		const next = buffer[at + needle.length];
		const continues =
			next !== undefined &&
			((next >= 0x30 && next <= 0x39) ||
				(next >= 0x41 && next <= 0x5a) ||
				(next >= 0x61 && next <= 0x7a) ||
				next === 0x5f);
		if (!continues) return true;
	}
	return false;
}

/** True when the addon bytes carry the stamp (or legacy sentinel) for `version`. */
export function addonMatchesVersion(bytes: Uint8Array, version: string): boolean {
	return addonStamps(bytes).includes(version) || hasLegacySentinel(bytes, version);
}

function identity(bytes: Uint8Array, version: string): string {
	const stamps = addonStamps(bytes);
	if (stamps.length > 0) return `stamped for ${stamps.join(", ")}`;
	if (hasLegacySentinel(bytes, version)) return `legacy sentinel for ${version}`;
	return "no version stamp";
}

function shortSha(sha: string): string {
	return sha.length <= 12 ? sha : `${sha.slice(0, 12)}…`;
}

export interface ArtifactInspectionInput {
	paths: LocalArtifactPaths;
	expectedAddonVersion: string;
}

export interface ArtifactInspection {
	fresh: boolean;
	reasons: string[];
	staleTargets: StaleTarget[];
	manifest?: BuildManifest;
	hashes?: { relay: string; auth: string; addon: string };
}

async function fileStat(file: string): Promise<{ size: number } | undefined> {
	try {
		const stat = await fs.stat(file);
		return stat.isFile() ? { size: stat.size } : undefined;
	} catch {
		return undefined;
	}
}

/** Compare every recorded source input against its file on disk. */
async function inputMismatch(repoRoot: string, inputs: BuildInputFile[]): Promise<string | undefined> {
	for (const input of inputs) {
		const absolute = path.resolve(repoRoot, input.path);
		const relative = path.relative(repoRoot, absolute);
		if (relative.startsWith("..") || path.isAbsolute(relative)) return `${input.path} escapes the repository`;
		const stat = await fileStat(absolute);
		if (stat === undefined) return `${input.path} is missing`;
		const actual = await sha256File(absolute);
		if (actual !== input.sha256) {
			return `${input.path} sha256 ${shortSha(actual)} does not match ${shortSha(input.sha256)}`;
		}
	}
	return undefined;
}

/**
 * Compare `build/build.json` with the current source inputs, artifact hashes
 * and native addon. Source HEAD is informational: a dirty source edit is
 * detected through the recorded input hashes, and unrelated commits do not
 * force a rebuild.
 */
export async function inspectLocalArtifacts(input: ArtifactInspectionInput): Promise<ArtifactInspection> {
	const { paths } = input;
	let text: string;
	try {
		text = await fs.readFile(paths.manifest, "utf8");
	} catch (error) {
		if ((error as { code?: string }).code === "ENOENT") {
			return {
				fresh: false,
				reasons: [`build manifest ${paths.manifest} is missing`],
				staleTargets: ["relay", "auth", "addon"],
			};
		}
		throw new Error(`cannot read ${paths.manifest}: ${error instanceof Error ? error.message : String(error)}`);
	}
	const parsed = parseBuildManifest(text);
	if (!parsed.ok) {
		return {
			fresh: false,
			reasons: [`build manifest ${paths.manifest} is invalid: ${parsed.error}`],
			staleTargets: ["relay", "auth", "addon"],
		};
	}
	const manifest = parsed.manifest;
	const reasons: string[] = [];
	const stale = new Set<StaleTarget>();
	const addReason = (target: StaleTarget, reason: string): void => {
		stale.add(target);
		reasons.push(reason);
	};
	if (manifest.addonVersion !== input.expectedAddonVersion) {
		addReason(
			"addon",
			`manifest addon version ${manifest.addonVersion} does not match @oh-my-pi/pi-natives ${input.expectedAddonVersion}`,
		);
	}
	const roles = [
		["relay", paths.relay],
		["auth", paths.auth],
		["addon", paths.addon],
	] as const;
	if (manifest.addonFile !== path.basename(paths.addon)) {
		addReason("addon", `manifest addon file ${manifest.addonFile} is not ${path.basename(paths.addon)}`);
	}
	for (const [role, file] of roles) {
		if (manifest.artifacts[role].file !== path.basename(file)) {
			addReason(
				role === "addon" ? "addon" : role,
				`manifest artifacts.${role}.file ${manifest.artifacts[role].file} is not ${path.basename(file)}`,
			);
		}
	}
	const hashes = { relay: "", auth: "", addon: "" };
	for (const role of BUILD_TARGETS) {
		const file = role === "relay" ? paths.relay : paths.auth;
		const stat = await fileStat(file);
		if (stat === undefined) {
			addReason(role, `local artifact ${file} is missing`);
		} else {
			const expected = manifest.artifacts[role];
			if (expected.bytes !== undefined && expected.bytes !== stat.size) {
				addReason(role, `local artifact ${file} is ${stat.size} bytes, manifest says ${expected.bytes}`);
			} else {
				const actual = await sha256File(file);
				hashes[role] = actual;
				if (actual !== expected.sha256) {
					addReason(role, `local artifact ${file} sha256 ${shortSha(actual)} does not match manifest ${shortSha(expected.sha256)}`);
				}
			}
		}
		const mismatch = await inputMismatch(paths.repoRoot, manifest.artifacts[role].inputs ?? []);
		if (mismatch !== undefined) addReason(role, `build input for ${role}: ${mismatch}`);
	}
	const addonStat = await fileStat(paths.addon);
	if (addonStat === undefined) {
		addReason("addon", `local artifact ${paths.addon} is missing`);
	} else {
		const expected = manifest.artifacts.addon;
		if (expected.bytes !== undefined && expected.bytes !== addonStat.size) {
			addReason("addon", `local artifact ${paths.addon} is ${addonStat.size} bytes, manifest says ${expected.bytes}`);
		} else {
			const actual = await sha256File(paths.addon);
			hashes.addon = actual;
			if (actual !== expected.sha256) {
				addReason("addon", `local artifact ${paths.addon} sha256 ${shortSha(actual)} does not match manifest ${shortSha(expected.sha256)}`);
			}
		}
		if (stale.has("addon") === false) {
			const addonBytes = await fs.readFile(paths.addon);
			if (!addonMatchesVersion(addonBytes, input.expectedAddonVersion)) {
				addReason(
					"addon",
					`local native addon ${paths.addon} is ${identity(addonBytes, input.expectedAddonVersion)}; expected ${input.expectedAddonVersion}`,
				);
			}
		}
	}
	return {
		fresh: stale.size === 0,
		reasons,
		staleTargets: [...stale],
		manifest,
		hashes,
	};
}

/** Request handed to a local artifact builder. */
export interface LocalArtifactBuildRequest {
	paths: LocalArtifactPaths;
	/** Current `git rev-parse HEAD`; the manifest must record this value. */
	sourceSha: string;
	expectedAddonVersion: string;
	/** Targets that need rebuilding; the addon flag covers native staging. */
	targets: BuildTarget[];
	includeAddon: boolean;
	/** Why the existing artifacts were considered stale. */
	reasons: string[];
	env: Record<string, string | undefined>;
	signal?: AbortSignal;
	onOutput?: (line: string) => void;
}

export type LocalArtifactBuilder = (request: LocalArtifactBuildRequest) => Promise<void>;

export class ArtifactBuildError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ArtifactBuildError";
	}
}

export interface EnsureLocalArtifactsInput {
	paths: LocalArtifactPaths;
	expectedAddonVersion: string;
	env: Record<string, string | undefined>;
	builder: LocalArtifactBuilder;
	gitHead?: () => Promise<string>;
	signal?: AbortSignal;
	/** Receives builder output lines; failures always include a bounded tail. */
	onOutput?: (line: string) => void;
	onBuildStart?: (reasons: string[], sourceSha: string, targets: StaleTarget[]) => void;
	onBuildDone?: (manifest: BuildManifest, sourceSha: string, targets: StaleTarget[]) => void;
}

export interface EnsuredLocalArtifacts {
	manifest: BuildManifest;
	built: boolean;
	sourceSha: string;
	targets: StaleTarget[];
	/** Staleness reasons from before the build (empty for fresh artifacts). */
	reasons: string[];
}

/**
 * Verify the local artifacts and build only the stale targets.
 *
 * The builder must finish by writing `build/build.json`; after it returns the
 * same inspection runs again, so a builder that leaves stale artifacts behind
 * fails here instead of letting connect upload them.
 */
export async function ensureLocalArtifacts(input: EnsureLocalArtifactsInput): Promise<EnsuredLocalArtifacts> {
	const head = (await (input.gitHead ?? (() => defaultGitHead(input.paths.repoRoot, input.env)))()).trim();
	if (!GIT_SHA.test(head)) {
		throw new ArtifactBuildError(
			`cannot determine repository HEAD: git rev-parse HEAD returned ${JSON.stringify(head)}`,
		);
	}
	const before = await inspectLocalArtifacts({
		paths: input.paths,
		expectedAddonVersion: input.expectedAddonVersion,
	});
	if (before.fresh) {
		return { manifest: before.manifest!, built: false, sourceSha: head, targets: [], reasons: [] };
	}
	const targets = before.staleTargets.filter((target): target is BuildTarget => target === "relay" || target === "auth");
	const includeAddon = before.staleTargets.includes("addon");
	input.onBuildStart?.(before.reasons, head, before.staleTargets);
	try {
		await input.builder({
			paths: input.paths,
			sourceSha: head,
			expectedAddonVersion: input.expectedAddonVersion,
			targets,
			includeAddon,
			reasons: before.reasons,
			env: input.env,
			...(input.signal === undefined ? {} : { signal: input.signal }),
			...(input.onOutput === undefined ? {} : { onOutput: input.onOutput }),
		});
	} catch (error) {
		if (input.signal?.aborted === true) throw new ArtifactBuildError("local build was cancelled", { cause: error });
		throw new ArtifactBuildError(`local build failed: ${error instanceof Error ? error.message : String(error)}`, {
			cause: error,
		});
	}
	const after = await inspectLocalArtifacts({
		paths: input.paths,
		expectedAddonVersion: input.expectedAddonVersion,
	});
	if (!after.fresh) {
		throw new ArtifactBuildError(
			`local build finished but the artifacts are still stale: ${after.reasons.join("; ")}`,
		);
	}
	input.onBuildDone?.(after.manifest!, head, before.staleTargets);
	return {
		manifest: after.manifest!,
		built: true,
		sourceSha: head,
		targets: before.staleTargets,
		reasons: before.reasons,
	};
}

/** Run `git rev-parse HEAD` for the repository containing the artifacts. */
export async function defaultGitHead(repoRoot: string, env: Record<string, string | undefined>): Promise<string> {
	const git = env.OMP_GIT_PATH?.trim() || "git";
	const result = await runCapture([git, "rev-parse", "HEAD"], repoRoot, env);
	if (result.exitCode !== 0 || result.stdout.trim().length === 0) {
		const detail = (result.stderr.trim() || result.stdout.trim() || `exit ${result.exitCode}`).slice(0, 400);
		throw new ArtifactBuildError(
			`git rev-parse HEAD failed in ${repoRoot}: ${detail}; run connect from a git checkout`,
		);
	}
	return result.stdout.trim();
}

interface CaptureResult {
	exitCode: number;
	stdout: string;
	stderr: string;
}

async function runCapture(cmd: string[], cwd: string, env: Record<string, string | undefined>): Promise<CaptureResult> {
	const proc = Bun.spawn({
		cmd,
		cwd,
		env: mergedEnv(env),
		stdout: "pipe",
		stderr: "pipe",
	});
	const [stdout, stderr, exitCode] = await Promise.all([
		new Response(proc.stdout as ReadableStream<Uint8Array>).text(),
		new Response(proc.stderr as ReadableStream<Uint8Array>).text(),
		proc.exited,
	]);
	return { exitCode, stdout, stderr };
}

function mergedEnv(env: Record<string, string | undefined>): Record<string, string> {
	const merged: Record<string, string> = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (value !== undefined) merged[key] = value;
	}
	for (const [key, value] of Object.entries(env)) {
		if (value !== undefined) merged[key] = value;
	}
	return merged;
}

/** Locate Bun for the nested `bun run build:*` invocations. */
export function resolveBunExecutable(env: Record<string, string | undefined>): string | undefined {
	const explicit = env.OMP_BUN_PATH?.trim() || env.BUN_PATH?.trim();
	if (explicit !== undefined) return explicit;
	const candidates: string[] = [];
	if (path.basename(process.execPath).startsWith("bun")) candidates.push(process.execPath);
	if (typeof Bun.which === "function") {
		const found = Bun.which("bun", { PATH: env.PATH ?? process.env.PATH ?? "" });
		if (found !== null && found !== undefined) candidates.push(found);
	}
	const home = env.HOME ?? process.env.HOME;
	if (home !== undefined && home.length > 0) candidates.push(path.join(home, ".bun", "bin", "bun"));
	return candidates[0];
}

async function drain(
	stream: ReadableStream<Uint8Array>,
	onLine: ((line: string) => void) | undefined,
): Promise<string> {
	const reader = stream.getReader();
	const decoder = new TextDecoder();
	let text = "";
	let pending = "";
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		const chunk = decoder.decode(value, { stream: true });
		text += chunk;
		if (onLine === undefined) continue;
		pending += chunk;
		for (;;) {
			const newline = pending.indexOf("\n");
			if (newline === -1) break;
			const line = pending.slice(0, newline).replace(/\r$/, "");
			pending = pending.slice(newline + 1);
			if (line.trim().length > 0) onLine(line);
		}
	}
	return text;
}

/**
 * Default builder: `bun run build:local --targets <stale> [--no-addon]` in
 * packages/remote-models. It rebuilds only the requested targets and rewrites
 * build/build.json; nothing is built remotely.
 */
export async function defaultLocalArtifactBuilder(request: LocalArtifactBuildRequest): Promise<void> {
	if (request.signal?.aborted === true) throw new ArtifactBuildError("local build was cancelled");
	const bun = resolveBunExecutable(request.env);
	if (bun === undefined) {
		throw new ArtifactBuildError(
			"cannot find the bun executable for the local artifact build; put bun on PATH or set OMP_BUN_PATH",
		);
	}
	const configuredTimeout = Number(request.env.OMP_BUILD_TIMEOUT_MS ?? DEFAULT_BUILD_TIMEOUT_MS);
	const timeoutMs =
		Number.isFinite(configuredTimeout) && configuredTimeout > 0 ? configuredTimeout : DEFAULT_BUILD_TIMEOUT_MS;
	const env = mergedEnv(request.env);
	env.PATH = [path.dirname(bun), env.PATH ?? ""].filter(part => part.length > 0).join(path.delimiter);

	const controller = new AbortController();
	const forwardAbort = (): void => controller.abort(request.signal?.reason);
	request.signal?.addEventListener("abort", forwardAbort, { once: true });
	const state = { timedOut: false };
	const timer = setTimeout(() => {
		state.timedOut = true;
		controller.abort(new Error(`local build timed out after ${Math.round(timeoutMs / 60_000)} minutes`));
	}, timeoutMs);
	try {
		let proc;
		const args = [bun, "run", "build:local", "--targets", request.targets.join(",")];
		if (!request.includeAddon) args.push("--no-addon");
		try {
			proc = Bun.spawn({
				cmd: args,
				cwd: request.paths.packageDir,
				env,
				stdout: "pipe",
				stderr: "pipe",
				signal: controller.signal,
			});
		} catch (error) {
			throw new ArtifactBuildError(
				`cannot start the local artifact build: ${error instanceof Error ? error.message : String(error)}`,
				{ cause: error },
			);
		}
		const [stdout, stderr, exitCode] = await Promise.all([
			drain(proc.stdout as ReadableStream<Uint8Array>, request.onOutput),
			drain(proc.stderr as ReadableStream<Uint8Array>, request.onOutput),
			proc.exited,
		]);
		if (request.signal !== undefined && request.signal.aborted) {
			throw new ArtifactBuildError("local build was cancelled");
		}
		if (state.timedOut) {
			throw new ArtifactBuildError(`local build timed out after ${Math.round(timeoutMs / 60_000)} minutes`);
		}
		if (exitCode !== 0) {
			const output = `${stdout}\n${stderr}`.trim();
			const tail = output.length > BUILD_OUTPUT_TAIL ? output.slice(-BUILD_OUTPUT_TAIL) : output;
			throw new ArtifactBuildError(`local build failed (exit ${exitCode})${tail.length === 0 ? "" : `: ${tail}`}`);
		}
	} finally {
		clearTimeout(timer);
		request.signal?.removeEventListener("abort", forwardAbort);
	}
}
