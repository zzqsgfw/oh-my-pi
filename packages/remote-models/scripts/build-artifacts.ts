#!/usr/bin/env bun
/**
 * Canonical local build for the two relay binaries plus the pi_natives addon.
 *
 *   bun run build:local                         # relay + auth + native
 *   bun run build:local --targets relay         # rebuild only relay
 *   bun run build:local --targets auth --no-addon
 *   bun run build:local --force-native
 *
 * Every connect-uploaded artifact lives under `packages/remote-models/build/`.
 * `build.json` records each target's build inputs (repo-relative file sha256s)
 * from the Bun metafile, so `connect` can detect a modified source file and
 * rebuild only the affected target. The native addon is cached under
 * `build/native/` by its own source fingerprint.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";

export const BUILD_MANIFEST_SCHEMA = 2;
export const BUILD_MANIFEST_FILENAME = "build.json";
export const NATIVE_BUILD_MANIFEST_FILENAME = "native-build.json";
export const NATIVE_BUILD_SCHEMA = 1;
export const NATIVE_VERSION_STAMP_MAGIC = "PI_NATIVES_VERSION_STAMP:";
/** Connect compiles both binaries for bun-linux-x64, so the addon is linux-x64. */
export const REMOTE_ADDON_FILENAME = "pi_natives.linux-x64.node";
export const REMOTE_TARGET = "linux-x64";
/** All uploadable artifacts live below this directory. */
export const BUILD_DIR_NAME = "build";
export const BUILD_TARGETS = ["relay", "auth"] as const;
export type BuildTarget = (typeof BUILD_TARGETS)[number];
const NATIVE_DIR_NAME = "native";
/** Native sources whose tracked/untracked changes invalidate the addon cache. */
const NATIVE_SOURCE_PATHS = [
	"crates",
	"packages/natives/scripts",
	"packages/natives/package.json",
	"packages/natives/native/version-sentinel.js",
	"scripts/bazel-natives.ts",
	"scripts/stamp-native-version.ts",
	"Cargo.toml",
	"Cargo.lock",
	"rust-toolchain.toml",
	".cargo/config.toml",
	"bazel",
	"BUILD.bazel",
	".bazelrc",
];

const SCRIPT_DIR = import.meta.dir;
const PACKAGE_DIR = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(PACKAGE_DIR, "../..");
const BUILD_DIR = path.join(PACKAGE_DIR, BUILD_DIR_NAME);
const NATIVES_PACKAGE_JSON = path.join(REPO_ROOT, "packages/natives/package.json");

/** One source file that participated in a target's Bun build. */
export interface BuildInputFile {
	/** Repo-relative POSIX path. */
	path: string;
	sha256: string;
}

export interface BuildManifestArtifact {
	file: string;
	sha256: string;
	bytes: number;
	/** relay/auth only: the Bun build's source inputs. */
	inputs?: BuildInputFile[];
}

export interface BuildManifest {
	schema: typeof BUILD_MANIFEST_SCHEMA;
	sourceSha: string;
	sourceDirty: boolean;
	addonVersion: string;
	addonFile: string;
	artifacts: {
		relay: BuildManifestArtifact;
		auth: BuildManifestArtifact;
		addon: BuildManifestArtifact;
	};
	builtAt: string;
	build: {
		bun: string;
		platform: string;
		arch: string;
		target: string;
	};
}

/** Provenance for the native addon cache under `build/native/`. */
export interface NativeBuildManifest {
	schema: typeof NATIVE_BUILD_SCHEMA;
	sourceSha: string;
	/** Fingerprint of the native source paths, independent of unrelated commits. */
	sourceKey: string;
	sourceDirty: boolean;
	addonVersion: string;
	addonFile: string;
	sha256: string;
	bytes: number;
	builtAt: string;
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

export function addonMatchesVersion(bytes: Uint8Array, version: string): boolean {
	return addonStamps(bytes).includes(version) || hasLegacySentinel(bytes, version);
}

export async function readNativesVersion(): Promise<string> {
	const pkg = (await Bun.file(NATIVES_PACKAGE_JSON).json()) as { name?: unknown; version?: unknown };
	if (pkg.name !== "@oh-my-pi/pi-natives") {
		throw new Error(`${NATIVES_PACKAGE_JSON} is not @oh-my-pi/pi-natives`);
	}
	if (typeof pkg.version !== "string" || pkg.version.trim().length === 0) {
		throw new Error(`${NATIVES_PACKAGE_JSON} has no version`);
	}
	return pkg.version;
}

interface RunResult {
	exitCode: number;
	stdout: string;
	stderr: string;
}

async function runCapture(cmd: string[], cwd: string): Promise<RunResult> {
	const proc = Bun.spawn({ cmd, cwd, env: process.env, stdout: "pipe", stderr: "pipe" });
	const [stdout, stderr, exitCode] = await Promise.all([
		new Response(proc.stdout as ReadableStream<Uint8Array>).text(),
		new Response(proc.stderr as ReadableStream<Uint8Array>).text(),
		proc.exited,
	]);
	return { exitCode, stdout, stderr };
}

/** The rustup shims select the repo-pinned nightly declared in rust-toolchain.toml. */
function prependRustToolchainPath(): void {
	const home = process.env.HOME?.trim() || os.homedir();
	const cargoHome = process.env.CARGO_HOME?.trim() || path.join(home, ".cargo");
	const cargoBin = path.join(cargoHome, "bin");
	const current = process.env.PATH ?? "";
	const parts = current.split(path.delimiter).filter(part => part !== cargoBin);
	process.env.PATH = [cargoBin, ...parts].join(path.delimiter);
}

async function runInherit(cmd: string[], cwd: string, label: string): Promise<void> {
	console.log(`[build-artifacts] ${label}: ${cmd.join(" ")}`);
	const proc = Bun.spawn({ cmd, cwd, env: process.env, stdout: "inherit", stderr: "inherit" });
	const exitCode = await proc.exited;
	if (exitCode !== 0) {
		throw new Error(`${label} failed (exit ${exitCode})`);
	}
}

/** `git rev-parse HEAD` plus tracked-file dirtiness for the manifest metadata. */
export async function resolveSourceIdentity(repoRoot: string = REPO_ROOT): Promise<{
	sourceSha: string;
	sourceDirty: boolean;
}> {
	const head = await runCapture(["git", "rev-parse", "HEAD"], repoRoot);
	const sourceSha = head.stdout.trim();
	if (head.exitCode !== 0 || !/^[0-9a-f]{7,64}$/i.test(sourceSha)) {
		const detail = (head.stderr.trim() || head.stdout.trim() || `exit ${head.exitCode}`).slice(0, 400);
		throw new Error(
			`cannot determine the source git SHA in ${repoRoot}: ${detail}; run build:local from a git checkout`,
		);
	}
	const status = await runCapture(["git", "status", "--porcelain", "--untracked-files=no"], repoRoot);
	return {
		sourceSha: sourceSha.toLowerCase(),
		sourceDirty: status.exitCode === 0 && status.stdout.trim().length > 0,
	};
}

/** Native build inputs changed (tracked or untracked), so the addon cache must be rebuilt. */
export async function nativeSourcesDirty(repoRoot: string = REPO_ROOT): Promise<boolean> {
	const status = await runCapture(
		["git", "status", "--porcelain", "--untracked-files=normal", "--", ...NATIVE_SOURCE_PATHS],
		repoRoot,
	);
	return status.exitCode !== 0 || status.stdout.trim().length > 0;
}

/** Cache key for the native inputs only, so unrelated commits do not rebuild the addon. */
export async function resolveNativeSourceKey(repoRoot: string = REPO_ROOT): Promise<string> {
	const parts: string[] = [];
	for (const sourcePath of NATIVE_SOURCE_PATHS) {
		const result = await runCapture(["git", "rev-parse", `HEAD:${sourcePath}`], repoRoot);
		if (result.exitCode !== 0) {
			const detail = result.stderr.trim() || result.stdout.trim() || `exit ${result.exitCode}`;
			throw new Error(`cannot resolve native source ${sourcePath} in ${repoRoot}: ${detail}`);
		}
		parts.push(`${sourcePath}=${result.stdout.trim()}`);
	}
	return createHash("sha256").update(parts.join("\n")).digest("hex");
}

async function fileStat(file: string): Promise<{ size: number } | undefined> {
	try {
		const stat = await fs.stat(file);
		return stat.isFile() ? { size: stat.size } : undefined;
	} catch {
		return undefined;
	}
}

function parseNativeBuildManifest(text: string): NativeBuildManifest | undefined {
	try {
		const raw = JSON.parse(text) as Record<string, unknown>;
		if (raw.schema !== NATIVE_BUILD_SCHEMA) return undefined;
		if (typeof raw.sourceSha !== "string" || !/^[0-9a-f]{7,64}$/i.test(raw.sourceSha)) return undefined;
		// Older manifests recorded only the repo HEAD; keep that cache valid once.
		const sourceKey = typeof raw.sourceKey === "string" && raw.sourceKey.length > 0 ? raw.sourceKey : undefined;
		if (sourceKey === undefined) {
			if (typeof raw.sourceSha !== "string" || !/^[0-9a-f]{7,64}$/i.test(raw.sourceSha)) return undefined;
		}
		if (typeof raw.addonVersion !== "string" || raw.addonVersion.length === 0) return undefined;
		if (typeof raw.addonFile !== "string" || raw.addonFile.length === 0) return undefined;
		if (typeof raw.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(raw.sha256)) return undefined;
		if (typeof raw.bytes !== "number" || !Number.isFinite(raw.bytes) || raw.bytes < 0) return undefined;
		if (typeof raw.builtAt !== "string" || raw.builtAt.length === 0) return undefined;
		return {
			schema: NATIVE_BUILD_SCHEMA,
			sourceSha: raw.sourceSha.toLowerCase(),
			sourceKey: sourceKey ?? raw.sourceSha.toLowerCase(),
			sourceDirty: raw.sourceDirty === true,
			addonVersion: raw.addonVersion,
			addonFile: raw.addonFile,
			sha256: raw.sha256.toLowerCase(),
			bytes: raw.bytes,
			builtAt: raw.builtAt,
		};
	} catch {
		return undefined;
	}
}

export function parseNativeBuildManifestText(text: string): NativeBuildManifest | undefined {
	return parseNativeBuildManifest(text);
}

async function writeNativeBuildManifest(nativeDir: string, manifest: NativeBuildManifest): Promise<void> {
	await fs.mkdir(nativeDir, { recursive: true });
	const target = path.join(nativeDir, NATIVE_BUILD_MANIFEST_FILENAME);
	const temp = path.join(nativeDir, `.${NATIVE_BUILD_MANIFEST_FILENAME}.${process.pid}.tmp`);
	await fs.writeFile(temp, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
	await fs.rename(temp, target);
}

/**
 * Resolve the linux-x64 addon from the build directory. The cache is valid
 * only when `build/native/native-build.json` matches the current native-source
 * fingerprint, addon version and addon hash; on any miss the addon is rebuilt
 * from this checkout into `build/native/`.
 */
export async function ensureNativeAddon(input: {
	repoRoot?: string;
	buildDir?: string;
	addonVersion: string;
	sourceSha: string;
	/** Native-only source fingerprint; defaults to sourceSha for direct callers/tests. */
	sourceKey?: string;
	sourceDirty?: boolean;
	force?: boolean;
	build?: (cmd: string[], cwd: string, label: string) => Promise<void>;
}): Promise<{ path: string; built: boolean }> {
	const repoRoot = input.repoRoot ?? REPO_ROOT;
	const buildDir = input.buildDir ?? path.join(repoRoot, "packages/remote-models", BUILD_DIR_NAME);
	const nativeDir = path.join(buildDir, NATIVE_DIR_NAME);
	const addonPath = path.join(nativeDir, REMOTE_ADDON_FILENAME);
	const manifestPath = path.join(nativeDir, NATIVE_BUILD_MANIFEST_FILENAME);
	const build = input.build ?? runInherit;
	const sourceKey = input.sourceKey ?? input.sourceSha;
	const reasons: string[] = [];

	if (!input.force && input.sourceDirty !== true) {
		try {
			const manifest = parseNativeBuildManifest(await fs.readFile(manifestPath, "utf8"));
			if (manifest === undefined) {
				reasons.push(`${manifestPath} is missing or invalid`);
			} else {
				if (manifest.sourceKey !== sourceKey) {
					reasons.push(`native source key ${manifest.sourceKey.slice(0, 12)} != ${sourceKey.slice(0, 12)}`);
				}
				if (manifest.sourceDirty) reasons.push("native manifest was built from a dirty tree");
				if (manifest.addonVersion !== input.addonVersion) {
					reasons.push(`native manifest version ${manifest.addonVersion} != ${input.addonVersion}`);
				}
				if (manifest.addonFile !== REMOTE_ADDON_FILENAME) {
					reasons.push(`native manifest addon ${manifest.addonFile} != ${REMOTE_ADDON_FILENAME}`);
				}
			}
		} catch {
			reasons.push(`${manifestPath} is missing`);
		}
		if (reasons.length === 0) {
			const stat = await fileStat(addonPath);
			if (stat === undefined) {
				reasons.push(`${addonPath} is missing`);
			} else {
				const bytes = await fs.readFile(addonPath);
				const manifest = parseNativeBuildManifest(await fs.readFile(manifestPath, "utf8"))!;
				if (stat.size !== manifest.bytes) reasons.push(`${addonPath} size changed`);
				if ((await sha256File(addonPath)) !== manifest.sha256) reasons.push(`${addonPath} sha256 changed`);
				else if (!addonMatchesVersion(bytes, input.addonVersion)) {
					reasons.push(`${addonPath} is not stamped for ${input.addonVersion}`);
				}
			}
		}
		if (reasons.length === 0) {
			console.log(
				`[build-artifacts] native: reusing build/native/${REMOTE_ADDON_FILENAME} ` +
					`(source ${input.sourceSha.slice(0, 12)}, stamp ${input.addonVersion})`,
			);
			return { path: addonPath, built: false };
		}
	} else if (input.force) {
		reasons.push("--force-native");
	} else {
		reasons.push("native source tree is dirty");
	}

	console.log(
		`[build-artifacts] native: rebuilding from source into ` +
			`${path.relative(repoRoot, nativeDir)} (${reasons.join("; ")})`,
	);
	await fs.rm(nativeDir, { recursive: true, force: true });
	await fs.mkdir(nativeDir, { recursive: true });
	await build([process.execPath, "scripts/bazel-natives.ts", "host", "--dest", nativeDir], repoRoot, "build:native");
	const stat = await fileStat(addonPath);
	if (stat === undefined) {
		throw new Error(
			`build:native did not produce ${path.relative(repoRoot, addonPath)}; ` +
				`connect targets ${REMOTE_TARGET}, so the host addon must be linux-x64`,
		);
	}
	const bytes = await fs.readFile(addonPath);
	if (!addonMatchesVersion(bytes, input.addonVersion)) {
		const stamps = addonStamps(bytes);
		throw new Error(
			`build:native produced ${path.relative(repoRoot, addonPath)} ` +
				`${stamps.length === 0 ? "without a version stamp" : `stamped for ${stamps.join(", ")}`}; ` +
				`expected ${input.addonVersion}. Connect requires a matching addon.`,
		);
	}
	const manifest: NativeBuildManifest = {
		schema: NATIVE_BUILD_SCHEMA,
		sourceSha: input.sourceSha,
		sourceKey,
		sourceDirty: input.sourceDirty === true,
		addonVersion: input.addonVersion,
		addonFile: REMOTE_ADDON_FILENAME,
		sha256: await sha256File(addonPath),
		bytes: stat.size,
		builtAt: new Date().toISOString(),
	};
	await writeNativeBuildManifest(nativeDir, manifest);
	return { path: addonPath, built: true };
}

/**
 * Keep the upstream workspace addon usable without keeping a second copy of
 * the bytes: point `packages/natives/native/pi_natives...node` at the
 * canonical build/native artifact. A later upstream build replaces the link;
 * the next build:local restores it.
 */
async function linkWorkspaceAddon(repoRoot: string, canonical: string): Promise<void> {
	const sourceDir = path.join(repoRoot, "packages", "natives", "native");
	const source = path.join(sourceDir, REMOTE_ADDON_FILENAME);
	const relativeTarget = path.relative(sourceDir, canonical);
	try {
		await fs.mkdir(sourceDir, { recursive: true });
		const existing = await fs.lstat(source).catch(() => undefined);
		if (existing?.isSymbolicLink() && (await fs.readlink(source)) === relativeTarget) return;
		await fs.rm(source, { force: true });
		await fs.symlink(relativeTarget, source);
		console.log(`[build-artifacts] local runtime addon -> ${path.relative(repoRoot, canonical)}`);
	} catch (error) {
		console.warn(
			`[build-artifacts] cannot link the local runtime addon (${error instanceof Error ? error.message : String(error)}); ` +
				"connect still uploads only build/",
		);
	}
}

/** Copy the built addon next to the binaries; connect uploads this copy. */
export async function stageAddon(buildDir: string, source: string, addonFile = REMOTE_ADDON_FILENAME): Promise<string> {
	await fs.mkdir(buildDir, { recursive: true });
	const destination = path.join(buildDir, addonFile);
	const temp = `${destination}.tmp.${process.pid}`;
	await fs.copyFile(source, temp);
	await fs.chmod(temp, 0o644);
	await fs.rename(temp, destination);
	return destination;
}

/** Parse a Bun metafile and turn its repo-local source inputs into hashes. */
export async function collectBuildInputs(input: {
	metafile: string;
	repoRoot?: string;
	packageDir?: string;
	target: BuildTarget;
}): Promise<BuildInputFile[]> {
	const repoRoot = input.repoRoot ?? REPO_ROOT;
	const packageDir = input.packageDir ?? PACKAGE_DIR;
	let metafile: { inputs?: Record<string, unknown> };
	try {
		metafile = (await Bun.file(input.metafile).json()) as { inputs?: Record<string, unknown> };
	} catch (error) {
		throw new Error(`cannot read Bun metafile ${input.metafile}: ${error instanceof Error ? error.message : String(error)}`);
	}
	const candidates = new Set<string>();
	const addCandidate = (absolute: string): void => {
		const relative = path.relative(repoRoot, absolute);
		if (relative.length === 0 || path.isAbsolute(relative) || relative.startsWith("..")) return;
		const parts = relative.split(path.sep);
		if (parts.includes("node_modules")) return;
		if (relative.startsWith(`packages/remote-models/${BUILD_DIR_NAME}/`)) return;
		candidates.add(parts.join("/"));
	};
	for (const key of Object.keys(metafile.inputs ?? {})) {
		addCandidate(path.isAbsolute(key) ? key : path.resolve(packageDir, key));
	}
	const extras = [
		"package.json",
		"bun.lock",
		"packages/remote-models/package.json",
		"packages/remote-models/scripts/build-artifacts.ts",
		input.target === "relay"
			? "packages/remote-models/scripts/build-relay.ts"
			: "packages/remote-models/scripts/build-auth-lite.ts",
	];
	for (const extra of extras) addCandidate(path.join(repoRoot, extra));
	const inputs: BuildInputFile[] = [];
	for (const relative of [...candidates].sort()) {
		const absolute = path.join(repoRoot, ...relative.split("/"));
		const stat = await fileStat(absolute);
		if (stat === undefined) continue;
		inputs.push({ path: relative, sha256: await sha256File(absolute) });
	}
	if (inputs.length === 0) {
		throw new Error(`Bun metafile ${input.metafile} yielded no repo-local source inputs`);
	}
	return inputs;
}

export interface WriteBuildManifestInput {
	buildDir?: string;
	sourceSha: string;
	sourceDirty?: boolean;
	addonVersion?: string;
	addonFile?: string;
	inputs?: Partial<Record<BuildTarget, BuildInputFile[]>>;
	/** Injectable for tests; defaults to now. */
	builtAt?: string;
}

/**
 * Hash the three artifacts and atomically write `build/build.json`. Refuses to
 * write when the addon does not carry the expected version stamp, so a
 * manifest always describes a usable addon.
 */
export async function writeBuildManifest(input: WriteBuildManifestInput): Promise<BuildManifest> {
	const buildDir = input.buildDir ?? BUILD_DIR;
	const addonVersion = input.addonVersion ?? (await readNativesVersion());
	const addonFile = input.addonFile ?? REMOTE_ADDON_FILENAME;
	const addonPath = path.join(buildDir, addonFile);
	let addonBytes: Buffer;
	try {
		addonBytes = await fs.readFile(addonPath);
	} catch (error) {
		throw new Error(`cannot read staged addon ${addonPath}: ${(error as Error).message}`);
	}
	if (!addonMatchesVersion(addonBytes, addonVersion)) {
		const stamps = addonStamps(addonBytes);
		throw new Error(
			`staged addon ${addonPath} is ${
				stamps.length === 0 ? "unstamped" : `stamped for ${stamps.join(", ")}`
			}; expected ${addonVersion}. build.json was not written.`,
		);
	}
	const artifact = async (file: string, inputs?: BuildInputFile[]): Promise<BuildManifestArtifact> => {
		const absolute = path.join(buildDir, file);
		const stat = await fs.stat(absolute);
		if (!stat.isFile()) throw new Error(`${absolute} is not a regular file`);
		return {
			file,
			sha256: await sha256File(absolute),
			bytes: stat.size,
			...(inputs === undefined ? {} : { inputs }),
		};
	};
	const [relay, auth] = await Promise.all([
		artifact("omp-relay", input.inputs?.relay),
		artifact("omp-auth", input.inputs?.auth),
	]);
	const addon: BuildManifestArtifact = {
		file: addonFile,
		sha256: await sha256File(addonPath),
		bytes: addonBytes.byteLength,
	};
	const manifest: BuildManifest = {
		schema: BUILD_MANIFEST_SCHEMA,
		sourceSha: input.sourceSha.toLowerCase(),
		sourceDirty: input.sourceDirty === true,
		addonVersion,
		addonFile,
		artifacts: { relay, auth, addon },
		builtAt: input.builtAt ?? new Date().toISOString(),
		build: {
			bun: Bun.version,
			platform: process.platform,
			arch: process.arch,
			target: REMOTE_TARGET,
		},
	};
	await fs.mkdir(buildDir, { recursive: true });
	const temp = path.join(buildDir, `.${BUILD_MANIFEST_FILENAME}.${process.pid}.tmp`);
	await fs.writeFile(temp, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
	await fs.rename(temp, path.join(buildDir, BUILD_MANIFEST_FILENAME));
	return manifest;
}

interface ExistingManifest {
	artifacts?: Partial<Record<BuildTarget, { inputs?: BuildInputFile[] }>>;
}

async function readExistingManifest(buildDir: string): Promise<ExistingManifest | undefined> {
	try {
		const raw = (await Bun.file(path.join(buildDir, BUILD_MANIFEST_FILENAME)).json()) as Record<string, unknown>;
		if (raw.schema !== BUILD_MANIFEST_SCHEMA || typeof raw.artifacts !== "object" || raw.artifacts === null) {
			return undefined;
		}
		return raw as ExistingManifest;
	} catch {
		return undefined;
	}
}

export interface BuildLocalArtifactsOptions {
	forceNative?: boolean;
	repoRoot?: string;
	buildDir?: string;
	/** Defaults to both; connect passes only the stale targets. */
	targets?: BuildTarget[];
	/** Defaults to true; connect passes false when the addon is already fresh. */
	includeAddon?: boolean;
	/** Test seams. */
	addonVersion?: string;
	sourceSha?: string;
	sourceDirty?: boolean;
	nativeSourceDirty?: boolean;
	nativeSourceKey?: string;
	buildNative?: (cmd: string[], cwd: string, label: string) => Promise<void>;
	buildRelay?: (cmd: string[], cwd: string, label: string) => Promise<void>;
	buildAuth?: (cmd: string[], cwd: string, label: string) => Promise<void>;
}

/**
 * Build only the requested targets, preserve the others from the existing
 * manifest, ensure/stage the native addon when requested, then write the
 * complete manifest.
 */
export async function buildLocalArtifacts(options: BuildLocalArtifactsOptions = {}): Promise<BuildManifest> {
	prependRustToolchainPath();
	const repoRoot = options.repoRoot ?? REPO_ROOT;
	const packageDir = path.join(repoRoot, "packages/remote-models");
	const buildDir = options.buildDir ?? path.join(packageDir, BUILD_DIR_NAME);
	const buildRelay = options.buildRelay ?? runInherit;
	const buildAuth = options.buildAuth ?? runInherit;
	const addonVersion = options.addonVersion ?? (await readNativesVersion());
	const identity =
		options.sourceSha === undefined
			? await resolveSourceIdentity(repoRoot)
			: { sourceSha: options.sourceSha, sourceDirty: options.sourceDirty === true };
	const previous = await readExistingManifest(buildDir);
	const targets = new Set<BuildTarget>(options.targets ?? BUILD_TARGETS);
	let includeAddon = options.includeAddon !== false;

	if (!(await fileStat(path.join(buildDir, REMOTE_ADDON_FILENAME)))) includeAddon = true;
	for (const target of BUILD_TARGETS) {
		if (targets.has(target)) continue;
		const binary = path.join(buildDir, target === "relay" ? "omp-relay" : "omp-auth");
		if (!(await fileStat(binary)) || previous?.artifacts?.[target]?.inputs === undefined) targets.add(target);
	}

	const nativeDirty = includeAddon ? (options.nativeSourceDirty ?? (await nativeSourcesDirty(repoRoot))) : false;
	const nativeKey = includeAddon ? (options.nativeSourceKey ?? (await resolveNativeSourceKey(repoRoot))) : undefined;

	console.log(
		`[build-artifacts] source ${identity.sourceSha}${identity.sourceDirty ? " (dirty)" : ""}; ` +
			`targets ${[...targets].join(",") || "none"}; addon ${includeAddon ? "yes" : "cached"}`,
	);
	console.log(`[build-artifacts] addon @oh-my-pi/pi-natives ${addonVersion} (${REMOTE_TARGET})`);
	console.log(`[build-artifacts] build root ${path.relative(repoRoot, buildDir)}`);

	await fs.mkdir(buildDir, { recursive: true });
	const tasks: Promise<unknown>[] = [];
	if (targets.has("relay")) {
		tasks.push(buildRelay([process.execPath, "scripts/build-relay.ts", "--outdir", buildDir], packageDir, "build:relay"));
	}
	if (targets.has("auth")) {
		tasks.push(buildAuth([process.execPath, "scripts/build-auth-lite.ts", "--outdir", buildDir], packageDir, "build:auth"));
	}
	if (includeAddon) {
		tasks.push(
			ensureNativeAddon({
				repoRoot,
				buildDir,
				addonVersion,
				sourceSha: identity.sourceSha,
				sourceKey: nativeKey!,
				sourceDirty: nativeDirty,
				force: options.forceNative === true,
				...(options.buildNative === undefined ? {} : { build: options.buildNative }),
			}).then(async native => {
				await stageAddon(buildDir, native.path, REMOTE_ADDON_FILENAME);
				await linkWorkspaceAddon(repoRoot, native.path);
			}),
		);
	}
	await Promise.all(tasks);

	const inputs: Partial<Record<BuildTarget, BuildInputFile[]>> = {};
	for (const target of BUILD_TARGETS) {
		if (targets.has(target)) {
			inputs[target] = await collectBuildInputs({
				metafile: path.join(buildDir, target === "relay" ? "omp-relay.meta.json" : "omp-auth.meta.json"),
				repoRoot,
				packageDir,
				target,
			});
		} else {
			const prior = previous?.artifacts?.[target]?.inputs;
			if (prior === undefined) throw new Error(`cannot preserve ${target}: existing build manifest has no inputs`);
			inputs[target] = prior;
		}
	}

	const manifest = await writeBuildManifest({
		buildDir,
		sourceSha: identity.sourceSha,
		sourceDirty: identity.sourceDirty,
		addonVersion,
		addonFile: REMOTE_ADDON_FILENAME,
		inputs,
	});
	const relativeBuild = path.relative(repoRoot, buildDir);
	console.log(
		`[build-artifacts] wrote ${path.join(relativeBuild, BUILD_MANIFEST_FILENAME)}: ` +
			`omp-relay ${manifest.artifacts.relay.bytes} B, omp-auth ${manifest.artifacts.auth.bytes} B, ` +
			`${REMOTE_ADDON_FILENAME} ${manifest.artifacts.addon.bytes} B`,
	);
	return manifest;
}

if (import.meta.main) {
	const argv = process.argv.slice(2);
	const targetsIndex = argv.indexOf("--targets");
	let targets: BuildTarget[] | undefined;
	if (targetsIndex >= 0) {
		const raw = argv[targetsIndex + 1];
		if (raw === undefined) throw new Error("--targets requires relay,auth");
		const parsed = raw.split(",").map(value => value.trim()).filter(Boolean);
		for (const target of parsed) {
			if (target !== "relay" && target !== "auth") throw new Error(`unknown build target ${target}`);
		}
		targets = parsed as BuildTarget[];
	}
	const forceNative = argv.includes("--force-native") || process.env.OMP_REMOTE_FORCE_NATIVE === "1";
	const includeAddon = !argv.includes("--no-addon");
	try {
		await buildLocalArtifacts({ forceNative, targets, includeAddon });
	} catch (error) {
		console.error(`[build-artifacts] FAILED: ${error instanceof Error ? error.message : String(error)}`);
		process.exit(1);
	}
}
