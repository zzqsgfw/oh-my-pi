import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	BUILD_MANIFEST_FILENAME,
	BUILD_MANIFEST_SCHEMA,
	NATIVE_BUILD_MANIFEST_FILENAME,
	NATIVE_VERSION_STAMP_MAGIC,
	REMOTE_ADDON_FILENAME,
	addonMatchesVersion,
	addonStamps,
	buildLocalArtifacts,
	collectBuildInputs,
	ensureNativeAddon,
	readNativesVersion,
	stageAddon,
	writeBuildManifest,
} from "../scripts/build-artifacts";

const roots: string[] = [];

afterEach(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function tempRoot(prefix: string): string {
	const root = mkdtempSync(join(tmpdir(), prefix));
	roots.push(root);
	return root;
}

function writeFile(file: string, content: string, mode = 0o644): string {
	mkdirSync(join(file, ".."), { recursive: true });
	writeFileSync(file, content, { mode });
	return file;
}

function sha256(content: string | Buffer): string {
	return createHash("sha256").update(content).digest("hex");
}

function stampedAddon(version: string): string {
	return `fake-native-addon\0${NATIVE_VERSION_STAMP_MAGIC}${version}\0${"\0".repeat(16)}`;
}

async function input(path: string, content: string): Promise<{ path: string; sha256: string }> {
	return { path, sha256: sha256(content) };
}

describe("build-artifacts manifest", () => {
	test("addon version detection uses the post-link stamp slot", async () => {
		expect(await readNativesVersion()).toBe(
			(JSON.parse(readFileSync(join(import.meta.dir, "../../natives/package.json"), "utf8")) as { version: string })
				.version,
		);
		const bytes = Buffer.from(stampedAddon("19.5.1"));
		expect(addonStamps(bytes)).toEqual(["19.5.1"]);
		expect(addonMatchesVersion(bytes, "19.5.1")).toBe(true);
		// A different release must not satisfy the lookup, including a prefix.
		expect(addonMatchesVersion(bytes, "19.5")).toBe(false);
		expect(addonMatchesVersion(bytes, "19.5.10")).toBe(false);
		expect(addonMatchesVersion(Buffer.from("fake-native-addon"), "19.5.1")).toBe(false);
	});

	test("writeBuildManifest records SHA, addon version, hashes and per-target inputs", async () => {
		const buildDir = join(tempRoot("omp-build-manifest-"), "build");
		const relayText = "compiled-relay-bytes";
		const authText = "compiled-auth-bytes";
		const addonText = stampedAddon("19.5.1");
		writeFile(join(buildDir, "omp-relay"), relayText, 0o755);
		writeFile(join(buildDir, "omp-auth"), authText, 0o755);
		writeFile(join(buildDir, REMOTE_ADDON_FILENAME), addonText);
		const sourceSha = "0123456789abcdef0123456789abcdef01234567";
		const builtAt = "2026-12-12T00:00:00.000Z";
		const relayInputs = [await input("packages/remote-models/src/relay/cli.ts", "relay source")];
		const authInputs = [await input("packages/remote-models/src/auth/index.ts", "auth source")];

		const manifest = await writeBuildManifest({
			buildDir,
			sourceSha,
			sourceDirty: false,
			addonVersion: "19.5.1",
			inputs: { relay: relayInputs, auth: authInputs },
			builtAt,
		});

		expect(manifest.schema).toBe(BUILD_MANIFEST_SCHEMA);
		expect(manifest.sourceSha).toBe(sourceSha);
		expect(manifest.sourceDirty).toBe(false);
		expect(manifest.addonVersion).toBe("19.5.1");
		expect(manifest.addonFile).toBe(REMOTE_ADDON_FILENAME);
		expect(manifest.builtAt).toBe(builtAt);
		expect(manifest.artifacts.relay).toEqual({
			file: "omp-relay",
			sha256: sha256(relayText),
			bytes: Buffer.byteLength(relayText),
			inputs: relayInputs,
		});
		expect(manifest.artifacts.auth.sha256).toBe(sha256(authText));
		expect(manifest.artifacts.auth.inputs).toEqual(authInputs);
		expect(manifest.artifacts.addon.sha256).toBe(sha256(addonText));
		expect(manifest.artifacts.addon.bytes).toBe(Buffer.byteLength(addonText));
		expect(manifest.build.bun).toBe(Bun.version);
		expect(manifest.build.target).toBe("linux-x64");

		const written = JSON.parse(readFileSync(join(buildDir, BUILD_MANIFEST_FILENAME), "utf8")) as Record<
			string,
			unknown
		>;
		expect(written.schema).toBe(BUILD_MANIFEST_SCHEMA);
		expect((written.artifacts as { relay: { sha256: string } }).relay.sha256).toBe(sha256(relayText));
		expect(statSync(join(buildDir, BUILD_MANIFEST_FILENAME)).size).toBeGreaterThan(0);
	});

	test("writeBuildManifest refuses an addon without the expected stamp", async () => {
		const buildDir = join(tempRoot("omp-build-manifest-bad-"), "build");
		writeFile(join(buildDir, "omp-relay"), "relay");
		writeFile(join(buildDir, "omp-auth"), "auth");
		writeFile(join(buildDir, REMOTE_ADDON_FILENAME), stampedAddon("19.4.0"));

		await expect(
			writeBuildManifest({
				buildDir,
				sourceSha: "0123456789abcdef0123456789abcdef01234567",
				addonVersion: "19.5.1",
			}),
		).rejects.toThrow(/stamped for 19\.4\.0.*expected 19\.5\.1/);
		// The manifest is only written after every build (and the addon) succeeds.
		expect(existsSync(join(buildDir, BUILD_MANIFEST_FILENAME))).toBe(false);
	});

	test("collectBuildInputs hashes repo-local sources and skips node_modules", async () => {
		const root = tempRoot("omp-build-inputs-");
		const repoRoot = join(root, "repo");
		const packageDir = join(repoRoot, "packages/remote-models");
		const source = writeFile(join(packageDir, "src/relay/cli.ts"), "relay source");
		writeFile(join(packageDir, "node_modules/dep/index.js"), "dependency");
		const metafile = writeFile(
			join(packageDir, "build/omp-relay.meta.json"),
			JSON.stringify({ inputs: { "src/relay/cli.ts": {}, "node_modules/dep/index.js": {} } }),
		);
		const inputs = await collectBuildInputs({ metafile, repoRoot, packageDir, target: "relay" });
		expect(inputs).toContainEqual({ path: "packages/remote-models/src/relay/cli.ts", sha256: sha256(readFileSync(source)) });
		expect(inputs.some(entry => entry.path.includes("node_modules"))).toBe(false);
	});

	test("ensureNativeAddon only trusts the provenance manifest in the build dir", async () => {
		const repoRoot = tempRoot("omp-build-native-");
		const buildDir = join(repoRoot, "packages", "remote-models", "build");
		const nativeDir = join(buildDir, "native");
		const sourceSha = "0123456789abcdef0123456789abcdef01234567";
		let builds = 0;
		const build = async (): Promise<void> => {
			builds++;
			writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
		};

		const first = await ensureNativeAddon({ repoRoot, buildDir, addonVersion: "19.5.1", sourceSha, build });
		expect(first).toEqual({ path: join(nativeDir, REMOTE_ADDON_FILENAME), built: true });
		expect(builds).toBe(1);
		expect(existsSync(join(nativeDir, NATIVE_BUILD_MANIFEST_FILENAME))).toBe(true);

		const reused = await ensureNativeAddon({ repoRoot, buildDir, addonVersion: "19.5.1", sourceSha, build });
		expect(reused).toEqual({ path: join(nativeDir, REMOTE_ADDON_FILENAME), built: false });
		expect(builds).toBe(1);

		const rebuiltForSource = await ensureNativeAddon({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "89abcdef0123456789abcdef0123456789abcdef",
			build,
		});
		expect(rebuiltForSource).toEqual({ path: join(nativeDir, REMOTE_ADDON_FILENAME), built: true });
		expect(builds).toBe(2);
	});

	test("a matching addon outside the build dir is never accepted", async () => {
		const repoRoot = tempRoot("omp-build-native-source-");
		const sourceAddon = join(repoRoot, "packages", "natives", "native", REMOTE_ADDON_FILENAME);
		writeFile(sourceAddon, stampedAddon("19.5.1"));
		const buildDir = join(repoRoot, "packages", "remote-models", "build");
		const nativeDir = join(buildDir, "native");
		let builds = 0;
		const build = async (): Promise<void> => {
			builds++;
			writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
		};

		const result = await ensureNativeAddon({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "0123456789abcdef0123456789abcdef01234567",
			build,
		});
		expect(result.built).toBe(true);
		expect(builds).toBe(1);
		expect(result.path).toBe(join(nativeDir, REMOTE_ADDON_FILENAME));
		// The old source-tree copy is untouched and was not used as the result.
		expect(readFileSync(sourceAddon, "utf8")).toBe(stampedAddon("19.5.1"));
	});

	test("a dirty native source tree always rebuilds instead of reusing", async () => {
		const repoRoot = tempRoot("omp-build-native-dirty-");
		const buildDir = join(repoRoot, "packages", "remote-models", "build");
		const nativeDir = join(buildDir, "native");
		const sourceSha = "0123456789abcdef0123456789abcdef01234567";
		let builds = 0;
		const build = async (): Promise<void> => {
			builds++;
			writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
		};

		await ensureNativeAddon({ repoRoot, buildDir, addonVersion: "19.5.1", sourceSha, sourceDirty: true, build });
		await ensureNativeAddon({ repoRoot, buildDir, addonVersion: "19.5.1", sourceSha, sourceDirty: true, build });
		expect(builds).toBe(2);
	});

	test("a native cache survives unrelated HEAD changes", async () => {
		const repoRoot = tempRoot("omp-build-native-key-");
		const buildDir = join(repoRoot, "packages", "remote-models", "build");
		const nativeDir = join(buildDir, "native");
		const sourceKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
		let builds = 0;
		const build = async (): Promise<void> => {
			builds++;
			writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
		};

		await ensureNativeAddon({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "a".repeat(40),
			sourceKey,
			build,
		});
		const reused = await ensureNativeAddon({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "b".repeat(40),
			sourceKey,
			build,
		});
		expect(reused.built).toBe(false);
		expect(builds).toBe(1);
	});

	test("buildLocalArtifacts keeps every uploadable artifact under build/", async () => {
		const repoRoot = tempRoot("omp-build-local-");
		const packageDir = join(repoRoot, "packages/remote-models");
		const buildDir = join(packageDir, "build");
		const nativeDir = join(buildDir, "native");
		const sourceSha = "0123456789abcdef0123456789abcdef01234567";
		writeFile(join(packageDir, "src/relay/cli.ts"), "relay source v1");
		writeFile(join(packageDir, "src/auth/index.ts"), "auth source v1");
		const relayMeta = () => writeFile(
			join(buildDir, "omp-relay.meta.json"),
			JSON.stringify({ inputs: { "src/relay/cli.ts": {} } }),
		);
		const authMeta = () => writeFile(
			join(buildDir, "omp-auth.meta.json"),
			JSON.stringify({ inputs: { "src/auth/index.ts": {} } }),
		);

		const manifest = await buildLocalArtifacts({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha,
			sourceDirty: false,
			nativeSourceDirty: true,
			nativeSourceKey: "native-source-key",
			buildNative: async () => {
				writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
			},
			buildRelay: async () => {
				writeFile(join(buildDir, "omp-relay"), "relay", 0o755);
				relayMeta();
			},
			buildAuth: async () => {
				writeFile(join(buildDir, "omp-auth"), "auth", 0o755);
				authMeta();
			},
		});

		expect(manifest.sourceSha).toBe(sourceSha);
		expect(manifest.artifacts.relay.inputs).toEqual([
			{ path: "packages/remote-models/src/relay/cli.ts", sha256: sha256("relay source v1") },
		]);
		expect(manifest.artifacts.auth.inputs?.some(entry => entry.path.endsWith("src/auth/index.ts"))).toBe(true);
		expect(existsSync(join(buildDir, "omp-relay"))).toBe(true);
		expect(existsSync(join(buildDir, "omp-auth"))).toBe(true);
		expect(existsSync(join(buildDir, REMOTE_ADDON_FILENAME))).toBe(true);
		expect(existsSync(join(buildDir, BUILD_MANIFEST_FILENAME))).toBe(true);
		expect(existsSync(join(nativeDir, NATIVE_BUILD_MANIFEST_FILENAME))).toBe(true);
		const workspaceAddon = join(repoRoot, "packages", "natives", "native", REMOTE_ADDON_FILENAME);
		expect(lstatSync(workspaceAddon).isSymbolicLink()).toBe(true);
	});

	test("buildLocalArtifacts rebuilds only the requested target", async () => {
		const repoRoot = tempRoot("omp-build-selective-");
		const packageDir = join(repoRoot, "packages/remote-models");
		const buildDir = join(packageDir, "build");
		const nativeDir = join(buildDir, "native");
		writeFile(join(packageDir, "src/relay/cli.ts"), "relay source v1");
		writeFile(join(packageDir, "src/auth/index.ts"), "auth source v1");
		const writeMetas = (): void => {
			writeFile(join(buildDir, "omp-relay.meta.json"), JSON.stringify({ inputs: { "src/relay/cli.ts": {} } }));
			writeFile(join(buildDir, "omp-auth.meta.json"), JSON.stringify({ inputs: { "src/auth/index.ts": {} } }));
		};
		const full = await buildLocalArtifacts({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "a".repeat(40),
			sourceDirty: false,
			nativeSourceDirty: true,
			nativeSourceKey: "native-source-key",
			buildNative: async () => {
				writeFile(join(nativeDir, REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
			},
			buildRelay: async () => {
				writeFile(join(buildDir, "omp-relay"), "relay v1", 0o755);
				writeMetas();
			},
			buildAuth: async () => {
				writeFile(join(buildDir, "omp-auth"), "auth v1", 0o755);
				writeMetas();
			},
		});

		writeFile(join(packageDir, "src/relay/cli.ts"), "relay source v2");
		let authBuilds = 0;
		const selective = await buildLocalArtifacts({
			repoRoot,
			buildDir,
			addonVersion: "19.5.1",
			sourceSha: "b".repeat(40),
			sourceDirty: true,
			targets: ["relay"],
			includeAddon: false,
			buildNative: async () => {
				throw new Error("native must not rebuild");
			},
			buildRelay: async () => {
				writeFile(join(buildDir, "omp-relay"), "relay v2", 0o755);
				writeMetas();
			},
			buildAuth: async () => {
				authBuilds++;
			},
		});

		expect(authBuilds).toBe(0);
		expect(selective.artifacts.relay.sha256).toBe(sha256("relay v2"));
		expect(selective.artifacts.auth.sha256).toBe(full.artifacts.auth.sha256);
		expect(selective.artifacts.addon.sha256).toBe(full.artifacts.addon.sha256);
		expect(selective.artifacts.auth.inputs).toEqual(full.artifacts.auth.inputs);
		expect(selective.artifacts.relay.inputs?.find(entry => entry.path.endsWith("src/relay/cli.ts"))?.sha256).toBe(
			sha256("relay source v2"),
		);
	});

	test("stageAddon copies the matching addon into build", async () => {
		const root = tempRoot("omp-build-stage-");
		const source = writeFile(join(root, "native", REMOTE_ADDON_FILENAME), stampedAddon("19.5.1"));
		const buildDir = join(root, "build");
		const staged = await stageAddon(buildDir, source);
		expect(staged).toBe(join(buildDir, REMOTE_ADDON_FILENAME));
		expect(readFileSync(staged, "utf8")).toBe(readFileSync(source, "utf8"));
	});
});
