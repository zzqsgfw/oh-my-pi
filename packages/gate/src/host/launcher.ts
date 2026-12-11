/**
 * Gate container launcher.
 *
 * Responsibilities:
 * - bundle/validate the container entry with `bun build` before an image build;
 * - generate a minimal Docker build context (sources + `docker/Dockerfile.min`)
 *   and a content hash that doubles as the image tag;
 * - reuse a running container when image + content hash are unchanged, and
 *   recreate it otherwise;
 * - wait for `/healthz` before the caller execs OMP;
 * - compute the proxy environment every gated provider must inherit.
 *
 * Docker itself is behind `DockerRunner`; unit tests use a fake and never touch
 * a daemon, container, or real port.
 */

import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import type {
	ConfigStore,
	DockerBuildSpec,
	DockerRunSpec,
	DockerRunner,
	FetchLike,
	GateHealthResponse,
	GateLogger,
} from "../shared/interfaces";
import { DEFAULT_GATE_CONTAINER_NAME, resolveGatePaths } from "../shared/paths";
import type { GatePaths } from "../shared/paths";
import { SYSTEM_CLOCK } from "../shared/types";
import { isGateMode } from "../shared/types";
import type { Clock, GateConfig } from "../shared/types";
import { GateClientError, createHostClient } from "./client";
import { GateConfigError, atomicWriteFile, createFileConfigStore, hashGateConfig } from "./config";
import { createBunCommandRunner, createDockerRunner } from "./docker";
import type { LauncherCommandRunner } from "./docker";
import { parseDeadDockerProxyEndpoint, startDirectConnectProxy } from "./docker-proxy-fallback";
import { resolveGateAllowlistPath } from "./allowlist";
import type { DirectConnectProxy, LoopbackProxyEndpoint } from "./docker-proxy-fallback";

export const GATE_IMAGE_REPOSITORY = "omp-gate";
/** Base image; the publish tooling pins the digest through `--build-arg BUN_IMAGE`. */
export const DEFAULT_GATE_BUN_IMAGE = "oven/bun:1.4.4-slim";
/** Container-internal mount points; never the host source tree. */
export const GATE_CONTAINER_CONFIG_DIR = "/run/omp-gate/config";
export const GATE_CONTAINER_STATE_DIR = "/run/omp-gate/state";
export const GATE_CONTAINER_ALLOWLIST_DIR = "/run/omp-gate/allowlist";
export const GATE_MANAGED_LABEL = "omp.gate.managed";
export const GATE_CONTENT_HASH_LABEL = "omp.gate.content-hash";
export const GATE_CONTAINER_ENTRY = "packages/gate/src/container/main.ts";
export const DEFAULT_GATE_NO_PROXY = ["127.0.0.1", "localhost", "::1"] as const;

export type GateLauncherErrorCode =
	| "admin_token_invalid"
	| "build_failed"
	| "bundle_failed"
	| "container_entry_missing"
	| "container_failed"
	| "context_failed"
	| "health_timeout"
	| "invalid_args"
	| "invalid_config";

export class GateLauncherError extends Error {
	readonly code: GateLauncherErrorCode;

	constructor(code: GateLauncherErrorCode, message: string, options: { cause?: unknown } = {}) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "GateLauncherError";
		this.code = code;
	}
}

const SILENT_GATE_LOGGER: GateLogger = {
	debug() {},
	info() {},
	warn() {},
	error() {},
};

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isEnoent(error: unknown): boolean {
	return typeof error === "object" && error !== null && (error as NodeJS.ErrnoException).code === "ENOENT";
}

/* ------------------------------------------------------------------------- */
/* Content hash and build context                                             */
/* ------------------------------------------------------------------------- */

export interface GateContentHashOptions {
	/** Repository root that contains `packages/gate`. */
	repoRoot: string;
	dockerfilePath?: string;
	baseImage?: string;
}

export interface GateContentHashResult {
	hash: string;
	/** Files relative to `repoRoot`, POSIX separators, sorted. */
	files: string[];
	dockerfile: string;
	dockerfileHash: string;
	baseImage: string;
	entry: string;
	repoRoot: string;
}

async function listFiles(directory: string, root: string): Promise<string[]> {
	let entries: import("node:fs").Dirent[];
	try {
		entries = await fs.readdir(directory, { withFileTypes: true });
	} catch (error) {
		throw new GateLauncherError(
			"context_failed",
			`cannot read gate source directory ${directory}: ${errorMessage(error)}`,
			{
				cause: error,
			},
		);
	}
	const files: string[] = [];
	for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
		const absolute = path.join(directory, entry.name);
		if (entry.isDirectory()) {
			files.push(...(await listFiles(absolute, root)));
		} else if (entry.isFile()) {
			files.push(path.relative(root, absolute).split(path.sep).join("/"));
		}
	}
	return files;
}

async function collectContextFiles(repoRoot: string): Promise<string[]> {
	const packageJson = path.join(repoRoot, "packages", "gate", "package.json");
	try {
		await fs.access(packageJson);
	} catch (error) {
		throw new GateLauncherError("context_failed", `missing ${packageJson}`, { cause: error });
	}
	const files = ["packages/gate/package.json"];
	files.push(...(await listFiles(path.join(repoRoot, "packages", "gate", "src", "shared"), repoRoot)));
	files.push(...(await listFiles(path.join(repoRoot, "packages", "gate", "src", "container"), repoRoot)));
	return [...new Set(files)].sort();
}

function hashBuffer(buffer: Buffer): string {
	return createHash("sha256").update(buffer).digest("hex");
}

/**
 * Deterministic hash of the container sources + Dockerfile + base image. A
 * change in any of them produces a new image tag; nothing else does.
 */
export async function computeGateContentHash(options: GateContentHashOptions): Promise<GateContentHashResult> {
	const repoRoot = path.resolve(options.repoRoot);
	const baseImage = options.baseImage ?? DEFAULT_GATE_BUN_IMAGE;
	const dockerfile = path.resolve(repoRoot, options.dockerfilePath ?? "packages/gate/docker/Dockerfile.min");
	const entry = path.join(repoRoot, GATE_CONTAINER_ENTRY);
	try {
		await fs.access(entry);
	} catch (error) {
		throw new GateLauncherError("container_entry_missing", `gate container entry not found at ${entry}`, {
			cause: error,
		});
	}

	const files = await collectContextFiles(repoRoot);
	const hasher = createHash("sha256");
	for (const relative of files) {
		const content = await fs.readFile(path.join(repoRoot, relative));
		hasher.update(`file\0${relative}\0${hashBuffer(content)}\n`);
	}
	let dockerfileContent: Buffer;
	try {
		dockerfileContent = await fs.readFile(dockerfile);
	} catch (error) {
		throw new GateLauncherError("context_failed", `cannot read ${dockerfile}: ${errorMessage(error)}`, {
			cause: error,
		});
	}
	hasher.update(`dockerfile\0${hashBuffer(dockerfileContent)}\n`);
	hasher.update(`base-image\0${baseImage}\0`);
	return {
		hash: hasher.digest("hex"),
		files,
		dockerfile,
		dockerfileHash: hashBuffer(dockerfileContent),
		baseImage,
		entry,
		repoRoot,
	};
}

export interface GateBuildContext {
	dir: string;
	dockerfile: string;
	/** Source files copied into the context, relative to the context root. */
	files: string[];
	contentHash: string;
	entry: string;
	cleanup(): Promise<void>;
}

export interface CreateGateBuildContextOptions extends GateContentHashOptions {
	/** Reuse an existing directory instead of a fresh temp dir. */
	outputDir?: string;
}

/**
 * Materialize the context the Dockerfile expects: `packages/gate` sources +
 * `package.json` at the context root, with `Dockerfile.min` copied to
 * `<context>/Dockerfile`. No host source tree is ever mounted into a container.
 */
export async function createGateBuildContext(options: CreateGateBuildContextOptions): Promise<GateBuildContext> {
	const computed = await computeGateContentHash(options);
	const dir = options.outputDir
		? path.resolve(options.outputDir)
		: await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-context-"));
	const dockerfile = path.join(dir, "Dockerfile");
	const entry = path.join(dir, ...GATE_CONTAINER_ENTRY.split("/"));
	try {
		await fs.mkdir(dir, { recursive: true, mode: 0o700 });
		for (const relative of computed.files) {
			const target = path.join(dir, ...relative.split("/"));
			await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
			await fs.copyFile(path.join(computed.repoRoot, ...relative.split("/")), target);
		}
		await fs.copyFile(computed.dockerfile, dockerfile);
	} catch (error) {
		await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
		throw new GateLauncherError("context_failed", `failed to create gate build context: ${errorMessage(error)}`, {
			cause: error,
		});
	}
	return {
		dir,
		dockerfile,
		files: computed.files,
		contentHash: computed.hash,
		entry,
		cleanup: async () => {
			await fs.rm(dir, { recursive: true, force: true });
		},
	};
}

/* ------------------------------------------------------------------------- */
/* Bundling and image build                                                   */
/* ------------------------------------------------------------------------- */

export interface BundleGateEntryOptions {
	/** Directory containing `packages/gate` (repo root or generated context). */
	root: string;
	entry?: string;
	outfile: string;
	bunPath?: string;
	minify?: boolean;
	commandRunner?: LauncherCommandRunner;
	env?: Record<string, string | undefined>;
}

function defaultBunPath(): string {
	return /(^|[\\/])bun(\.exe)?$/.test(process.execPath) ? process.execPath : "bun";
}

/** Run `bun build` for the container entry; throws GateLauncherError on failure. */
export async function bundleGateEntry(options: BundleGateEntryOptions): Promise<{ outfile: string; argv: string[] }> {
	const root = path.resolve(options.root);
	const entry = options.entry ? path.resolve(options.entry) : path.join(root, ...GATE_CONTAINER_ENTRY.split("/"));
	try {
		await fs.access(entry);
	} catch (error) {
		throw new GateLauncherError("bundle_failed", `container entry not found: ${entry}`, { cause: error });
	}
	const outfile = path.resolve(options.outfile);
	const argv = [options.bunPath ?? defaultBunPath(), "build", entry, "--target", "bun"];
	if (options.minify !== false) {
		argv.push("--minify");
	}
	argv.push("--outfile", outfile);
	await fs.mkdir(path.dirname(outfile), { recursive: true, mode: 0o700 });
	const runner = options.commandRunner ?? createBunCommandRunner();
	let result;
	try {
		result = await runner.run(argv, { cwd: root, env: options.env });
	} catch (error) {
		throw new GateLauncherError("bundle_failed", `bun build failed: ${errorMessage(error)}`, { cause: error });
	}
	if (result.exitCode !== 0) {
		const detail = (result.stderr.trim() || result.stdout.trim() || "no output").slice(0, 4_000);
		throw new GateLauncherError("bundle_failed", `bun build failed (exit ${result.exitCode}): ${detail}`);
	}
	return { outfile, argv };
}

export interface EnsureGateImageOptions {
	runner: DockerRunner;
	repoRoot: string;
	dockerfilePath?: string;
	baseImage?: string;
	imageRepository?: string;
	/** Validate the container entry with `bun build` before building the image. */
	preflightBundle?: boolean;
	bunPath?: string;
	commandRunner?: LauncherCommandRunner;
	logger?: GateLogger;
	/** Keep the generated build context on disk (debugging). */
	keepBuildContext?: boolean;
}

export interface GateImageResult {
	image: string;
	contentHash: string;
	built: boolean;
}

export interface DockerBuildFallbackOptions {
	runner: DockerRunner;
	spec: DockerBuildSpec;
	logger?: GateLogger;
	/** Test seam; production uses the in-process loopback CONNECT proxy. */
	startProxy?: (endpoint: LoopbackProxyEndpoint) => Promise<DirectConnectProxy>;
}

export interface DockerBuildFallbackResult {
	proxyFallback: boolean;
	proxyEndpoint: LoopbackProxyEndpoint | null;
}

function formatProxyEndpoint(endpoint: LoopbackProxyEndpoint): string {
	return endpoint.host.includes(":") ? `[${endpoint.host}]:${endpoint.port}` : `${endpoint.host}:${endpoint.port}`;
}

/**
 * Run one `docker build`. If the daemon's configured HTTP(S) proxy is a dead
 * loopback endpoint (detected from the Docker CLI error), retry once through
 * an in-process direct CONNECT proxy bound to that exact endpoint and always
 * close the helper before settling. Every other failure is rethrown untouched.
 */
export async function runDockerBuildWithProxyFallback(
	options: DockerBuildFallbackOptions,
): Promise<DockerBuildFallbackResult> {
	const logger = options.logger ?? SILENT_GATE_LOGGER;
	try {
		await options.runner.build(options.spec);
		return { proxyFallback: false, proxyEndpoint: null };
	} catch (error) {
		const endpoint = parseDeadDockerProxyEndpoint(error);
		if (endpoint === null) {
			throw error;
		}
		const proxyTarget = formatProxyEndpoint(endpoint);
		logger.warn(
			"docker build cannot reach the daemon's configured HTTP(S) proxy; starting an in-process direct CONNECT proxy and retrying once",
			{ proxy: proxyTarget, error: errorMessage(error).slice(0, 1_000) },
		);
		const startProxy =
			options.startProxy ??
			((proxyEndpoint: LoopbackProxyEndpoint) =>
				startDirectConnectProxy(proxyEndpoint, {
					onError: proxyError =>
						logger.debug("fallback direct CONNECT proxy connection error", {
							proxy: proxyTarget,
							error: errorMessage(proxyError),
						}),
				}));
		const proxy = await startProxy(endpoint);
		try {
			logger.info("retrying docker build through in-process direct CONNECT proxy", { proxy: proxyTarget });
			await options.runner.build(options.spec);
			return { proxyFallback: true, proxyEndpoint: endpoint };
		} finally {
			try {
				await proxy.close();
			} catch (closeError) {
				logger.warn("failed to close fallback direct CONNECT proxy", {
					proxy: proxyTarget,
					error: errorMessage(closeError),
				});
			}
		}
	}
}

/**
 * Return the content-addressed gate image, building it only when this content
 * hash has no local image yet. The Dockerfile lives at
 * `packages/gate/docker/Dockerfile.min` in the repository and is copied into
 * the generated context as `Dockerfile`.
 */
export async function ensureGateImage(options: EnsureGateImageOptions): Promise<GateImageResult> {
	const logger = options.logger ?? SILENT_GATE_LOGGER;
	const baseImage = options.baseImage ?? DEFAULT_GATE_BUN_IMAGE;
	const repository = options.imageRepository ?? GATE_IMAGE_REPOSITORY;
	const computed = await computeGateContentHash({
		repoRoot: options.repoRoot,
		dockerfilePath: options.dockerfilePath,
		baseImage,
	});
	const image = `${repository}:${computed.hash.slice(0, 16)}`;

	if (await options.runner.imageExists(image)) {
		logger.debug("gate image already present", { image });
		return { image, contentHash: computed.hash, built: false };
	}

	const context = await createGateBuildContext({
		repoRoot: options.repoRoot,
		dockerfilePath: options.dockerfilePath,
		baseImage,
	});
	try {
		if (options.preflightBundle !== false) {
			await bundleGateEntry({
				root: context.dir,
				entry: context.entry,
				outfile: path.join(context.dir, "gate.mjs"),
				bunPath: options.bunPath,
				commandRunner: options.commandRunner,
			});
		}
		logger.info("building gate image", { image, baseImage, contentHash: computed.hash });
		await runDockerBuildWithProxyFallback({
			runner: options.runner,
			spec: {
				contextDir: context.dir,
				dockerfile: context.dockerfile,
				tag: image,
				args: { BUN_IMAGE: baseImage },
			},
			logger,
		});
		return { image, contentHash: computed.hash, built: true };
	} catch (error) {
		if (error instanceof GateLauncherError) {
			throw error;
		}
		throw new GateLauncherError("build_failed", `failed to build gate image ${image}: ${errorMessage(error)}`, {
			cause: error,
		});
	} finally {
		if (!options.keepBuildContext) {
			await context.cleanup().catch(() => {});
		}
	}
}

/* ------------------------------------------------------------------------- */
/* Container                                                                  */
/* ------------------------------------------------------------------------- */

export interface GateRunSpecOptions {
	image: string;
	contentHash: string;
	/** Hash of the live config, advertised to the container at startup. */
	configHash?: string;
	port: number;
	configPath: string;
	stateDir: string;
	adminToken: string;
	/** Host allowlist file; mounted read-only so the gate can reload it live. */
	allowlistPath?: string;
	containerName?: string;
}

/**
 * Docker flags from design §8: loopback-only publish, read-only rootfs,
 * all capabilities dropped, no privilege escalation, no IPv6. The config
 * directory (not the file) is mounted read-only so atomic applies are visible;
 * the state directory is writable so mode survives restarts.
 */
export function buildGateRunSpec(options: GateRunSpecOptions): DockerRunSpec {
	const name = options.containerName ?? DEFAULT_GATE_CONTAINER_NAME;
	const env: Record<string, string> = {
		OMP_GATE_CONFIG: `${GATE_CONTAINER_CONFIG_DIR}/${path.basename(options.configPath)}`,
		OMP_GATE_STATE_DIR: GATE_CONTAINER_STATE_DIR,
		OMP_GATE_ADMIN_TOKEN: options.adminToken,
	};
	if (options.configHash) {
		env.OMP_GATE_CONFIG_HASH = options.configHash;
	}
	const mounts = [
		{ source: path.dirname(options.configPath), target: GATE_CONTAINER_CONFIG_DIR, readOnly: true },
		{ source: options.stateDir, target: GATE_CONTAINER_STATE_DIR },
	];
	if (options.allowlistPath) {
		env.OMP_GATE_ALLOWLIST = `${GATE_CONTAINER_ALLOWLIST_DIR}/${path.basename(options.allowlistPath)}`;
		mounts.push({
			source: path.dirname(options.allowlistPath),
			target: GATE_CONTAINER_ALLOWLIST_DIR,
			readOnly: true,
		});
	}
	return {
		name,
		image: options.image,
		detach: true,
		ports: [{ hostIp: "127.0.0.1", hostPort: options.port, containerPort: options.port }],
		env,
		mounts,
		readOnly: true,
		capDrop: ["ALL"],
		noNewPrivileges: true,
		labels: {
			[GATE_MANAGED_LABEL]: "true",
			[GATE_CONTENT_HASH_LABEL]: options.contentHash,
		},
		extraArgs: ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"],
	};
}

export function gateUrlForPort(port: number, host = "127.0.0.1"): string {
	return `http://${host}:${port}`;
}

export interface GateHealthWaitOptions {
	url: string;
	token?: string;
	timeoutMs?: number;
	intervalMs?: number;
	/** Per-attempt HTTP timeout; defaults to a quarter of `intervalMs`, bounded. */
	attemptTimeoutMs?: number;
	fetch?: FetchLike;
	clock?: Clock;
	logger?: GateLogger;
	/** Optional health predicate; defaults to `health.ok`. */
	accept?: (health: GateHealthResponse) => boolean;
}

/**
 * Read `/healthz`. An unhealthy gate answers 503 with the same document; the
 * caller's `accept` predicate decides whether that counts as ready.
 */
async function readGateHealth(client: ReturnType<typeof createHostClient>): Promise<GateHealthResponse> {
	try {
		return await client.health();
	} catch (error) {
		if (error instanceof GateClientError && error.status === 503 && error.body) {
			try {
				const parsed: unknown = JSON.parse(error.body);
				if (
					typeof parsed === "object" &&
					parsed !== null &&
					typeof (parsed as GateHealthResponse).ok === "boolean" &&
					isGateMode((parsed as GateHealthResponse).mode)
				) {
					return parsed as GateHealthResponse;
				}
			} catch {
				// Not the health document; fall through to the original error.
			}
		}
		throw error;
	}
}

export async function waitForGateHealth(options: GateHealthWaitOptions): Promise<GateHealthResponse> {
	const clock = options.clock ?? SYSTEM_CLOCK;
	const logger = options.logger ?? SILENT_GATE_LOGGER;
	const timeoutMs = options.timeoutMs ?? 30_000;
	const intervalMs = options.intervalMs ?? 250;
	const attemptTimeoutMs = options.attemptTimeoutMs ?? Math.min(5_000, Math.max(500, intervalMs * 4));
	const accept = options.accept ?? (health => health.ok);
	const client = createHostClient({
		baseUrl: options.url,
		token: options.token,
		fetch: options.fetch,
		timeoutMs: attemptTimeoutMs,
	});
	const deadline = clock.now() + timeoutMs;
	let lastError: unknown = null;
	for (let attempt = 0; ; attempt++) {
		if (attempt > 0 && clock.now() >= deadline) {
			break;
		}
		try {
			const health = await readGateHealth(client);
			if (accept(health)) {
				return health;
			}
			lastError = new Error(`gate reported unhealthy (${health.mode})`);
		} catch (error) {
			lastError = error;
			logger.debug("gate health probe failed", { attempt, url: options.url, error: errorMessage(error) });
		}
		if (clock.now() >= deadline) {
			break;
		}
		await clock.sleep(intervalMs);
	}
	throw new GateLauncherError(
		"health_timeout",
		`gate at ${options.url} did not become healthy within ${timeoutMs}ms: ${errorMessage(lastError)}`,
		{ cause: lastError },
	);
}

export type GateContainerAction = "reused" | "started" | "created";

export interface GateContainerResult {
	name: string;
	image: string;
	url: string;
	port: number;
	action: GateContainerAction;
	reused: boolean;
}

export interface EnsureGateContainerOptions {
	runner: DockerRunner;
	image: string;
	contentHash: string;
	configHash?: string;
	port: number;
	configPath: string;
	stateDir: string;
	adminToken: string;
	allowlistPath?: string;
	containerName?: string;
	healthTimeoutMs?: number;
	pollIntervalMs?: number;
	fetch?: FetchLike;
	clock?: Clock;
	logger?: GateLogger;
}

async function discardGateContainer(runner: DockerRunner, name: string, logger: GateLogger): Promise<void> {
	const info = await runner.inspect(name);
	if (!info) {
		return;
	}
	if (info.running) {
		try {
			await runner.stop(name);
		} catch (error) {
			logger.warn("failed to stop gate container; forcing removal", {
				name,
				error: errorMessage(error),
			});
		}
	}
	try {
		await runner.remove(name, { force: true });
	} catch (error) {
		throw new GateLauncherError(
			"container_failed",
			`failed to remove gate container ${name}: ${errorMessage(error)}`,
			{
				cause: error,
			},
		);
	}
}

/**
 * Reuse a healthy container running the desired image; start a stopped one;
 * otherwise recreate. Reuse keeps multiple OMP processes sharing one gate.
 */
export async function ensureGateContainer(options: EnsureGateContainerOptions): Promise<GateContainerResult> {
	const name = options.containerName ?? DEFAULT_GATE_CONTAINER_NAME;
	const logger = options.logger ?? SILENT_GATE_LOGGER;
	const url = gateUrlForPort(options.port);
	const healthOptions: GateHealthWaitOptions = {
		url,
		token: options.adminToken,
		timeoutMs: options.healthTimeoutMs,
		intervalMs: options.pollIntervalMs,
		fetch: options.fetch,
		clock: options.clock,
		logger,
	};

	// A running gate may be unhealthy only because a *check* failed (egress
	// drift, low purity). Recreating it would kill every live provider tunnel
	// for no benefit and silently reset the user's mode, so reuse/start only
	// require that the gate process answers `/healthz`; refusal policy is the
	// gate's job. A brand-new container still waits for a passing health check
	// (design §6).
	const reusableHealthOptions: GateHealthWaitOptions = { ...healthOptions, accept: () => true };

	const existing = await options.runner.inspect(name);
	if (existing && existing.image === options.image) {
		if (existing.running) {
			try {
				await waitForGateHealth(reusableHealthOptions);
				logger.info("reusing running gate container", { name, image: options.image });
				return { name, image: options.image, url, port: options.port, action: "reused", reused: true };
			} catch (error) {
				logger.warn("existing gate container is unhealthy; recreating", {
					name,
					error: errorMessage(error),
				});
			}
		} else {
			try {
				await options.runner.start(name);
				await waitForGateHealth(reusableHealthOptions);
				logger.info("started stopped gate container", { name, image: options.image });
				return { name, image: options.image, url, port: options.port, action: "started", reused: true };
			} catch (error) {
				logger.warn("stopped gate container failed to start; recreating", {
					name,
					error: errorMessage(error),
				});
			}
		}
	} else if (existing) {
		logger.info("gate container image changed; recreating", {
			name,
			previousImage: existing.image,
			image: options.image,
		});
	}

	if (existing) {
		await discardGateContainer(options.runner, name, logger);
	}

	const spec = buildGateRunSpec({
		image: options.image,
		contentHash: options.contentHash,
		configHash: options.configHash,
		port: options.port,
		configPath: options.configPath,
		stateDir: options.stateDir,
		adminToken: options.adminToken,
		allowlistPath: options.allowlistPath,
		containerName: name,
	});
	try {
		await options.runner.run(spec);
	} catch (error) {
		throw new GateLauncherError(
			"container_failed",
			`failed to start gate container ${name}: ${errorMessage(error)}`,
			{
				cause: error,
			},
		);
	}

	try {
		await waitForGateHealth(healthOptions);
	} catch (error) {
		let logs = "";
		try {
			logs = await options.runner.logs(name, { tail: 120 });
		} catch {
			// Logs are best-effort troubleshooting detail.
		}
		const suffix = logs.trim().length > 0 ? `\n--- ${name} logs ---\n${logs.trim()}` : "";
		throw new GateLauncherError(
			"health_timeout",
			`gate container ${name} did not become healthy: ${errorMessage(error)}${suffix}`,
			{ cause: error },
		);
	}
	return { name, image: options.image, url, port: options.port, action: "created", reused: false };
}

/* ------------------------------------------------------------------------- */
/* Admin token and proxy environment                                          */
/* ------------------------------------------------------------------------- */

export interface AdminTokenResult {
	token: string;
	created: boolean;
}

/** Read or create the loopback admin token (0600, 32 random bytes, base64url). */
export async function ensureAdminToken(tokenPath: string): Promise<AdminTokenResult> {
	let existing: string | null = null;
	try {
		existing = (await fs.readFile(tokenPath, "utf8")).trim();
	} catch (error) {
		if (!isEnoent(error)) {
			throw new GateLauncherError("admin_token_invalid", `failed to read ${tokenPath}: ${errorMessage(error)}`, {
				cause: error,
			});
		}
	}
	if (existing !== null) {
		if (existing.length >= 24 && /^[A-Za-z0-9_-]+$/.test(existing)) {
			return { token: existing, created: false };
		}
		throw new GateLauncherError(
			"admin_token_invalid",
			`admin token at ${tokenPath} is malformed; delete it to generate a new one`,
		);
	}
	const token = randomBytes(32).toString("base64url");
	await atomicWriteFile(tokenPath, `${token}\n`, 0o600);
	return { token, created: true };
}

export interface GateProxyEnvOptions {
	port: number;
	host?: string;
	/** Providers whose per-provider proxy variables must be pinned to the gate. */
	providers?: readonly string[];
	noProxy?: readonly string[];
}

/** Mirrors the provider-to-env normalization in `@oh-my-pi/pi-ai/utils/proxy`. */
export function providerProxyEnvKey(provider: string): string {
	const normalized = provider.toUpperCase().replace(/[^A-Z0-9]/g, "_");
	return `PI_PROXY_${normalized}`;
}

/**
 * Environment every OMP process must inherit so provider traffic goes through
 * the gate. Per-provider variables are pinned so a stray `PI_PROXY_<P>` cannot
 * bypass the gate.
 */
export function computeGateProxyEnv(options: GateProxyEnvOptions): Record<string, string> {
	const url = gateUrlForPort(options.port, options.host);
	const env: Record<string, string> = {
		PI_PROXY: url,
		HTTP_PROXY: url,
		HTTPS_PROXY: url,
		ALL_PROXY: url,
		NO_PROXY: (options.noProxy ?? DEFAULT_GATE_NO_PROXY).join(","),
	};
	for (const provider of options.providers ?? []) {
		env[providerProxyEnvKey(provider)] = url;
	}
	return env;
}

export interface ProxyEnvCheck {
	ok: boolean;
	problems: string[];
}

/**
 * Startup self-check: `PI_PROXY`, every `PI_PROXY_<PROVIDER>` override, and the
 * standard proxy variables must either be unset or point at the gate.
 */
export function verifyGateProxyEnv(
	env: Readonly<Record<string, string | undefined>>,
	expectedUrl: string,
): ProxyEnvCheck {
	const problems: string[] = [];
	const read = (key: string): string | undefined => {
		const value = env[key]?.trim();
		return value && value.length > 0 ? value : undefined;
	};
	const piProxy = read("PI_PROXY");
	if (piProxy !== expectedUrl) {
		problems.push(`PI_PROXY must point at the gate (${expectedUrl})`);
	}
	for (const key of Object.keys(env).sort()) {
		if (!key.startsWith("PI_PROXY_")) {
			continue;
		}
		const value = read(key);
		if (value && value !== expectedUrl) {
			problems.push(`${key} points away from the gate (${value})`);
		}
	}
	for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
		const value = read(key);
		if (value && value !== expectedUrl) {
			problems.push(`${key} points away from the gate (${value})`);
		}
	}
	return { ok: problems.length === 0, problems };
}

/* ------------------------------------------------------------------------- */
/* Launcher                                                                   */
/* ------------------------------------------------------------------------- */

export interface GateLauncherOptions {
	paths: GatePaths;
	/** Defaults to the docker CLI adapter. */
	runner?: DockerRunner;
	repoRoot: string;
	/** Config source; defaults to the file store (defaults are staked when missing). */
	configStore?: ConfigStore;
	containerName?: string;
	/** Trusted-provider allowlist file; defaults to ~/.omp/gate/allowlist.json. */
	allowlistPath?: string;
	baseImage?: string;
	imageRepository?: string;
	dockerfilePath?: string;
	healthTimeoutMs?: number;
	pollIntervalMs?: number;
	fetch?: FetchLike;
	clock?: Clock;
	logger?: GateLogger;
	preflightBundle?: boolean;
	bunPath?: string;
	commandRunner?: LauncherCommandRunner;
	keepBuildContext?: boolean;
}

export interface GateLaunchResult {
	containerName: string;
	image: string;
	url: string;
	port: number;
	action: GateContainerAction;
	config: GateConfig;
	configHash: string;
	configPath: string;
	adminTokenPath: string;
	proxyEnv: Record<string, string>;
}

export interface GateLauncher {
	readonly containerName: string;
	ensure(): Promise<GateLaunchResult>;
	stop(): Promise<void>;
}

class DefaultGateLauncher implements GateLauncher {
	readonly containerName: string;
	private readonly options: GateLauncherOptions;
	private readonly clock: Clock;
	private readonly logger: GateLogger;
	private readonly runner: DockerRunner;
	private readonly store: ConfigStore;

	constructor(options: GateLauncherOptions) {
		this.options = options;
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.logger = options.logger ?? SILENT_GATE_LOGGER;
		this.runner = options.runner ?? createDockerRunner();
		this.store = options.configStore ?? createFileConfigStore({ paths: options.paths, clock: this.clock });
		this.containerName = options.containerName ?? DEFAULT_GATE_CONTAINER_NAME;
	}

	async ensure(): Promise<GateLaunchResult> {
		const config = await this.resolveConfig();
		await fs.mkdir(this.options.paths.stateDir, { recursive: true, mode: 0o700 });
		const allowlistPath = this.options.allowlistPath ?? resolveGateAllowlistPath(process.env);
		await fs.mkdir(path.dirname(allowlistPath), { recursive: true, mode: 0o700 });
		const admin = await ensureAdminToken(this.options.paths.adminTokenPath);
		const image = await ensureGateImage({
			runner: this.runner,
			repoRoot: this.options.repoRoot,
			dockerfilePath: this.options.dockerfilePath,
			baseImage: this.options.baseImage,
			imageRepository: this.options.imageRepository,
			preflightBundle: this.options.preflightBundle,
			bunPath: this.options.bunPath,
			commandRunner: this.options.commandRunner,
			logger: this.logger,
			keepBuildContext: this.options.keepBuildContext,
		});
		const configHash = hashGateConfig(config);
		const container = await ensureGateContainer({
			runner: this.runner,
			image: image.image,
			contentHash: image.contentHash,
			configHash,
			port: config.gate.port,
			configPath: this.options.paths.configPath,
			stateDir: this.options.paths.stateDir,
			adminToken: admin.token,
			allowlistPath,
			containerName: this.containerName,
			healthTimeoutMs: this.options.healthTimeoutMs,
			pollIntervalMs: this.options.pollIntervalMs,
			fetch: this.options.fetch,
			clock: this.clock,
			logger: this.logger,
		});
		return {
			containerName: container.name,
			image: container.image,
			url: container.url,
			port: container.port,
			action: container.action,
			config,
			configHash,
			configPath: this.options.paths.configPath,
			adminTokenPath: this.options.paths.adminTokenPath,
			proxyEnv: computeGateProxyEnv({ port: container.port, providers: config.providers.gated }),
		};
	}

	async stop(): Promise<void> {
		const existing = await this.runner.inspect(this.containerName);
		if (!existing) {
			return;
		}
		if (existing.running) {
			await this.runner.stop(this.containerName);
		}
	}

	private async resolveConfig(): Promise<GateConfig> {
		try {
			return (await this.store.ensure()).config;
		} catch (error) {
			if (error instanceof GateConfigError) {
				throw new GateLauncherError("invalid_config", error.message, { cause: error });
			}
			throw error;
		}
	}
}

export function createGateLauncher(options: GateLauncherOptions): GateLauncher {
	return new DefaultGateLauncher(options);
}

/* ------------------------------------------------------------------------- */
/* Process environment and CLI entry                                          */
/* ------------------------------------------------------------------------- */

export interface GateProcessEnvOptions {
	port: number;
	/** Providers pinned to the gate URL and exported for the startup no-bypass check. */
	providers?: readonly string[];
}

/**
 * Shell-friendly env contract for `packages/coding-agent/scripts/omp`.
 *
 * `PI_PROXY` covers provider streams and the global fetch wrapper.
 * `OMP_GATE_URL` + `OMP_GATE_PROVIDERS` let the CLI verify at startup that no
 * provider-specific override replaced the gate. Standard HTTP(S)/ALL proxy
 * variables are intentionally not exported here: they would also route
 * unrelated shell traffic through the gate.
 */
export function computeGateProcessEnv(options: GateProcessEnvOptions): Record<string, string> {
	const url = gateUrlForPort(options.port);
	const env: Record<string, string> = {
		PI_PROXY: url,
		OMP_GATE_URL: url,
		OMP_GATE_PROVIDERS: (options.providers ?? []).join(","),
		NO_PROXY: DEFAULT_GATE_NO_PROXY.join(","),
	};
	for (const provider of options.providers ?? []) {
		env[providerProxyEnvKey(provider)] = url;
	}
	return env;
}

function logGateCliLine(level: string, message: string, fields?: Record<string, unknown>): void {
	const detail = fields && Object.keys(fields).length > 0 ? ` ${JSON.stringify(fields)}` : "";
	console.error(`omp-gate: ${level}: ${message}${detail}`);
}

const STDERR_GATE_LOGGER: GateLogger = {
	debug: () => {},
	info: (message, fields) => logGateCliLine("info", message, fields),
	warn: (message, fields) => logGateCliLine("warn", message, fields),
	error: (message, fields) => logGateCliLine("error", message, fields),
};

export interface GateLauncherArgv {
	command: "ensure";
	repoRoot: string;
	json: boolean;
}

/**
 * Parse the launcher helper's argv. The repo launcher only needs `ensure`;
 * `--repo-root` exists for wrappers that invoke the helper from a checkout
 * whose directory layout differs, and `--json` is for humans/tests.
 */
export function parseGateLauncherArgv(argv: readonly string[], defaultRepoRoot: string): GateLauncherArgv {
	let command: GateLauncherArgv["command"] = "ensure";
	let repoRoot = defaultRepoRoot;
	let json = false;
	for (let index = 0; index < argv.length; index++) {
		const arg = argv[index]!;
		if (arg === "ensure") {
			command = "ensure";
			continue;
		}
		if (arg === "--json") {
			json = true;
			continue;
		}
		if (arg === "--repo-root") {
			const value = argv[index + 1];
			if (!value) throw new GateLauncherError("invalid_args", "--repo-root needs a value");
			repoRoot = path.resolve(value);
			index++;
			continue;
		}
		throw new GateLauncherError("invalid_args", `unknown launcher argument: ${arg}`);
	}
	return { command, repoRoot: path.resolve(repoRoot), json };
}

/**
 * `bun packages/gate/src/host/launcher.ts ensure`
 *
 * Ensures the image/container are up, then prints either the env contract
 * (`KEY=value` lines, values shell-safe) or a JSON document. Diagnostics go to
 * stderr so command substitution only captures env lines.
 */
export async function runGateLauncherCli(argv: readonly string[]): Promise<void> {
	const defaultRepoRoot = path.resolve(import.meta.dir, "../../../..");
	const options = parseGateLauncherArgv(argv, defaultRepoRoot);
	const paths = resolveGatePaths();
	const launcher = createGateLauncher({ paths, repoRoot: options.repoRoot, logger: STDERR_GATE_LOGGER });
	const result = await launcher.ensure();
	const env = computeGateProcessEnv({ port: result.port, providers: result.config.providers.gated });
	if (options.json) {
		process.stdout.write(
			`${JSON.stringify(
				{
					url: result.url,
					container: result.containerName,
					image: result.image,
					action: result.action,
					env,
				},
				null,
				2,
			)}\n`,
		);
		return;
	}
	for (const [key, value] of Object.entries(env)) process.stdout.write(`${key}=${value}\n`);
}

if (import.meta.main) {
	runGateLauncherCli(process.argv.slice(2)).catch(error => {
		console.error(`omp-gate: ${errorMessage(error)}`);
		process.exit(1);
	});
}
