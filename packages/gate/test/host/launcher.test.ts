import { afterEach, describe, expect, it } from "bun:test";
import * as fsSync from "node:fs";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { DEFAULT_GATE_CONTAINER_NAME, createDefaultGateConfig, resolveGatePaths } from "@oh-my-pi/omp-gate";
import type {
	DockerBuildSpec,
	DockerContainerInfo,
	DockerExecResult,
	DockerRunSpec,
	DockerRunner,
	FetchLike,
	GateConfig,
} from "@oh-my-pi/omp-gate";
import type {
	LauncherCommandResult,
	LauncherCommandRunOptions,
	LauncherCommandRunner,
} from "@oh-my-pi/omp-gate/host/docker";
import {
	GATE_CONTAINER_CONFIG_DIR,
	GATE_CONTAINER_STATE_DIR,
	GATE_CONTENT_HASH_LABEL,
	GateLauncherError,
	bundleGateEntry,
	buildGateRunSpec,
	computeGateContentHash,
	computeGateProxyEnv,
	createGateBuildContext,
	createGateLauncher,
	ensureAdminToken,
	ensureGateContainer,
	ensureGateImage,
	providerProxyEnvKey,
	verifyGateProxyEnv,
	waitForGateHealth,
} from "@oh-my-pi/omp-gate/host/launcher";
import { createFakeClock, startFakeGate } from "./fake-gate";
import type { FakeGate } from "./fake-gate";

const FIXTURE_DOCKERFILE = "FROM scratch\nCOPY packages/gate /app\n";
const HEALTHY_HEALTH = { ok: true, mode: "dry-run", version: "test-gate", pid: 1, uptimeMs: 1 };

class FakeCommandRunner implements LauncherCommandRunner {
	readonly calls: Array<{ argv: string[]; options?: LauncherCommandRunOptions }> = [];
	result: LauncherCommandResult = { exitCode: 0, stdout: "", stderr: "" };

	async run(argv: readonly string[], options?: LauncherCommandRunOptions): Promise<LauncherCommandResult> {
		this.calls.push({ argv: [...argv], options });
		return this.result;
	}
}

class FakeDockerRunner implements DockerRunner {
	readonly images = new Set<string>();
	readonly containers = new Map<string, DockerContainerInfo>();
	readonly events: string[] = [];
	readonly builds: DockerBuildSpec[] = [];
	readonly runSpecs: DockerRunSpec[] = [];
	readonly imageExistsCalls: string[] = [];
	logsText = "gate container boot log";
	buildError: Error | null = null;
	contextSnapshot: { dir: string; exists: boolean; entry: boolean } | null = null;

	setContainer(name: string, image: string, running: boolean): void {
		this.containers.set(name, {
			name,
			id: "container-id",
			image,
			state: running ? "running" : "exited",
			running,
			createdAt: "2026-12-10T00:00:00.000Z",
			ports: [],
			labels: {},
		});
	}

	async version(): Promise<string> {
		return "27.0.0";
	}

	async inspect(name: string): Promise<DockerContainerInfo | null> {
		this.events.push(`inspect:${name}`);
		return this.containers.get(name) ?? null;
	}

	async run(spec: DockerRunSpec): Promise<string> {
		this.events.push(`run:${spec.name}`);
		this.runSpecs.push(spec);
		this.images.add(spec.image);
		this.containers.set(spec.name, {
			name: spec.name,
			id: "container-id",
			image: spec.image,
			state: "running",
			running: true,
			createdAt: "2026-12-10T00:00:00.000Z",
			ports: [...(spec.ports ?? [])],
			labels: { ...spec.labels },
		});
		return "container-id";
	}

	async start(name: string): Promise<void> {
		this.events.push(`start:${name}`);
		const info = this.containers.get(name);
		if (!info) {
			throw new Error(`no such container: ${name}`);
		}
		this.containers.set(name, { ...info, running: true, state: "running" });
	}

	async stop(name: string, _timeoutSec?: number): Promise<void> {
		this.events.push(`stop:${name}`);
		const info = this.containers.get(name);
		if (!info) {
			throw new Error(`no such container: ${name}`);
		}
		this.containers.set(name, { ...info, running: false, state: "exited" });
	}

	async remove(name: string, options?: { force?: boolean }): Promise<void> {
		this.events.push(`remove:${name}${options?.force ? ":force" : ""}`);
		this.containers.delete(name);
	}

	async logs(name: string, _options?: { tail?: number }): Promise<string> {
		this.events.push(`logs:${name}`);
		return this.logsText;
	}

	async exec(_name: string, _argv: readonly string[], _options?: { timeoutMs?: number }): Promise<DockerExecResult> {
		return { exitCode: 0, stdout: "", stderr: "" };
	}

	async imageExists(image: string): Promise<boolean> {
		this.imageExistsCalls.push(image);
		return this.images.has(image);
	}

	async build(spec: DockerBuildSpec): Promise<void> {
		this.events.push(`build:${spec.tag}`);
		if (this.buildError) {
			throw this.buildError;
		}
		this.builds.push(spec);
		this.images.add(spec.tag);
		this.contextSnapshot = {
			dir: spec.contextDir,
			exists: fsSync.existsSync(spec.contextDir),
			entry: fsSync.existsSync(path.join(spec.contextDir, "packages/gate/src/container/main.ts")),
		};
	}
}

async function writeFixtureFile(root: string, relative: string, content: string): Promise<void> {
	const target = path.join(root, ...relative.split("/"));
	await fs.mkdir(path.dirname(target), { recursive: true });
	await fs.writeFile(target, content);
}

async function createRepoFixture(): Promise<string> {
	const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-repo-"));
	await writeFixtureFile(
		root,
		"packages/gate/package.json",
		`${JSON.stringify({ name: "fixture-gate", type: "module" })}\n`,
	);
	await writeFixtureFile(
		root,
		"packages/gate/src/container/main.ts",
		'import { ping } from "../shared/ping";\nconsole.log(ping());\n',
	);
	await writeFixtureFile(
		root,
		"packages/gate/src/shared/ping.ts",
		'export function ping(): string {\n\treturn "pong";\n}\n',
	);
	await writeFixtureFile(root, "packages/gate/docker/Dockerfile.min", FIXTURE_DOCKERFILE);
	return root;
}

function configForPort(port: number): GateConfig {
	const config = createDefaultGateConfig();
	config.gate.port = port;
	config.dns.servers = ["10.0.0.1"];
	config.egress.probeUrls = ["https://ip.example.test/echo"];
	config.egress.allowed = ["203.0.113.7"];
	return config;
}

describe("gate launcher", () => {
	const tempDirs: string[] = [];
	const gates: FakeGate[] = [];

	afterEach(async () => {
		for (const gate of gates.splice(0)) {
			await gate.stop().catch(() => {});
		}
		for (const dir of tempDirs.splice(0)) {
			await fs.rm(dir, { recursive: true, force: true });
		}
	});

	async function tempDir(prefix: string): Promise<string> {
		const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
		tempDirs.push(dir);
		return dir;
	}

	function fakeGate(options: Parameters<typeof startFakeGate>[0] = {}): FakeGate {
		const gate = startFakeGate(options);
		gates.push(gate);
		return gate;
	}

	it("hashes container sources, Dockerfile, and base image", async () => {
		const root = await createRepoFixture();
		const first = await computeGateContentHash({ repoRoot: root });
		const second = await computeGateContentHash({ repoRoot: root });
		expect(first.hash).toHaveLength(64);
		expect(second.hash).toBe(first.hash);
		expect(first.files).toContain("packages/gate/package.json");
		expect(first.files).toContain("packages/gate/src/container/main.ts");
		expect(first.files).toContain("packages/gate/src/shared/ping.ts");

		await writeFixtureFile(root, "packages/gate/src/shared/ping.ts", 'export const ping = "changed";\n');
		const changedSource = await computeGateContentHash({ repoRoot: root });
		expect(changedSource.hash).not.toBe(first.hash);

		await writeFixtureFile(root, "packages/gate/docker/Dockerfile.min", "FROM scratch\n");
		const changedDockerfile = await computeGateContentHash({ repoRoot: root });
		expect(changedDockerfile.hash).not.toBe(changedSource.hash);

		const changedBase = await computeGateContentHash({ repoRoot: root, baseImage: "oven/bun:other" });
		expect(changedBase.hash).not.toBe(changedDockerfile.hash);
	});

	it("fails clearly when the container entry is missing", async () => {
		const root = await createRepoFixture();
		await fs.rm(path.join(root, "packages/gate/src/container/main.ts"));
		await expect(computeGateContentHash({ repoRoot: root })).rejects.toMatchObject({
			code: "container_entry_missing",
		});
	});

	it("materializes a minimal build context and cleans it up", async () => {
		const root = await createRepoFixture();
		const context = await createGateBuildContext({ repoRoot: root });
		expect(await fs.readFile(path.join(context.dir, "Dockerfile"), "utf8")).toBe(FIXTURE_DOCKERFILE);
		expect(await fs.readFile(path.join(context.dir, "packages/gate/src/container/main.ts"), "utf8")).toContain(
			"ping",
		);
		expect(context.files).toContain("packages/gate/package.json");
		expect(fsSync.existsSync(context.entry)).toBe(true);

		await context.cleanup();
		expect(fsSync.existsSync(context.dir)).toBe(false);
	});

	it("bundles the container entry with bun build", async () => {
		const root = await createRepoFixture();
		const command = new FakeCommandRunner();
		const outfile = path.join(root, "out", "gate.mjs");
		const bundled = await bundleGateEntry({
			root,
			outfile,
			bunPath: "/fake/bun",
			commandRunner: command,
		});
		expect(bundled.argv).toEqual([
			"/fake/bun",
			"build",
			path.join(root, "packages/gate/src/container/main.ts"),
			"--target",
			"bun",
			"--minify",
			"--outfile",
			outfile,
		]);
		expect(command.calls).toHaveLength(1);

		command.result = { exitCode: 1, stdout: "", stderr: "syntax error" };
		await expect(
			bundleGateEntry({ root, outfile, bunPath: "/fake/bun", commandRunner: command }),
		).rejects.toMatchObject({ code: "bundle_failed" });
	});

	it("builds a content-addressed image once and reuses it afterwards", async () => {
		const root = await createRepoFixture();
		const runner = new FakeDockerRunner();
		const command = new FakeCommandRunner();
		const options = {
			repoRoot: root,
			runner,
			baseImage: "oven/bun:test",
			bunPath: "/fake/bun",
			commandRunner: command,
		};

		const first = await ensureGateImage(options);
		expect(first.built).toBe(true);
		expect(first.image).toBe(`omp-gate:${first.contentHash.slice(0, 16)}`);
		expect(runner.builds).toHaveLength(1);
		expect(runner.builds[0].args).toEqual({ BUN_IMAGE: "oven/bun:test" });
		expect(runner.builds[0].dockerfile.endsWith("Dockerfile")).toBe(true);
		expect(runner.contextSnapshot).toEqual({
			dir: runner.builds[0].contextDir,
			exists: true,
			entry: true,
		});
		expect(command.calls[0].argv[0]).toBe("/fake/bun");
		expect(command.calls[0].argv).toContain("--minify");
		expect(fsSync.existsSync(runner.builds[0].contextDir)).toBe(false);

		const second = await ensureGateImage(options);
		expect(second.built).toBe(false);
		expect(second.image).toBe(first.image);
		expect(runner.builds).toHaveLength(1);
		expect(command.calls).toHaveLength(1);
	});

	it("wraps build and preflight failures", async () => {
		const root = await createRepoFixture();
		const runner = new FakeDockerRunner();
		const command = new FakeCommandRunner();
		command.result = { exitCode: 1, stdout: "", stderr: "bundle boom" };
		await expect(
			ensureGateImage({ repoRoot: root, runner, commandRunner: command, bunPath: "/fake/bun" }),
		).rejects.toMatchObject({ code: "bundle_failed" });
		expect(runner.builds).toHaveLength(0);

		command.result = { exitCode: 0, stdout: "", stderr: "" };
		runner.buildError = new Error("docker build exploded");
		await expect(
			ensureGateImage({ repoRoot: root, runner, commandRunner: command, bunPath: "/fake/bun" }),
		).rejects.toMatchObject({ code: "build_failed" });
	});

	it("builds the locked-down run spec", () => {
		const spec = buildGateRunSpec({
			image: "omp-gate:abc",
			contentHash: "content-hash",
			configHash: "config-hash",
			port: 32123,
			configPath: "/home/test/.config/omp/gate/config.json",
			stateDir: "/home/test/.local/state/omp/gate",
			adminToken: "admin-token",
		});

		expect(spec.name).toBe(DEFAULT_GATE_CONTAINER_NAME);
		expect(spec.image).toBe("omp-gate:abc");
		expect(spec.detach).toBe(true);
		expect(spec.readOnly).toBe(true);
		expect(spec.capDrop).toEqual(["ALL"]);
		expect(spec.noNewPrivileges).toBe(true);
		expect(spec.ports).toEqual([{ hostIp: "127.0.0.1", hostPort: 32123, containerPort: 32123 }]);
		expect(spec.env?.OMP_GATE_CONFIG).toBe(`${GATE_CONTAINER_CONFIG_DIR}/config.json`);
		expect(spec.env?.OMP_GATE_STATE_DIR).toBe(GATE_CONTAINER_STATE_DIR);
		expect(spec.env?.OMP_GATE_ADMIN_TOKEN).toBe("admin-token");
		expect(spec.env?.OMP_GATE_CONFIG_HASH).toBe("config-hash");
		expect(spec.mounts).toEqual([
			{ source: "/home/test/.config/omp/gate", target: GATE_CONTAINER_CONFIG_DIR, readOnly: true },
			{ source: "/home/test/.local/state/omp/gate", target: GATE_CONTAINER_STATE_DIR },
		]);
		expect(spec.labels?.[GATE_CONTENT_HASH_LABEL]).toBe("content-hash");
		expect(spec.extraArgs).toContain("net.ipv6.conf.all.disable_ipv6=1");
	});

	it("waits for health and retries until the gate is ready", async () => {
		const gate = fakeGate();
		const { clock } = createFakeClock();
		const health = await waitForGateHealth({ url: gate.url, clock, timeoutMs: 1_000, intervalMs: 10 });
		expect(health.ok).toBe(true);

		let attempts = 0;
		const fetchImpl = (async () => {
			attempts++;
			if (attempts === 1) {
				return Response.json({ error: "booting" }, { status: 503 });
			}
			return Response.json(HEALTHY_HEALTH);
		}) as unknown as FetchLike;
		const retried = await waitForGateHealth({
			url: "http://127.0.0.1:1",
			fetch: fetchImpl,
			clock,
			timeoutMs: 1_000,
			intervalMs: 100,
		});
		expect(retried.ok).toBe(true);
		expect(attempts).toBe(2);
	});

	it("times out with a structured health error", async () => {
		const { clock } = createFakeClock();
		const fetchImpl = (async () => {
			throw new Error("connection refused");
		}) as unknown as FetchLike;
		try {
			await waitForGateHealth({
				url: "http://127.0.0.1:1",
				fetch: fetchImpl,
				clock,
				timeoutMs: 100,
				intervalMs: 50,
			});
			throw new Error("expected health timeout");
		} catch (error) {
			expect(error).toBeInstanceOf(GateLauncherError);
			expect((error as GateLauncherError).code).toBe("health_timeout");
			expect((error as GateLauncherError).message).toContain("connection refused");
		}
	});

	it("creates a container and waits for health", async () => {
		const gate = fakeGate();
		const runner = new FakeDockerRunner();
		const { clock } = createFakeClock();
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: gate.port,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			clock,
			healthTimeoutMs: 1_000,
			pollIntervalMs: 10,
		});
		expect(result.action).toBe("created");
		expect(result.reused).toBe(false);
		expect(runner.runSpecs).toHaveLength(1);
		expect(runner.runSpecs[0].labels?.[GATE_CONTENT_HASH_LABEL]).toBe("hash");
		expect(runner.runSpecs[0].env?.OMP_GATE_ADMIN_TOKEN).toBe("token");
	});

	it("reuses a healthy running container", async () => {
		const gate = fakeGate();
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:test", true);
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: gate.port,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			healthTimeoutMs: 1_000,
			pollIntervalMs: 10,
		});
		expect(result.action).toBe("reused");
		expect(result.reused).toBe(true);
		expect(runner.runSpecs).toHaveLength(0);
		expect(runner.events.some(event => event.startsWith("run:"))).toBe(false);
	});

	it("starts a stopped container with the desired image", async () => {
		const gate = fakeGate();
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:test", false);
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: gate.port,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			healthTimeoutMs: 1_000,
			pollIntervalMs: 10,
		});
		expect(result.action).toBe("started");
		expect(runner.events).toContain(`start:${DEFAULT_GATE_CONTAINER_NAME}`);
		expect(runner.runSpecs).toHaveLength(0);
	});

	it("recreates a container running a different image", async () => {
		const gate = fakeGate();
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:old", true);
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: gate.port,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			healthTimeoutMs: 1_000,
			pollIntervalMs: 10,
		});
		expect(result.action).toBe("created");
		expect(runner.events).toContain(`stop:${DEFAULT_GATE_CONTAINER_NAME}`);
		expect(runner.events).toContain(`remove:${DEFAULT_GATE_CONTAINER_NAME}:force`);
		expect(runner.runSpecs[0].image).toBe("omp-gate:test");
	});

	it("reuses a running container whose checks are failing instead of resetting its mode", async () => {
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:test", true);
		const fetchImpl = (async () =>
			Response.json({ ...HEALTHY_HEALTH, ok: false, mode: "off" })) as unknown as FetchLike;
		const { clock } = createFakeClock();
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: 32124,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			fetch: fetchImpl,
			clock,
			healthTimeoutMs: 100,
			pollIntervalMs: 50,
		});
		expect(result.action).toBe("reused");
		expect(runner.events.some(event => event.startsWith("remove:"))).toBe(false);
	});

	it("reuses a running container that reports 503 health", async () => {
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:test", true);
		const fetchImpl = (async () =>
			Response.json({ ...HEALTHY_HEALTH, ok: false, mode: "on" }, { status: 503 })) as unknown as FetchLike;
		const { clock } = createFakeClock();
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: 32126,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			fetch: fetchImpl,
			clock,
			healthTimeoutMs: 100,
			pollIntervalMs: 50,
		});
		expect(result.action).toBe("reused");
	});

	it("recreates a running container that no longer answers health", async () => {
		const runner = new FakeDockerRunner();
		runner.setContainer(DEFAULT_GATE_CONTAINER_NAME, "omp-gate:test", true);
		const fetchImpl = (async () => {
			if (runner.runSpecs.length === 0) throw new Error("connection refused");
			return Response.json(HEALTHY_HEALTH);
		}) as unknown as FetchLike;
		const { clock } = createFakeClock();
		const result = await ensureGateContainer({
			runner,
			image: "omp-gate:test",
			contentHash: "hash",
			port: 32127,
			configPath: "/tmp/gate/config.json",
			stateDir: "/tmp/gate/state",
			adminToken: "token",
			fetch: fetchImpl,
			clock,
			healthTimeoutMs: 100,
			pollIntervalMs: 50,
		});
		expect(result.action).toBe("created");
		expect(runner.events).toContain(`remove:${DEFAULT_GATE_CONTAINER_NAME}:force`);
	});

	it("includes container logs when a new container never becomes healthy", async () => {
		const runner = new FakeDockerRunner();
		runner.logsText = "boom log here";
		const fetchImpl = (async () => {
			throw new Error("connect failed");
		}) as unknown as FetchLike;
		const { clock } = createFakeClock();
		try {
			await ensureGateContainer({
				runner,
				image: "omp-gate:test",
				contentHash: "hash",
				port: 32125,
				configPath: "/tmp/gate/config.json",
				stateDir: "/tmp/gate/state",
				adminToken: "token",
				fetch: fetchImpl,
				clock,
				healthTimeoutMs: 100,
				pollIntervalMs: 50,
			});
			throw new Error("expected health timeout");
		} catch (error) {
			expect(error).toBeInstanceOf(GateLauncherError);
			expect((error as GateLauncherError).code).toBe("health_timeout");
			expect((error as GateLauncherError).message).toContain("boom log here");
		}
	});

	it("creates and reuses a 0600 admin token", async () => {
		const dir = await tempDir("omp-gate-token-");
		const tokenPath = path.join(dir, "admin.token");
		const first = await ensureAdminToken(tokenPath);
		expect(first.created).toBe(true);
		expect(first.token.length).toBeGreaterThanOrEqual(32);
		expect((await fs.stat(tokenPath)).mode & 0o777).toBe(0o600);

		const second = await ensureAdminToken(tokenPath);
		expect(second.created).toBe(false);
		expect(second.token).toBe(first.token);

		await fs.writeFile(tokenPath, "short\n");
		await expect(ensureAdminToken(tokenPath)).rejects.toMatchObject({ code: "admin_token_invalid" });
	});

	it("computes and verifies the proxy environment", () => {
		const env = computeGateProxyEnv({ port: 3128, providers: ["openai-codex", "anthropic", "uk-relay"] });
		expect(env.PI_PROXY).toBe("http://127.0.0.1:3128");
		expect(env.HTTP_PROXY).toBe(env.PI_PROXY);
		expect(env.HTTPS_PROXY).toBe(env.PI_PROXY);
		expect(env.PI_PROXY_OPENAI_CODEX).toBe(env.PI_PROXY);
		expect(env.PI_PROXY_ANTHROPIC).toBe(env.PI_PROXY);
		expect(env.PI_PROXY_UK_RELAY).toBe(env.PI_PROXY);
		expect(env.NO_PROXY).toContain("127.0.0.1");
		expect(providerProxyEnvKey("openai-codex")).toBe("PI_PROXY_OPENAI_CODEX");

		expect(verifyGateProxyEnv(env, env.PI_PROXY).ok).toBe(true);
		const conflicting = { ...env, PI_PROXY_OPENAI: "http://127.0.0.1:18888" };
		const check = verifyGateProxyEnv(conflicting, env.PI_PROXY);
		expect(check.ok).toBe(false);
		expect(check.problems.join(" ")).toContain("PI_PROXY_OPENAI");
		expect(verifyGateProxyEnv({ ...env, PI_PROXY: undefined }, env.PI_PROXY).ok).toBe(false);
		expect(verifyGateProxyEnv({ ...env, HTTPS_PROXY: "http://elsewhere:1" }, env.PI_PROXY).ok).toBe(false);
	});

	it("orchestrates image, container, token, and proxy env", async () => {
		const root = await createRepoFixture();
		const gate = fakeGate();
		const runner = new FakeDockerRunner();
		const command = new FakeCommandRunner();
		const home = await tempDir("omp-gate-launcher-");
		const paths = resolveGatePaths({ home, env: {} });
		const config = configForPort(gate.port);
		await fs.mkdir(path.dirname(paths.configPath), { recursive: true });
		await fs.writeFile(paths.configPath, `${JSON.stringify(config, null, 2)}\n`);
		const { clock } = createFakeClock();
		const launcher = createGateLauncher({
			paths,
			runner,
			repoRoot: root,
			commandRunner: command,
			bunPath: "/fake/bun",
			clock,
			healthTimeoutMs: 1_000,
			pollIntervalMs: 10,
		});

		const first = await launcher.ensure();
		expect(first.action).toBe("created");
		expect(first.port).toBe(gate.port);
		expect(first.url).toBe(`http://127.0.0.1:${gate.port}`);
		expect(first.image).toMatch(/^omp-gate:[0-9a-f]{16}$/);
		expect(first.proxyEnv.PI_PROXY).toBe(first.url);
		expect(first.adminTokenPath).toBe(paths.adminTokenPath);
		expect((await fs.stat(paths.adminTokenPath)).mode & 0o777).toBe(0o600);

		const second = await launcher.ensure();
		expect(second.action).toBe("reused");
		expect(runner.runSpecs).toHaveLength(1);
		expect(command.calls).toHaveLength(1);

		await launcher.stop();
		expect(runner.events.filter(event => event.startsWith("stop:"))).toHaveLength(1);
	});
});
