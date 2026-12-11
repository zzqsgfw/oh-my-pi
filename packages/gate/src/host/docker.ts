/**
 * Docker CLI adapter.
 *
 * `DockerRunner` is the injection seam for the launcher: production uses this
 * module (spawn `docker ...`), while unit tests pass a fake and never touch a
 * daemon. Only argv construction and stdout parsing live here.
 */

import type {
	DockerBuildSpec,
	DockerContainerInfo,
	DockerMount,
	DockerPortBinding,
	DockerRunSpec,
	DockerRunner,
} from "../shared/interfaces";

export type GateCommandErrorCode = "spawn_failed" | "timeout";

export class GateCommandError extends Error {
	readonly code: GateCommandErrorCode;

	constructor(code: GateCommandErrorCode, message: string, options: { cause?: unknown } = {}) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "GateCommandError";
		this.code = code;
	}
}

export interface LauncherCommandResult {
	exitCode: number;
	stdout: string;
	stderr: string;
}

export interface LauncherCommandRunOptions {
	cwd?: string;
	env?: Record<string, string | undefined>;
	timeoutMs?: number;
}

/** Minimal process runner so Docker and `bun build` invocations are testable. */
export interface LauncherCommandRunner {
	run(argv: readonly string[], options?: LauncherCommandRunOptions): Promise<LauncherCommandResult>;
}

export function createBunCommandRunner(): LauncherCommandRunner {
	return {
		async run(argv, options = {}) {
			let process: ReturnType<typeof Bun.spawn>;
			try {
				process = Bun.spawn([...argv], {
					cwd: options.cwd,
					env: options.env ?? Bun.env,
					stdout: "pipe",
					stderr: "pipe",
				});
			} catch (error) {
				throw new GateCommandError("spawn_failed", `failed to spawn ${argv[0]}: ${errorMessage(error)}`, {
					cause: error,
				});
			}
			let timedOut = false;
			const timer =
				options.timeoutMs && options.timeoutMs > 0
					? setTimeout(() => {
							timedOut = true;
							process.kill("SIGKILL");
						}, options.timeoutMs)
					: null;
			try {
				const [stdout, stderr, exitCode] = await Promise.all([
					new Response(process.stdout as ReadableStream<Uint8Array>).text(),
					new Response(process.stderr as ReadableStream<Uint8Array>).text(),
					process.exited,
				]);
				if (timedOut) {
					throw new GateCommandError("timeout", `${argv[0]} timed out after ${options.timeoutMs}ms`);
				}
				return { exitCode, stdout, stderr };
			} finally {
				if (timer !== null) {
					clearTimeout(timer);
				}
			}
		},
	};
}

export type DockerCliErrorCode = "docker_unavailable" | "command_failed" | "timeout";

export class DockerCliError extends Error {
	readonly code: DockerCliErrorCode;
	readonly exitCode: number | null;
	readonly stderr: string | null;

	constructor(
		code: DockerCliErrorCode,
		message: string,
		options: { exitCode?: number | null; stderr?: string | null; cause?: unknown } = {},
	) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "DockerCliError";
		this.code = code;
		this.exitCode = options.exitCode ?? null;
		this.stderr = options.stderr ?? null;
	}
}

export interface DockerCliRunnerOptions {
	dockerPath?: string;
	commandRunner?: LauncherCommandRunner;
	/** Default timeout for a single docker invocation; docker build is never timed out by default. */
	timeoutMs?: number;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sortedEntries(record: Readonly<Record<string, string>> | undefined): [string, string][] {
	return Object.entries(record ?? {}).sort(([left], [right]) => left.localeCompare(right));
}

export function buildDockerRunArgs(spec: DockerRunSpec): string[] {
	const args = ["run"];
	if (spec.detach !== false) {
		args.push("--detach");
	}
	args.push("--name", spec.name);
	if (spec.readOnly) {
		args.push("--read-only");
	}
	if (spec.noNewPrivileges) {
		args.push("--security-opt", "no-new-privileges");
	}
	for (const capability of spec.capDrop ?? []) {
		args.push("--cap-drop", capability);
	}
	if (spec.user) {
		args.push("--user", spec.user);
	}
	if (spec.network) {
		args.push("--network", spec.network);
	}
	for (const [key, value] of sortedEntries(spec.env)) {
		args.push("--env", `${key}=${value}`);
	}
	for (const [key, value] of sortedEntries(spec.labels)) {
		args.push("--label", `${key}=${value}`);
	}
	for (const mount of spec.mounts ?? []) {
		args.push("--volume", formatMount(mount));
	}
	for (const binding of spec.ports ?? []) {
		args.push("--publish", `${binding.hostIp}:${binding.hostPort}:${binding.containerPort}`);
	}
	for (const extra of spec.extraArgs ?? []) {
		args.push(extra);
	}
	args.push(spec.image);
	for (const command of spec.command ?? []) {
		args.push(command);
	}
	return args;
}

function formatMount(mount: DockerMount): string {
	return `${mount.source}:${mount.target}${mount.readOnly ? ":ro" : ""}`;
}

function parsePorts(value: unknown): DockerPortBinding[] {
	if (!isRecord(value)) {
		return [];
	}
	const bindings: DockerPortBinding[] = [];
	for (const [spec, entries] of Object.entries(value)) {
		if (!Array.isArray(entries)) {
			continue;
		}
		const containerPort = Number(spec.split("/")[0]);
		if (!Number.isInteger(containerPort)) {
			continue;
		}
		for (const entry of entries) {
			if (!isRecord(entry)) {
				continue;
			}
			const hostPort = Number(entry.HostPort);
			if (!Number.isInteger(hostPort)) {
				continue;
			}
			bindings.push({
				hostIp: typeof entry.HostIp === "string" && entry.HostIp.length > 0 ? entry.HostIp : "127.0.0.1",
				hostPort,
				containerPort,
			});
		}
	}
	return bindings;
}

export function parseDockerInspect(name: string, stdout: string): DockerContainerInfo | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(stdout);
	} catch (error) {
		throw new DockerCliError(
			"command_failed",
			`unexpected docker inspect output for ${name}: ${errorMessage(error)}`,
		);
	}
	if (!Array.isArray(parsed) || parsed.length === 0) {
		return null;
	}
	const raw = parsed[0];
	if (!isRecord(raw)) {
		throw new DockerCliError("command_failed", `unexpected docker inspect output for ${name}`);
	}
	const config = isRecord(raw.Config) ? raw.Config : {};
	const state = isRecord(raw.State) ? raw.State : {};
	const network = isRecord(raw.NetworkSettings) ? raw.NetworkSettings : {};
	const labels: Record<string, string> = {};
	if (isRecord(config.Labels)) {
		for (const [key, value] of Object.entries(config.Labels)) {
			if (typeof value === "string") {
				labels[key] = value;
			}
		}
	}
	const reportedName = typeof raw.Name === "string" ? raw.Name.replace(/^\//, "") : name;
	return {
		name: reportedName,
		id: typeof raw.Id === "string" ? raw.Id : "",
		image: typeof config.Image === "string" ? config.Image : typeof raw.Image === "string" ? raw.Image : "",
		state: typeof state.Status === "string" ? state.Status : "unknown",
		running: state.Running === true,
		createdAt: typeof raw.Created === "string" ? raw.Created : null,
		ports: parsePorts(network.Ports),
		labels,
	};
}

/** `DockerRunner` backed by the docker CLI. */
export function createDockerRunner(options: DockerCliRunnerOptions = {}): DockerRunner {
	const dockerPath = options.dockerPath ?? "docker";
	const command = options.commandRunner ?? createBunCommandRunner();
	const defaultTimeout = options.timeoutMs;

	async function invoke(
		args: readonly string[],
		runOptions: { timeoutMs?: number } = {},
	): Promise<LauncherCommandResult> {
		try {
			return await command.run([dockerPath, ...args], {
				timeoutMs: runOptions.timeoutMs ?? defaultTimeout,
			});
		} catch (error) {
			if (error instanceof GateCommandError) {
				const code = error.code === "timeout" ? "timeout" : "docker_unavailable";
				throw new DockerCliError(code, error.message, { cause: error });
			}
			throw error;
		}
	}

	function failed(args: readonly string[], result: LauncherCommandResult): DockerCliError {
		const detail = (result.stderr.trim() || result.stdout.trim() || "no output").slice(0, 2_000);
		return new DockerCliError(
			"command_failed",
			`docker ${args.join(" ")} exited with code ${result.exitCode}: ${detail}`,
			{ exitCode: result.exitCode, stderr: result.stderr },
		);
	}

	return {
		async version() {
			const args = ["version", "--format", "{{.Server.Version}}"];
			const result = await invoke(args, { timeoutMs: defaultTimeout ?? 15_000 });
			if (result.exitCode !== 0) {
				throw failed(args, result);
			}
			return result.stdout.trim();
		},

		async inspect(name) {
			const args = ["inspect", "--type", "container", name];
			const result = await invoke(args, { timeoutMs: defaultTimeout ?? 15_000 });
			if (result.exitCode !== 0) {
				if (/no such (container|object)/i.test(result.stderr)) {
					return null;
				}
				throw failed(args, result);
			}
			return parseDockerInspect(name, result.stdout);
		},

		async run(spec) {
			const args = buildDockerRunArgs(spec);
			const result = await invoke(args);
			if (result.exitCode !== 0) {
				throw failed(args, result);
			}
			return result.stdout.trim();
		},

		async start(name) {
			const args = ["start", name];
			const result = await invoke(args);
			if (result.exitCode !== 0) {
				throw failed(args, result);
			}
		},

		async stop(name, timeoutSec = 10) {
			const args = ["stop", "--time", String(timeoutSec), name];
			const result = await invoke(args);
			if (result.exitCode !== 0 && !/no such container/i.test(result.stderr)) {
				throw failed(args, result);
			}
		},

		async remove(name, removeOptions = {}) {
			const args = ["rm", ...(removeOptions.force ? ["--force"] : []), name];
			const result = await invoke(args);
			if (result.exitCode !== 0 && !/no such container/i.test(result.stderr)) {
				throw failed(args, result);
			}
		},

		async logs(name, logsOptions = {}) {
			const args = ["logs", ...(logsOptions.tail ? ["--tail", String(logsOptions.tail)] : []), name];
			const result = await invoke(args);
			if (result.exitCode !== 0) {
				throw failed(args, result);
			}
			return [result.stdout, result.stderr]
				.map(chunk => chunk.trimEnd())
				.filter(chunk => chunk.length > 0)
				.join("\n");
		},

		async exec(name, argv, execOptions = {}) {
			const args = ["exec", name, ...argv];
			const result = await invoke(args, { timeoutMs: execOptions.timeoutMs ?? defaultTimeout });
			return { exitCode: result.exitCode, stdout: result.stdout, stderr: result.stderr };
		},

		async imageExists(image) {
			const args = ["image", "inspect", image];
			const result = await invoke(args, { timeoutMs: defaultTimeout ?? 15_000 });
			if (result.exitCode === 0) {
				return true;
			}
			if (/no such (image|object)/i.test(result.stderr)) {
				return false;
			}
			throw failed(args, result);
		},

		async build(spec: DockerBuildSpec) {
			const args = ["build", "--file", spec.dockerfile, "--tag", spec.tag];
			for (const [key, value] of sortedEntries(spec.args)) {
				args.push("--build-arg", `${key}=${value}`);
			}
			args.push(spec.contextDir);
			// Builds can legitimately take minutes; no default timeout unless configured.
			const result = await invoke(args, { timeoutMs: defaultTimeout });
			if (result.exitCode !== 0) {
				throw failed(args, result);
			}
		},
	};
}
