import { describe, expect, it } from "bun:test";
import type { DockerRunSpec } from "@oh-my-pi/omp-gate";
import {
	DockerCliError,
	GateCommandError,
	buildDockerRunArgs,
	createDockerRunner,
	parseDockerInspect,
} from "@oh-my-pi/omp-gate/host/docker";
import type {
	LauncherCommandResult,
	LauncherCommandRunOptions,
	LauncherCommandRunner,
} from "@oh-my-pi/omp-gate/host/docker";

class FakeCommandRunner implements LauncherCommandRunner {
	readonly calls: Array<{ argv: string[]; options?: LauncherCommandRunOptions }> = [];
	result: LauncherCommandResult = { exitCode: 0, stdout: "", stderr: "" };
	error: Error | null = null;

	async run(argv: readonly string[], options?: LauncherCommandRunOptions): Promise<LauncherCommandResult> {
		this.calls.push({ argv: [...argv], options });
		if (this.error) {
			throw this.error;
		}
		return this.result;
	}
}

const inspectJson = JSON.stringify([
	{
		Name: "/omp-gate-container",
		Id: "container-id",
		Image: "sha256:abcdef",
		Created: "2026-12-10T00:00:00.000Z",
		Config: {
			Image: "omp-gate:0123456789abcdef",
			Labels: { "omp.gate.managed": "true" },
		},
		State: { Status: "running", Running: true },
		NetworkSettings: {
			Ports: {
				"3128/tcp": [{ HostIp: "127.0.0.1", HostPort: "3128" }],
			},
		},
	},
]);

describe("docker cli adapter", () => {
	it("builds deterministic docker run arguments", () => {
		const spec: DockerRunSpec = {
			name: "omp-gate-container",
			image: "omp-gate:tag",
			detach: true,
			readOnly: true,
			noNewPrivileges: true,
			capDrop: ["ALL"],
			ports: [{ hostIp: "127.0.0.1", hostPort: 3128, containerPort: 3128 }],
			env: { ZED: "2", ALPHA: "1" },
			labels: { zebra: "z", alpha: "a" },
			mounts: [
				{ source: "/host/config", target: "/run/config", readOnly: true },
				{ source: "/host/state", target: "/run/state" },
			],
			extraArgs: ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"],
		};

		const args = buildDockerRunArgs(spec);
		expect(args.slice(0, 5)).toEqual(["run", "--detach", "--name", "omp-gate-container", "--read-only"]);
		expect(args).toContain("--security-opt");
		expect(args).toContain("no-new-privileges");
		expect(args).toContain("--cap-drop");
		expect(args).toContain("ALL");
		expect(args.indexOf("ALPHA=1")).toBeLessThan(args.indexOf("ZED=2"));
		expect(args).toContain("alpha=a");
		expect(args.indexOf("--env")).toBeLessThan(args.indexOf("--label"));
		expect(args).toContain("/host/config:/run/config:ro");
		expect(args).toContain("/host/state:/run/state");
		expect(args).toContain("127.0.0.1:3128:3128");
		expect(args).toContain("net.ipv6.conf.all.disable_ipv6=1");
		expect(args.slice(-1)).toEqual(["omp-gate:tag"]);
	});

	it("parses docker inspect output", () => {
		const info = parseDockerInspect("omp-gate-container", inspectJson);
		expect(info).toEqual({
			name: "omp-gate-container",
			id: "container-id",
			image: "omp-gate:0123456789abcdef",
			state: "running",
			running: true,
			createdAt: "2026-12-10T00:00:00.000Z",
			ports: [{ hostIp: "127.0.0.1", hostPort: 3128, containerPort: 3128 }],
			labels: { "omp.gate.managed": "true" },
		});
	});

	it("invokes docker with structured argv", async () => {
		const command = new FakeCommandRunner();
		const runner = createDockerRunner({ dockerPath: "docker-test", commandRunner: command });

		command.result = { exitCode: 0, stdout: "27.0.0\n", stderr: "" };
		expect(await runner.version()).toBe("27.0.0");
		expect(command.calls[0].argv).toEqual(["docker-test", "version", "--format", "{{.Server.Version}}"]);

		command.result = { exitCode: 0, stdout: inspectJson, stderr: "" };
		const info = await runner.inspect("omp-gate-container");
		expect(info?.image).toBe("omp-gate:0123456789abcdef");
		expect(command.calls[1].argv).toEqual(["docker-test", "inspect", "--type", "container", "omp-gate-container"]);

		command.result = { exitCode: 1, stdout: "", stderr: "Error: No such container: missing" };
		expect(await runner.inspect("missing")).toBeNull();

		command.result = { exitCode: 1, stdout: "", stderr: "Cannot connect to the Docker daemon" };
		await expect(runner.inspect("missing")).rejects.toBeInstanceOf(DockerCliError);

		command.result = { exitCode: 0, stdout: "sha256:container\n", stderr: "" };
		expect(await runner.run({ name: "gate", image: "img", env: { A: "1" }, labels: { b: "2" } })).toBe(
			"sha256:container",
		);
		expect(command.calls[command.calls.length - 1].argv).toContain("--env");

		command.result = { exitCode: 1, stdout: "", stderr: "boom" };
		await expect(runner.run({ name: "gate", image: "img" })).rejects.toMatchObject({
			code: "command_failed",
			exitCode: 1,
		});
	});

	it("checks images and builds with build args", async () => {
		const command = new FakeCommandRunner();
		const runner = createDockerRunner({ dockerPath: "docker-test", commandRunner: command });

		command.result = { exitCode: 0, stdout: "[]", stderr: "" };
		expect(await runner.imageExists("omp-gate:tag")).toBe(true);
		expect(command.calls[0].argv).toEqual(["docker-test", "image", "inspect", "omp-gate:tag"]);

		command.result = { exitCode: 1, stdout: "", stderr: "Error: No such image: omp-gate:tag" };
		expect(await runner.imageExists("omp-gate:tag")).toBe(false);

		command.result = { exitCode: 1, stdout: "", stderr: "permission denied" };
		await expect(runner.imageExists("omp-gate:tag")).rejects.toBeInstanceOf(DockerCliError);

		command.result = { exitCode: 0, stdout: "", stderr: "" };
		await runner.build({
			contextDir: "/ctx",
			dockerfile: "/ctx/Dockerfile",
			tag: "omp-gate:tag",
			args: { ZED: "2", BUN_IMAGE: "oven/bun:test" },
		});
		expect(command.calls[command.calls.length - 1].argv).toEqual([
			"docker-test",
			"build",
			"--file",
			"/ctx/Dockerfile",
			"--tag",
			"omp-gate:tag",
			"--build-arg",
			"BUN_IMAGE=oven/bun:test",
			"--build-arg",
			"ZED=2",
			"/ctx",
		]);
	});

	it("returns exec exit codes and treats missing containers as idempotent", async () => {
		const command = new FakeCommandRunner();
		const runner = createDockerRunner({ commandRunner: command });

		command.result = { exitCode: 3, stdout: "out", stderr: "err" };
		expect(await runner.exec("gate", ["true"])).toEqual({ exitCode: 3, stdout: "out", stderr: "err" });

		command.result = { exitCode: 1, stdout: "", stderr: "Error: No such container: gate" };
		await runner.stop("gate");
		await runner.remove("gate", { force: true });

		command.result = { exitCode: 0, stdout: "boot\n", stderr: "warn\n" };
		expect(await runner.logs("gate", { tail: 10 })).toBe("boot\nwarn");
		expect(command.calls[command.calls.length - 1].argv).toEqual(["docker", "logs", "--tail", "10", "gate"]);
	});

	it("maps spawn failures to docker_unavailable", async () => {
		const command = new FakeCommandRunner();
		command.error = new GateCommandError("spawn_failed", "docker not found");
		const runner = createDockerRunner({ commandRunner: command });
		await expect(runner.version()).rejects.toMatchObject({ code: "docker_unavailable" });
	});
});
