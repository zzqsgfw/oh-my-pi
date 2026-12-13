import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { parseRelayArgs, RelayUsageError, resolveRelayHome, runRelayCli } from "../src/relay/cli";

const relayEntry = path.resolve(import.meta.dir, "../src/relay/cli.ts");
const packageDir = path.resolve(import.meta.dir, "..");
const scratch = mkdtempSync(path.join(tmpdir(), "omp-relay-cli-"));
const fakeAuth = path.join(scratch, "fake-omp-auth.sh");

// Records argv and HOME, then exits with RELAY_TEST_EXIT_CODE so the relay's
// exit-code passthrough can be checked. Uses /bin/sh only; no network.
writeFileSync(
	fakeAuth,
	[
		"#!/bin/sh",
		"{",
		"  printf 'ARG %s\\n' \"$@\"",
		"  printf 'HOME %s\\n' \"$HOME\"",
		'} > "$RELAY_TEST_CAPTURE"',
		'exit "${RELAY_TEST_EXIT_CODE:-0}"',
		"",
	].join("\n"),
	"utf8",
);
chmodSync(fakeAuth, 0o755);

afterAll(() => {
	rmSync(scratch, { recursive: true, force: true });
});

interface RelayRun {
	code: number;
	stdout: string;
	stderr: string;
}

async function runRelay(argv: string[], env: Record<string, string> = {}): Promise<RelayRun> {
	const proc = Bun.spawn({
		cmd: [process.execPath, relayEntry, ...argv],
		cwd: packageDir,
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
		env: { PATH: process.env.PATH ?? "/usr/bin:/bin", ...env },
	});
	const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
	return { code: await proc.exited, stdout, stderr };
}

function readCapture(file: string): { argv: string[]; home: string } {
	const capture = { argv: [] as string[], home: "" };
	for (const line of readFileSync(file, "utf8").split("\n")) {
		if (line.startsWith("ARG ")) capture.argv.push(line.slice("ARG ".length));
		else if (line.startsWith("HOME ")) capture.home = line.slice("HOME ".length);
	}
	return capture;
}

function usageError(argv: string[]): RelayUsageError {
	try {
		parseRelayArgs(argv);
	} catch (error) {
		if (error instanceof RelayUsageError) return error;
		throw error;
	}
	throw new Error(`expected a usage error for ${JSON.stringify(argv)}`);
}

function writeManifest(name: string, content: string): string {
	const file = path.join(scratch, name);
	writeFileSync(file, content, "utf8");
	return file;
}

describe("parseRelayArgs", () => {
	test("dispatches edge with forwarded argv", () => {
		expect(parseRelayArgs(["edge", "--config", "/etc/omp-relay/config.yaml"])).toEqual({
			kind: "edge",
			argv: ["--config", "/etc/omp-relay/config.yaml"],
		});
		expect(parseRelayArgs(["edge"])).toEqual({ kind: "edge", argv: [] });
	});

	test("dispatches tools with forwarded argv", () => {
		expect(parseRelayArgs(["tools", "--config=/etc/omp-relay/tools.json"])).toEqual({
			kind: "tools",
			argv: ["--config=/etc/omp-relay/tools.json"],
		});
	});

	test("treats no arguments and help flags as help", () => {
		expect(parseRelayArgs([])).toEqual({ kind: "help" });
		expect(parseRelayArgs(["--help"])).toEqual({ kind: "help" });
		expect(parseRelayArgs(["-h"])).toEqual({ kind: "help" });
		expect(parseRelayArgs(["help"])).toEqual({ kind: "help" });
	});

	test("maps login to omp-auth login with provider and extra args", () => {
		expect(parseRelayArgs(["login", "openai-codex"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "openai-codex"],
		});
		expect(parseRelayArgs(["login", "google.gemini", "--device"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "google.gemini", "--device"],
		});
	});

	test("forwards login --control in either position", () => {
		expect(parseRelayArgs(["login", "--control", "anthropic"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "--control", "anthropic"],
		});
		expect(parseRelayArgs(["login", "anthropic", "--control"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "anthropic", "--control"],
		});
		expect(parseRelayArgs(["auth", "login", "--control", "anthropic"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "--control", "anthropic"],
		});
		expect(parseRelayArgs(["auth", "login", "anthropic", "--control"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "anthropic", "--control"],
		});
	});

	test("allows only broker/gateway/login under auth and strips the auth prefix", () => {
		expect(parseRelayArgs(["auth", "broker", "--bind=127.0.0.1:8788"])).toEqual({
			kind: "exec-auth",
			argv: ["broker", "--bind=127.0.0.1:8788"],
		});
		expect(parseRelayArgs(["auth", "gateway", "--bind=127.0.0.1:8787"])).toEqual({
			kind: "exec-auth",
			argv: ["gateway", "--bind=127.0.0.1:8787"],
		});
		expect(parseRelayArgs(["auth", "login", "anthropic"])).toEqual({
			kind: "exec-auth",
			argv: ["login", "anthropic"],
		});
		expect(usageError(["auth", "import", "creds.json"]).message).toContain('"import" is not allowed');
		expect(usageError(["auth", "logout"]).message).toContain('"logout" is not allowed');
		expect(usageError(["auth"]).message).toContain("auth requires one of: broker, gateway, login");
	});

	test("rejects unknown commands and missing/invalid providers", () => {
		expect(usageError(["bogus"]).message).toContain("unknown command: bogus");
		expect(usageError(["login"]).message).toContain("login requires a provider");
		expect(usageError(["login", "bad/provider"]).message).toContain("invalid provider");
		expect(usageError(["login", "bad provider"]).message).toContain("invalid provider");
		expect(usageError(["auth", "login", "../escape"]).message).toContain("invalid provider");
	});
});

describe("resolveRelayHome", () => {
	const manifest = writeManifest("manifest.json", JSON.stringify({ service: { home: "/var/lib/omp-relay" } }));

	test("prefers OMP_RELAY_HOME", () => {
		expect(resolveRelayHome({ OMP_RELAY_HOME: " /srv/relay-home ", HOME: "/home/user" }, manifest)).toBe(
			"/srv/relay-home",
		);
	});

	test("uses service.home from the install manifest", () => {
		expect(resolveRelayHome({ HOME: "/home/user" }, manifest)).toBe("/var/lib/omp-relay");
	});

	test("falls back to the inherited HOME", () => {
		expect(resolveRelayHome({ HOME: "/home/user" }, path.join(scratch, "missing.json"))).toBe("/home/user");
		expect(resolveRelayHome({ HOME: "/home/user" }, writeManifest("bad.json", "not json"))).toBe("/home/user");
		expect(resolveRelayHome({ HOME: "/home/user" }, writeManifest("empty.json", '{"service":{}}'))).toBe(
			"/home/user",
		);
		expect(resolveRelayHome({}, path.join(scratch, "missing.json"))).toBeUndefined();
	});
});

describe("omp-auth exec", () => {
	test("forwards login argv and OMP_RELAY_HOME to the child", async () => {
		const capture = path.join(scratch, "capture-login.txt");
		const relayHome = path.join(scratch, "relay-home");
		const result = await runRelay(["login", "openai-codex", "--device"], {
			OMP_AUTH_BIN: fakeAuth,
			OMP_RELAY_HOME: relayHome,
			RELAY_TEST_CAPTURE: capture,
		});
		expect(result.code).toBe(0);
		expect(readCapture(capture)).toEqual({ argv: ["login", "openai-codex", "--device"], home: relayHome });
	});

	test("forwards auth broker argv without the relay prefix", async () => {
		const capture = path.join(scratch, "capture-auth.txt");
		const relayHome = path.join(scratch, "relay-home-auth");
		const result = await runRelay(["auth", "broker", "--bind=127.0.0.1:8788"], {
			OMP_AUTH_BIN: fakeAuth,
			OMP_RELAY_HOME: relayHome,
			RELAY_TEST_CAPTURE: capture,
		});
		expect(result.code).toBe(0);
		expect(readCapture(capture)).toEqual({ argv: ["broker", "--bind=127.0.0.1:8788"], home: relayHome });
	});

	test("passes the child exit code through", async () => {
		const capture = path.join(scratch, "capture-exit.txt");
		const result = await runRelay(["login", "google"], {
			OMP_AUTH_BIN: fakeAuth,
			OMP_RELAY_HOME: path.join(scratch, "relay-home-exit"),
			RELAY_TEST_CAPTURE: capture,
			RELAY_TEST_EXIT_CODE: "7",
		});
		expect(result.code).toBe(7);
		expect(readCapture(capture).argv).toEqual(["login", "google"]);
	});

	test("reports a missing omp-auth binary clearly", async () => {
		const result = await runRelay(["login", "google"], {
			OMP_AUTH_BIN: path.join(scratch, "does-not-exist"),
		});
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("omp-auth binary not found");
		expect(result.stderr).toContain("OMP_AUTH_BIN");
	});

	test("rejects invalid providers and disallowed auth subcommands before spawning", async () => {
		const capture = path.join(scratch, "capture-rejected.txt");
		const env = { OMP_AUTH_BIN: fakeAuth, RELAY_TEST_CAPTURE: capture };

		const invalidProvider = await runRelay(["login", "bad/provider"], env);
		expect(invalidProvider.code).toBe(2);
		expect(invalidProvider.stderr).toContain("invalid provider");
		expect(existsSync(capture)).toBe(false);

		const disallowed = await runRelay(["auth", "import", "creds.json"], env);
		expect(disallowed.code).toBe(2);
		expect(disallowed.stderr).toContain('"import" is not allowed');
		expect(existsSync(capture)).toBe(false);
	});

	test("prints usage for --help", async () => {
		const result = await runRelay(["--help"]);
		expect(result.code).toBe(0);
		expect(result.stdout).toContain("usage: omp-relay");
		expect(result.stdout).toContain("OMP_AUTH_BIN");
	});
});

describe("in-process dispatch", () => {
	test("edge hands argv to the server CLI", async () => {
		const result = await runRelay(["edge"], { OMP_REMOTE_CONFIG: "" });
		expect(result.code).toBe(2);
		expect(result.stderr).toContain("usage: omp-relay edge --config");
	});

	test("tools hands argv to the broker CLI", async () => {
		const result = await runRelay(["tools"]);
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("OMP_REMOTE_TOOLS_CONFIG is not set");
	});
});

// Keep runRelayCli exercised at the API level too: usage errors reject with
// the typed error, and help resolves without starting a server.
describe("runRelayCli", () => {
	test("resolves help without side effects", async () => {
		await expect(runRelayCli(["--help"])).resolves.toBe(0);
	});

	test("rejects misuse with RelayUsageError", async () => {
		await expect(runRelayCli(["login", "bad/provider"])).rejects.toBeInstanceOf(RelayUsageError);
	});
});
