import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	connectRemote,
	parseConnectTarget,
	sanitizeRemoteId,
	type ConnectExecOptions,
	type ConnectExecResult,
	type ConnectFetch,
	type ConnectOptions,
	type ConnectRunner,
	type ConnectResult,
} from "../src/connect";
import { readRemoteEntry, writeRemoteEntryAtomic } from "../src/inventory";

// ---------------------------------------------------------------------------
// Fixture and fakes (no real ssh, rsync, network or relay)
// ---------------------------------------------------------------------------

interface RecordedCall {
	command: string;
	args: string[];
	options?: ConnectExecOptions;
}

interface FakePlan {
	resolvedHost?: string;
	uname?: string;
	configExists?: boolean;
	sudoOk?: boolean;
	requirePassword?: boolean;
	hostKeyFailure?: boolean;
	badChecksum?: boolean;
	serviceState?: string;
	sshFailure?: (script: string) => ConnectExecResult | undefined;
}

interface FakeFetchPlan {
	healthzStatus?: number;
	modelsStatus?: number;
	ready?: boolean;
	healthzError?: Error;
}

const encoder = new TextEncoder();

function ok(command: string, stdout = ""): ConnectExecResult {
	return { command, exitCode: 0, stdout, stderr: "" };
}

function exit(command: string, exitCode: number, stderr: string, stdout = ""): ConnectExecResult {
	return { command, exitCode, stdout, stderr };
}

function callText(call: RecordedCall): string {
	return [call.command, ...call.args].join(" ");
}

function scriptOf(call: RecordedCall): string {
	return call.args[call.args.length - 1] ?? "";
}

/** Local openssl fake: creates every requested `-out` file with dummy PEM. */
function fakeOpenSSL(command: string, args: string[]): ConnectExecResult {
	const outIndex = args.indexOf("-out");
	const out = outIndex >= 0 ? args[outIndex + 1] : undefined;
	if (out === undefined) return exit(command, 1, "missing -out");
	let content = "-----BEGIN CERTIFICATE-----\nFAKE-CERT\n-----END CERTIFICATE-----\n";
	if (args[0] === "genpkey") {
		content = "-----BEGIN PRIVATE KEY-----\nFAKE-KEY\n-----END PRIVATE KEY-----\n";
	} else if (args[0] === "req" && args.includes("-x509")) {
		content = "-----BEGIN CERTIFICATE-----\nFAKE-CA\n-----END CERTIFICATE-----\n";
	} else if (args[0] === "req") {
		content = "-----BEGIN CERTIFICATE REQUEST-----\nFAKE-CSR\n-----END CERTIFICATE REQUEST-----\n";
	}
	mkdirSync(dirname(out), { recursive: true });
	writeFileSync(out, content, { mode: 0o600 });
	chmodSync(out, 0o600);
	return ok(command);
}

function fakeRunner(plan: FakePlan = {}) {
	const calls: RecordedCall[] = [];
	const state = { passwordMode: false };
	const binaryHash = plan.badChecksum === true ? "0".repeat(64) : planBinaryHash;
	const runner: ConnectRunner = {
		async exec(command, args, options) {
			const call: RecordedCall = { command, args: [...args], options };
			calls.push(call);
			if (command === "openssl") return fakeOpenSSL(command, call.args);
			if (command === "rsync") return ok(command);
			if (options?.pty === true) {
				state.passwordMode = true;
				return ok(command);
			}
			if (command === "script") {
				state.passwordMode = true;
				return ok(command);
			}
			if (command !== "ssh") return ok(command);

			if (call.args[0] === "-G") {
				return ok(command, `hostname ${plan.resolvedHost ?? "relay.example"}\nuser deploy\nport 22\n`);
			}
			const script = scriptOf(call);
			if (script === "sh -c true") {
				if (plan.requirePassword === true && !state.passwordMode) {
					return exit(command, 255, "Permission denied (publickey,password).");
				}
				if (plan.hostKeyFailure === true) return exit(command, 255, "Host key verification failed.");
				return ok(command);
			}
			if (plan.sshFailure !== undefined) {
				const failure = plan.sshFailure(script);
				if (failure !== undefined) return failure;
			}
			if (script.includes("uname -s -m")) return ok(command, plan.uname ?? "Linux x86_64\n");
			if (script.includes("openssl version")) return ok(command, "OpenSSL 3.0.0 1 Jan 2024\n");
			if (script.includes("command -v systemctl")) return ok(command, "systemd 255\n");
			if (script.includes("$(id -un)")) return ok(command, "deploy\n/home/deploy\n");
			if (script.includes("sudo -n true")) {
				return plan.sudoOk === false ? exit(command, 1, "sudo: a password is required") : ok(command);
			}
			if (script.includes("test -f /etc/omp-remote/config.yaml")) {
				return plan.configExists === false ? exit(command, 1, "") : ok(command);
			}
			if (script.includes("systemctl is-active")) {
				return ok(command, plan.serviceState ?? "inactive\ndisabled\n");
			}
			if (script.includes("sha256sum"))
				return ok(command, `${binaryHash}  ${call.args[call.args.length - 2] ?? ""}\n`);
			if (script.includes("cat ") && script.includes("server.csr")) {
				return ok(command, "-----BEGIN CERTIFICATE REQUEST-----\nREMOTE-CSR\n-----END CERTIFICATE REQUEST-----\n");
			}
			return ok(command);
		},
	};
	return { runner, calls };
}

const planBinaryHash = createHash("sha256").update("fake-server-binary").digest("hex");

function fakeFetch(plan: FakeFetchPlan = {}) {
	const calls: Array<{ url: string; init?: RequestInit & { tls?: unknown } }> = [];
	const impl: ConnectFetch = async (url, init) => {
		calls.push({ url, init });
		if (url.endsWith("/healthz")) {
			if (plan.healthzError !== undefined) throw plan.healthzError;
			const status = plan.healthzStatus ?? 200;
			return new Response(
				JSON.stringify({ ok: status < 400, ready: plan.ready ?? true, version: "0.1.0", upstreams: [] }),
				{
					status,
					headers: { "content-type": "application/json" },
				},
			);
		}
		const status = plan.modelsStatus ?? 200;
		return new Response(JSON.stringify({ object: "list", data: status < 400 ? [{ id: "model-a" }] : [] }), {
			status,
			headers: { "content-type": "application/json" },
		});
	};
	return { impl, calls };
}

interface Fixture {
	root: string;
	home: string;
	env: Record<string, string | undefined>;
	distBinary: string;
	templatesDir: string;
	serverConfigFile: string;
	tokenFile: string;
	certFiles: { caFile: string; certFile: string; keyFile: string };
}

const fixtures: string[] = [];

afterEach(() => {
	for (const root of fixtures.splice(0)) rmSync(root, { recursive: true, force: true });
});

function writeFile(file: string, content: string, mode = 0o644): string {
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, content, { mode });
	chmodSync(file, mode);
	return file;
}

function makeFixture(): Fixture {
	const root = mkdtempSync(join(tmpdir(), "omp-connect-test-"));
	fixtures.push(root);
	const home = join(root, "remote-home");
	const env = { HOME: join(root, "user-home") };
	const distBinary = writeFile(join(root, "dist", "omp-remote"), "fake-server-binary", 0o755);
	const templatesDir = join(root, "templates");
	writeFile(
		join(templatesDir, "systemd", "omp-remote.service"),
		[
			"[Unit]",
			"Description=OMP remote-models server",
			"[Service]",
			"User=<omp-user>",
			"Environment=HOME=<service-home>",
			"ExecStart=<omp-remote-binary> serve --config /etc/omp-remote/config.yaml",
			"[Install]",
			"WantedBy=multi-user.target",
			"",
		].join("\n"),
	);
	const serverConfigFile = writeFile(
		join(root, "server-config.yaml"),
		["version: 1", "server:", '  listen: "0.0.0.0:443"', "upstreams: []", ""].join("\n"),
	);
	const certsDir = join(root, "certs");
	const certFiles = {
		caFile: writeFile(join(certsDir, "ca.pem"), "FAKE-CA-PEM\n"),
		certFile: writeFile(join(certsDir, "client.crt"), "FAKE-CLIENT-CERT\n"),
		keyFile: writeFile(join(certsDir, "client.key"), "FAKE-CLIENT-KEY\n", 0o600),
	};
	const tokenFile = writeFile(join(root, "attach-token"), "attach-token-1234567890\n", 0o600);
	return { root, home, env, distBinary, templatesDir, serverConfigFile, tokenFile, certFiles };
}

function installHarness(
	fixture: Fixture,
	plan: FakePlan = {},
	fetchPlan: FakeFetchPlan = {},
	extra: Partial<ConnectOptions> = {},
) {
	const fakes = fakeRunner(plan);
	const fetch = fakeFetch(fetchPlan);
	const options: ConnectOptions = {
		target: "relay",
		home: fixture.home,
		env: fixture.env,
		runner: fakes.runner,
		fetchImpl: fetch.impl,
		distBinary: fixture.distBinary,
		templatesDir: fixture.templatesDir,
		serverConfigFile: fixture.serverConfigFile,
		healthRetries: 0,
		healthRetryDelayMs: 0,
		timeoutMs: 5000,
		...extra,
	};
	return { ...fakes, fetch, options };
}

function attachHarness(fixture: Fixture, fetchPlan: FakeFetchPlan = {}, extra: Partial<ConnectOptions> = {}) {
	const fakes = fakeRunner();
	const fetch = fakeFetch(fetchPlan);
	const options: ConnectOptions = {
		target: "https://relay.example",
		home: fixture.home,
		env: fixture.env,
		runner: fakes.runner,
		fetchImpl: fetch.impl,
		tokenFile: fixture.tokenFile,
		certFiles: fixture.certFiles,
		timeoutMs: 5000,
		...extra,
	};
	return { ...fakes, fetch, options };
}

function startStages(result: ConnectResult): string[] {
	return result.stages.filter(event => event.status === "start").map(event => event.stage);
}

function entryFile(fixture: Fixture, id: string): string {
	return join(fixture.home, "remotes", `${id}.json`);
}

function readJson(file: string): Record<string, unknown> {
	return JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Target parsing
// ---------------------------------------------------------------------------

describe("parseConnectTarget", () => {
	test("classifies ssh aliases and user@host without reading ssh config", () => {
		expect(parseConnectTarget("relay-uk")).toMatchObject({
			kind: "ssh",
			destination: "relay-uk",
			alias: "relay-uk",
		});
		expect(parseConnectTarget("deploy@relay.example")).toMatchObject({
			kind: "ssh",
			destination: "deploy@relay.example",
			host: "relay.example",
			user: "deploy",
		});
	});

	test("normalizes https attach targets, including /v1 and an explicit port", () => {
		const target = parseConnectTarget("https://Relay.Example:8443/v1");
		expect(target).toMatchObject({
			kind: "attach",
			hostLabel: "relay.example:8443",
			hostname: "relay.example",
			port: 8443,
			origin: "https://relay.example:8443",
			baseUrl: "https://relay.example:8443/v1",
		});
	});

	test("rejects insecure or ambiguous attach URLs", () => {
		for (const target of [
			"http://relay.example",
			"ssh://relay.example",
			"https://user:pass@relay.example",
			"https://relay.example/v1?x=1",
			"https://relay.example/v1#frag",
			"https://relay.example/other",
		]) {
			expect(() => parseConnectTarget(target)).toThrow();
		}
	});

	test("rejects ssh targets that could become options or a second command", () => {
		for (const target of ["-oProxyCommand=evil", "relay host", "relay;reboot", "relay/example"]) {
			expect(() => parseConnectTarget(target)).toThrow();
		}
	});

	test("derives a path-safe id from host-ish seeds", () => {
		expect(sanitizeRemoteId("Relay.Example")).toBe("relay.example");
		expect(sanitizeRemoteId("deploy@relay.example")).toBe("deploy-relay.example");
		expect(() => sanitizeRemoteId("...")).toThrow(/path-safe/);
	});
});

// ---------------------------------------------------------------------------
// Attach path
// ---------------------------------------------------------------------------

describe("connectRemote attach", () => {
	test("verifies healthz + mTLS and writes the inventory entry without ssh", async () => {
		const fixture = makeFixture();
		const harness = attachHarness(fixture);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.mode).toBe("attach");
		expect(result.remoteId).toBe("relay.example");
		expect(result.provider).toBe("relay.example");
		expect(startStages(result)).toEqual(["health", "local"]);
		expect(result.health).toEqual({ healthz: true, ready: true, models: 1, serverVersion: "0.1.0" });
		expect(harness.calls).toEqual([]);
		expect(harness.fetch.calls.map(call => call.url)).toEqual([
			"https://relay.example/healthz",
			"https://relay.example/v1/models",
		]);
		const modelsCall = harness.fetch.calls[1]!;
		expect((modelsCall.init?.headers as Record<string, string>).authorization).toBe("Bearer attach-token-1234567890");
		expect(modelsCall.init?.tls).toBeDefined();

		const file = entryFile(fixture, "relay.example");
		expect(existsSync(file)).toBe(true);
		expect(statSync(file).mode & 0o777).toBe(0o600);
		const entry = await readRemoteEntry(file, { homeDir: fixture.env.HOME!, forceProvider: false });
		expect(entry).toMatchObject({
			id: "relay.example",
			provider: "relay.example",
			baseUrl: "https://relay.example/v1",
			tokenFile: fixture.tokenFile,
			tls: fixture.certFiles,
		});
		expect(JSON.stringify(result)).not.toContain("attach-token-1234567890");
		expect(result.remoteFile).toBe(file);
		expect(result.warnings.join("\n")).toContain("bridge.url and a tools token");
		expect(result.warnings.join("\n")).toContain("will not auto-connect");
	});

	test("is idempotent and preserves an existing bridge section", async () => {
		const fixture = makeFixture();
		await writeRemoteEntryAtomic(
			{
				id: "relay.example",
				provider: "relay.example",
				baseUrl: "https://relay.example/v1",
				tokenFile: fixture.tokenFile,
				tls: fixture.certFiles,
				bridge: { enabled: true, url: "wss://relay.example/v1/tools/bridge", tokenEnv: "TOOLS_TOKEN" },
			},
			{ home: fixture.home, env: fixture.env, forceProvider: false },
		);

		const harness = attachHarness(fixture);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const entry = await readRemoteEntry(entryFile(fixture, "relay.example"), { homeDir: fixture.env.HOME! });
		expect(entry.bridge).toMatchObject({
			enabled: true,
			url: "wss://relay.example/v1/tools/bridge",
			tokenEnv: "TOOLS_TOKEN",
		});
	});

	test("refuses to retarget an existing remote id", async () => {
		const fixture = makeFixture();
		const existing = {
			id: "relay",
			provider: "relay",
			baseUrl: "https://old.example/v1",
			tokenFile: fixture.tokenFile,
			tls: fixture.certFiles,
			bridge: { enabled: false },
		};
		await writeRemoteEntryAtomic(existing, { home: fixture.home, env: fixture.env });
		const before = readFileSync(entryFile(fixture, "relay"), "utf8");

		const harness = attachHarness(fixture, {}, { provider: "relay", target: "https://new.example" });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("existing-remote");
		expect(harness.fetch.calls).toEqual([]);
		expect(readFileSync(entryFile(fixture, "relay"), "utf8")).toBe(before);
	});

	test("writes nothing when healthz or mTLS rejects", async () => {
		const fixture = makeFixture();

		const unhealthy = attachHarness(fixture, { healthzError: new Error("connect ECONNREFUSED") });
		const first = await connectRemote(unhealthy.options);
		expect(first.ok).toBe(false);
		expect(first.errorCode).toBe("health");
		expect(existsSync(entryFile(fixture, "relay.example"))).toBe(false);

		const rejected = attachHarness(fixture, { modelsStatus: 401 });
		const second = await connectRemote(rejected.options);
		expect(second.ok).toBe(false);
		expect(second.errorCode).toBe("health");
		expect(second.error).toContain("mTLS or bearer token rejected");
		expect(existsSync(entryFile(fixture, "relay.example"))).toBe(false);
	});

	test("requires tokenFile and the full client certificate set", async () => {
		const fixture = makeFixture();
		const fetch = fakeFetch();
		const noToken = await connectRemote({
			target: "https://relay.example",
			home: fixture.home,
			env: fixture.env,
			runner: fakeRunner().runner,
			fetchImpl: fetch.impl,
			certFiles: fixture.certFiles,
		});
		expect(noToken.ok).toBe(false);
		expect(noToken.errorCode).toBe("invalid-target");

		const partialCerts = await connectRemote({
			target: "https://relay.example",
			home: fixture.home,
			env: fixture.env,
			runner: fakeRunner().runner,
			fetchImpl: fetch.impl,
			tokenFile: fixture.tokenFile,
			certFiles: { caFile: fixture.certFiles.caFile },
		});
		expect(partialCerts.ok).toBe(false);
		expect(partialCerts.errorCode).toBe("invalid-target");
	});

	test("reports unready upstreams as a warning, not a failure", async () => {
		const fixture = makeFixture();
		const harness = attachHarness(fixture, { ready: false });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		expect(result.health?.ready).toBe(false);
		expect(result.warnings.join("\n")).toContain("not ready");
	});

	test("warns about group-readable token/certificate files but still connects", async () => {
		const fixture = makeFixture();
		chmodSync(fixture.tokenFile, 0o644);
		chmodSync(fixture.certFiles.certFile, 0o644);
		const harness = attachHarness(fixture);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		const warnings = result.warnings.join("\n");
		expect(warnings).toMatch(/tokenFile "attach-token" has mode 644/);
		expect(warnings).toMatch(/certFiles\.certFile "client\.crt" has mode 644/);
		expect(result.errorCode).toBeUndefined();
	});
});

// ---------------------------------------------------------------------------
// Install path
// ---------------------------------------------------------------------------

describe("connectRemote install", () => {
	test("runs the staged pipeline, verifies the upload, and writes local state", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.mode).toBe("install");
		expect(startStages(result)).toEqual(["ssh", "upload", "certs", "install", "health", "local"]);
		expect(result.health).toEqual({ healthz: true, ready: true, models: 1, serverVersion: "0.1.0" });
		for (const stage of ["ssh", "upload", "certs", "install", "health", "local"]) {
			const events = result.stages.filter(event => event.stage === stage);
			expect(events.some(event => event.status === "start")).toBe(true);
			expect(events.some(event => event.status === "done")).toBe(true);
		}

		const file = entryFile(fixture, "relay");
		const entry = await readRemoteEntry(file, { homeDir: fixture.env.HOME! });
		expect(entry).toMatchObject({
			id: "relay",
			provider: "relay",
			baseUrl: "https://relay.example/v1",
			ssh: { alias: "relay" },
			tls: {
				caFile: join(fixture.home, "relay", "ca.pem"),
				certFile: join(fixture.home, "relay", "client.crt"),
				keyFile: join(fixture.home, "relay", "client.key"),
			},
			tokenFile: join(fixture.home, "relay", "model.token"),
		});
		expect(statSync(file).mode & 0o777).toBe(0o600);
		expect(statSync(join(fixture.home, "relay", "ca.key")).mode & 0o777).toBe(0o600);
		expect(statSync(join(fixture.home, "relay", "ca.pem")).mode & 0o777).toBe(0o600);
		expect(statSync(join(fixture.home, "relay", "client.crt")).mode & 0o777).toBe(0o600);
		expect(statSync(join(fixture.home, "relay", "model.token")).mode & 0o777).toBe(0o600);

		const texts = harness.calls.map(callText).join("\n");
		expect(texts).toContain("uname -s -m");
		expect(texts).toContain("openssl version");
		expect(texts).toContain("sudo -n true");
		// Every real ssh probe/exec pins the host key: an unknown key must fail
		// instead of being confirmed through the controlled PTY.
		const sshCalls = harness.calls.filter(call => call.command === "ssh" && call.args[0] !== "-G");
		expect(sshCalls.length).toBeGreaterThan(0);
		for (const call of sshCalls) {
			expect(call.args.join(" ")).toContain("-o StrictHostKeyChecking=yes");
		}
		expect(result.warnings.join("\n")).toContain("tool bridge needs bridge.url and a tools token");
		const rsyncCalls = harness.calls.filter(call => call.command === "rsync");
		expect(rsyncCalls).toHaveLength(2);
		expect(rsyncCalls[0]!.args.join(" ")).toContain("StrictHostKeyChecking=yes");
		expect(rsyncCalls[0]!.args).toContain(fixture.distBinary);
		expect(rsyncCalls[0]!.args.at(-1)).toMatch(/^relay:\/tmp\/omp-connect-relay-[0-9a-f]+\/omp-remote$/);
		expect(rsyncCalls[1]!.args).toContain(`${fixture.templatesDir}/`);
		expect(texts).toContain("install -D -m 0755");
		expect(texts).toContain("systemctl daemon-reload");
		expect(texts).toContain("systemctl enable omp-remote");
		expect(texts).toContain("systemctl restart omp-remote");
		expect(texts).toContain("cp -a /usr/local/bin/omp-remote");
		expect(texts).toMatch(/rm -rf \/tmp\/omp-connect-relay-/);

		const token = readFileSync(join(fixture.home, "relay", "model.token"), "utf8").trim();
		expect(token.length).toBeGreaterThanOrEqual(16);
		const argv = harness.calls.map(call => [call.command, ...call.args].join(" ")).join("\n");
		expect(argv).not.toContain(token);
		expect(JSON.stringify(result)).not.toContain(token);
		const envWrite = harness.calls.find(call => call.command === "ssh" && scriptOf(call).includes("client.env"));
		expect(envWrite?.options?.stdin).toContain(`OMP_REMOTE_CLIENT_TOKEN_RELAY=${token}`);
	});

	test("is idempotent: reuses the CA and bearer token on upgrade", async () => {
		const fixture = makeFixture();
		const first = installHarness(fixture);
		const firstResult = await connectRemote(first.options);
		expect(firstResult.ok).toBe(true);
		const caBefore = readFileSync(join(fixture.home, "relay", "ca.pem"), "utf8");
		const tokenBefore = readFileSync(join(fixture.home, "relay", "model.token"), "utf8");

		const second = installHarness(fixture, { configExists: true }, {}, { serverConfigFile: undefined });
		const secondResult = await connectRemote(second.options);
		expect(secondResult.ok).toBe(true);
		expect(readFileSync(join(fixture.home, "relay", "ca.pem"), "utf8")).toBe(caBefore);
		expect(readFileSync(join(fixture.home, "relay", "model.token"), "utf8")).toBe(tokenBefore);
		expect(secondResult.warnings.join("\n")).toContain("reused the existing /etc/omp-remote/config.yaml");
		const texts = second.calls.map(callText).join("\n");
		expect(texts.match(/install -D -m 0600/g)?.length ?? 0).toBe(2);
	});

	test("fails before upload when a first install has no server config", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { configExists: false }, {}, { serverConfigFile: undefined });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("missing-config");
		expect(result.error).toContain("serverConfigFile");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
	});

	test("rejects an unfilled server config before touching the relay", async () => {
		const fixture = makeFixture();
		const unfilled = writeFile(join(fixture.root, "unfilled.yaml"), 'baseUrl: "https://<gateway-host>/v1"\n');
		const harness = installHarness(fixture, {}, {}, { serverConfigFile: unfilled });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("missing-config");
		expect(result.error).toContain("placeholder");
		expect(harness.calls).toEqual([]);
	});

	test("never offers a password for an untrusted host key", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { hostKeyFailure: true });
		let passwordRequested = false;
		const result = await connectRemote(harness.options, {
			requestPassword: async () => {
				passwordRequested = true;
				return "should-not-be-used";
			},
		});
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("host-key");
		expect(result.error).toContain("ssh relay");
		expect(passwordRequested).toBe(false);
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(harness.calls.some(call => call.command === "script")).toBe(false);
	});

	test("uses the controlled PTY only as a password fallback and never leaks the password", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { requirePassword: true });
		const result = await connectRemote(harness.options, {
			requestPassword: async () => "s3cret-password",
		});
		expect(result.ok).toBe(true);
		const ptyCall = harness.calls.find(call => call.options?.pty === true);
		expect(ptyCall).toBeDefined();
		expect(ptyCall?.options?.stdin).toBe("s3cret-password\n");
		const masterCommand = callText(ptyCall!);
		expect(masterCommand).toContain("-o StrictHostKeyChecking=yes");
		expect(masterCommand).toContain("-o NumberOfPasswordPrompts=1");
		const argv = harness.calls.map(call => [call.command, ...call.args].join(" ")).join("\n");
		expect(argv).not.toContain("s3cret-password");
		expect(JSON.stringify(result)).not.toContain("s3cret-password");
		expect(harness.calls.some(call => callText(call).includes("-S ") && callText(call).includes("cm.sock"))).toBe(
			true,
		);
	});

	test("stops at an unsupported OS or architecture", async () => {
		const fixture = makeFixture();
		for (const uname of ["Darwin arm64\n", "Linux aarch64\n"]) {
			const harness = installHarness(fixture, { uname });
			const result = await connectRemote(harness.options);
			expect(result.ok).toBe(false);
			expect(result.errorCode).toBe("unsupported-host");
			expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		}
	});

	test("requires passwordless sudo before uploading anything", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { sudoOk: false });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("install");
		expect(result.error).toContain("passwordless sudo");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
	});

	test("rejects a checksum mismatch before certificates or install", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { badChecksum: true });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("upload");
		expect(result.error).toContain("checksum mismatch");
		expect(harness.calls.some(call => call.command === "openssl")).toBe(false);
		expect(harness.calls.map(callText).join("\n")).not.toContain("install -D");
		expect(existsSync(join(fixture.home, "relay", "model.token"))).toBe(false);
	});

	test("rolls back remote files and local state when health fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, { modelsStatus: 401 });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("health");
		expect(result.rolledBack).toBe(true);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay", "model.token"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay", "ca.key"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay", "ca.pem"))).toBe(false);

		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("exit $ok");
		expect(scripts).toContain("systemctl stop omp-remote");
		expect(scripts).toMatch(/rm -rf \/tmp\/omp-connect-relay-/);
	});

	test("rejects a provider name already owned by another remote", async () => {
		const fixture = makeFixture();
		await writeRemoteEntryAtomic(
			{
				id: "other",
				provider: "taken",
				baseUrl: "https://other.example/v1",
				tokenFile: fixture.tokenFile,
				tls: fixture.certFiles,
				bridge: { enabled: false },
			},
			{ home: fixture.home, env: fixture.env },
		);
		const harness = installHarness(fixture, {}, {}, { provider: "taken" });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("provider-conflict");
		expect(harness.calls).toEqual([]);
	});
});

describe("connectRemote progress and target forms", () => {
	test("records a user@host install verbatim and streams staged progress", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, {}, { target: "deploy@relay.example" });
		const events: Array<{ stage: string; status: string }> = [];
		const result = await connectRemote(harness.options, {
			onProgress: event => {
				events.push({ stage: event.stage, status: event.status });
			},
		});

		expect(result.ok).toBe(true);
		expect(result.remoteId).toBe("relay.example");
		const entry = await readRemoteEntry(entryFile(fixture, "relay.example"), {
			homeDir: fixture.env.HOME!,
		});
		expect(entry.ssh).toEqual({ host: "relay.example", user: "deploy" });
		expect(
			harness.calls.some(
				call => call.command === "ssh" && call.args[0] === "-G" && call.args[1] === "deploy@relay.example",
			),
		).toBe(true);
		expect(events.filter(event => event.status === "start").map(event => event.stage)).toEqual([
			"ssh",
			"upload",
			"certs",
			"install",
			"health",
			"local",
		]);
		expect(events.at(-1)).toEqual({ stage: "local", status: "done" });
	});

	test("a throwing progress callback cannot abort the connect", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture);
		const result = await connectRemote(harness.options, {
			onProgress: () => {
				throw new Error("ui is gone");
			},
		});
		expect(result.ok).toBe(true);
	});
});
