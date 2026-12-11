import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	DEFAULT_EGRESS_PROBE_URLS,
	buildGeneratedServerConfig,
	connectRemote,
	parseConnectTarget,
	parseGateEgressProbeUrls,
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
	/** Remote installed path -> sha256; absent means the file does not exist. */
	installedHashes?: Record<string, string>;
	/** Fail an rsync whose destination ends with `/<target>`. */
	rsyncFailure?: { target: string; stderr: string };
	/** Body returned for the relay gate config read (defaults to empty). */
	gateConfig?: string;
	/** cdn-cgi/trace body returned by the relay's openssl egress probe. */
	egressProbeStdout?: string;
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
			if (command === "rsync") {
				const destination = call.args.at(-1) ?? "";
				if (plan.rsyncFailure !== undefined && destination.endsWith(`/${plan.rsyncFailure.target}`)) {
					return exit(command, 23, plan.rsyncFailure.stderr);
				}
				return ok(command);
			}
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
			if (script.includes("OMP_GATE_CONFIG") && script.includes(".config/omp/gate/config.json")) {
				return ok(command, plan.gateConfig ?? "");
			}
			if (script.includes("openssl s_client")) {
				return plan.egressProbeStdout === undefined
					? exit(command, 1, "probe failed")
					: ok(command, plan.egressProbeStdout);
			}
			if (script.includes("sha256sum")) {
				const target = /sha256sum\s+([^\s'"]+)/.exec(script)?.[1] ?? "";
				if (target.startsWith("/usr/local/bin/")) {
					const installed = plan.installedHashes?.[target];
					return installed === undefined ? exit(command, 1, "") : ok(command, `${installed}  ${target}\n`);
				}
				const name = target.split("/").pop() ?? "";
				return ok(command, `${name === "omp-remote-tools" ? planToolsHash : binaryHash}  ${target}\n`);
			}
			if (script.includes("cat ") && script.includes("server.csr")) {
				return ok(command, "-----BEGIN CERTIFICATE REQUEST-----\nREMOTE-CSR\n-----END CERTIFICATE REQUEST-----\n");
			}
			return ok(command);
		},
	};
	return { runner, calls };
}

const planBinaryHash = createHash("sha256").update("fake-server-binary").digest("hex");
const planToolsHash = createHash("sha256").update("fake-tools-binary").digest("hex");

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
		return new Response(
			JSON.stringify({
				models: status < 400 ? [{ id: "model-a", provider: "openai-codex" }] : [],
			}),
			{
				status,
				headers: { "content-type": "application/json" },
			},
		);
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
	writeFile(join(root, "dist", "omp-remote-tools"), "fake-tools-binary", 0o755);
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
			"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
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
		installTools: false,
		installSidecar: false,
		skipIngressProbe: true,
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
	// A stage may emit several "start" substeps; the pipeline stage set is what matters.
	return [...new Set(result.stages.filter(event => event.status === "start").map(event => event.stage))];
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
			baseUrl: "https://relay.example:8443",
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

describe("buildGeneratedServerConfig egress", () => {
	const base = {
		id: "uk",
		tokenEnv: "OMP_REMOTE_CLIENT_TOKEN_UK",
		gatewayBaseUrl: "http://127.0.0.1:8787",
	};

	test("defaults to monitor and renders enforce + failClosed with the allow-list and probes", () => {
		const monitor = buildGeneratedServerConfig(base);
		expect(monitor).toContain("policy: monitor");
		expect(monitor).toContain("failClosed: false");
		expect(monitor).not.toContain("probeUrls:");

		const pinned = buildGeneratedServerConfig({
			...base,
			egress: {
				policy: "enforce",
				failClosed: true,
				allowed: ["203.0.113.7"],
				probeUrls: [DEFAULT_EGRESS_PROBE_URLS[0]],
			},
		});
		expect(pinned).toContain("policy: enforce");
		expect(pinned).toContain("failClosed: true");
		expect(pinned).toContain('- "203.0.113.7"');
		expect(pinned).toContain(`- "${DEFAULT_EGRESS_PROBE_URLS[0]}"`);
	});

	test("refuses an enforce section with no allow-list or probe URL", () => {
		expect(() =>
			buildGeneratedServerConfig({
				...base,
				egress: { policy: "enforce", failClosed: true },
			}),
		).toThrow("enforce egress requires");
	});

	test("parses gate probe URLs and rejects non-https or credential-bearing entries", () => {
		const urls = parseGateEgressProbeUrls(
			JSON.stringify({
				egress: {
					probeUrls: [
						"https://trace.example/cdn-cgi/trace",
						"http://insecure.example/trace",
						"https://user:pass@private.example/trace",
						"https://trace.example/cdn-cgi/trace",
					],
				},
			}),
		);
		expect(urls).toEqual(["https://trace.example/cdn-cgi/trace"]);
	});
});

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
			"https://relay.example/v1/pi/models",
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
			baseUrl: "https://relay.example",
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
				baseUrl: "https://relay.example",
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
			baseUrl: "https://old.example",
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

	test("--dry-run probes health and reports the local write without touching the relay", async () => {
		const fixture = makeFixture();
		const harness = attachHarness(fixture, {}, { dryRun: true, egress: "pin" });
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.dryRun).toBe(true);
		expect(result.remoteFile).toBeUndefined();
		expect(result.health).toMatchObject({ healthz: true, ready: true, models: 1 });
		expect(result.plan?.join("\n")).toContain("would write remotes/relay.example.json");
		expect(result.plan?.join("\n")).toContain("skipped in dry-run");
		expect(result.warnings.join("\n")).toContain("--egress pin applies only");
		expect(harness.fetch.calls.map(call => call.url)).toEqual([
			"https://relay.example/healthz",
			"https://relay.example/v1/pi/models",
		]);
		expect(existsSync(entryFile(fixture, "relay.example"))).toBe(false);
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
			baseUrl: "https://relay.example",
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
		expect(result.warnings.join("\n")).toContain("tools broker was not installed");
		const rsyncCalls = harness.calls.filter(call => call.command === "rsync");
		expect(rsyncCalls).toHaveLength(2);
		expect(rsyncCalls[0]!.args).toContain("-z");
		expect(rsyncCalls[1]!.args).toContain("-z");
		expect(rsyncCalls[0]!.args.join(" ")).toContain("ServerAliveInterval=30");
		// Uploads get the dedicated default (20 minutes), not the 5 s probe timeout.
		expect(rsyncCalls[0]!.options?.timeoutMs).toBe(20 * 60_000);
		const uploadMessages = result.stages
			.filter(event => event.stage === "upload")
			.map(event => event.message)
			.join("\n");
		expect(uploadMessages).toContain("uploading omp-remote (");
		expect(uploadMessages).toContain("omp-remote: sha256 verified");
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
		// Declarative upgrade rebuilds the env, preserving the tokens the
		// existing managed config references.
		expect(texts).toContain("client.env");
		expect(secondResult.warnings.join("\n")).toContain("client env was rebuilt");
	});

	test("rebuilds the client env on upgrade without dropping existing tokens", async () => {
		const fixture = makeFixture();
		const first = installHarness(fixture);
		expect((await connectRemote(first.options)).ok).toBe(true);

		const second = installHarness(
			fixture,
			{
				configExists: true,
				sshFailure: script =>
					script.includes("/etc/omp-remote/client-relay.env") && script.includes("cat ")
						? ok("ssh", "OMP_REMOTE_CLIENT_TOKEN_RELAY=old-model-token\nOMP_GATEWAY_TOKEN=gateway-kept\nOMP_REMOTE_TOOLS_CLIENT_TOKEN_RELAY=tools-kept\n")
						: undefined,
			},
			{},
			{ serverConfigFile: undefined },
		);
		const result = await connectRemote(second.options);
		expect(result.ok).toBe(true);
		const env = second.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("OMP_REMOTE_CLIENT_TOKEN_RELAY="));
		expect(env).toContain("OMP_GATEWAY_TOKEN=gateway-kept");
		expect(env).toContain("OMP_REMOTE_TOOLS_CLIENT_TOKEN_RELAY=tools-kept");
		expect(JSON.stringify(result)).not.toContain("gateway-kept");
	});

	test("generates a managed pi-native config on a first install", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { configExists: false }, {}, { serverConfigFile: undefined });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		expect(harness.calls.some(call => call.command === "rsync")).toBe(true);
		const configInputs = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string");
		const config = configInputs.find(value => value.includes("wire: pi-native"));
		expect(config).toBeDefined();
		expect(config).toContain("baseUrl: http://127.0.0.1:8787");
		expect(result.warnings.join("\n")).toContain("generated a managed pi-native forward config");
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(true);
	});

	test("installs loopback auth sidecars on a first install", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { configExists: false }, {}, {
			serverConfigFile: undefined,
			installSidecar: true,
			sidecarBinary: fixture.distBinary,
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const texts = harness.calls.map(scriptOf).join("\n");
		expect(texts).toContain("omp-sidecar-broker.service");
		expect(texts).toContain("omp-sidecar-gateway.service");
		expect(texts).toContain("systemctl enable --now omp-sidecar-broker");
		expect(texts).toContain("systemctl enable --now omp-sidecar-gateway");
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toContain("type: bearer");
		const env = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("OMP_GATEWAY_TOKEN="));
		expect(env).toBeDefined();
		expect(result.warnings.join("\n")).toContain("installed loopback auth-broker/auth-gateway sidecars");
	});

	test("installs the tools broker and enables the default-on bridge", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { configExists: false }, {}, {
			serverConfigFile: undefined,
			installTools: true,
			toolsBinary: join(fixture.root, "dist", "omp-remote-tools"),
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const texts = harness.calls.map(scriptOf).join("\n");
		expect(texts).toContain("omp-remote-tools.service");
		expect(texts).toContain("systemctl enable --now omp-remote-tools");
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toContain("tools:");
		expect(config).toContain("enabled: true");
		expect(config).toContain("upstreamUrl: ws://127.0.0.1:8789/v1/tools/bridge");
		const entry = await readRemoteEntry(entryFile(fixture, "relay"), { homeDir: fixture.env.HOME! });
		expect(entry.bridge).toMatchObject({
			enabled: true,
			url: "wss://relay.example/v1/tools/bridge",
		});
		expect(entry.bridge.tokenFile).toMatch(/tools\.token$/);
		expect(existsSync(entry.bridge.tokenFile!)).toBe(true);
	});

	test("stops before upload when public 443 does not reach the relay", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				sshFailure: script =>
					script.includes("setsid openssl s_server") ? ok("ssh", "12345\n") : undefined,
			},
			{},
			{
				serverConfigFile: undefined,
				skipIngressProbe: false,
				probeTcp: async () => {
					throw new Error("ECONNREFUSED");
				},
			},
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("ingress");
		expect(result.error).toContain("cloud security group");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
	});

	test("stops before upload when a first install cannot bind 443", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				sshFailure: script =>
					script.includes("ss -ltn") ? ok("ssh", "LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n") : undefined,
			},
			{},
			{ serverConfigFile: undefined },
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("install");
		expect(result.error).toContain("443");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
	});

	test("reuses an existing relay gateway token without exposing it", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				sshFailure: script =>
					script.includes(".omp/auth-gateway.token") ? ok("ssh", "gateway-secret-0123456789\n") : undefined,
			},
			{},
			{ serverConfigFile: undefined },
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toContain("type: bearer");
		expect(config).toContain("tokenEnv: OMP_GATEWAY_TOKEN");
		const env = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("OMP_REMOTE_CLIENT_TOKEN_RELAY="));
		expect(env).toContain("OMP_GATEWAY_TOKEN=gateway-secret-0123456789");
		expect(JSON.stringify(result)).not.toContain("gateway-secret-0123456789");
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

	test("compresses uploads and uses a dedicated, longer upload timeout", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, {}, { timeoutMs: 5000, uploadTimeoutMs: 90_000 });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const rsyncCalls = harness.calls.filter(call => call.command === "rsync");
		expect(rsyncCalls).toHaveLength(2);
		for (const call of rsyncCalls) {
			expect(call.args).toContain("-a");
			expect(call.args).toContain("-z");
			expect(call.options?.timeoutMs).toBe(90_000);
			expect(call.args.join(" ")).toContain("ServerAliveInterval=30");
		}
		const probe = harness.calls.find(call => call.command === "ssh" && scriptOf(call).includes("uname -s -m"));
		expect(probe?.options?.timeoutMs).toBe(5000);
	});

	test("reuses unchanged installed binaries instead of re-uploading them", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				installedHashes: {
					"/usr/local/bin/omp-remote": planBinaryHash,
					"/usr/local/bin/omp-remote-tools": planToolsHash,
				},
			},
			{},
			{
				serverConfigFile: undefined,
				installTools: true,
				toolsBinary: join(fixture.root, "dist", "omp-remote-tools"),
			},
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const rsyncCalls = harness.calls.filter(call => call.command === "rsync");
		// Only the profile templates still cross the network.
		expect(rsyncCalls).toHaveLength(1);
		expect(rsyncCalls[0]!.args.join(" ")).toContain(`${fixture.templatesDir}/`);
		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("cp /usr/local/bin/omp-remote ");
		expect(scripts).toContain("cp /usr/local/bin/omp-remote-tools ");
		const messages = result.stages
			.filter(event => event.stage === "upload")
			.map(event => event.message)
			.join("\n");
		expect(messages).toContain("installed copy already matches sha256");
		expect(messages).toContain("omp-remote-tools: sha256 verified");
	});

	test("names the failing file when an rsync upload fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				rsyncFailure: { target: "omp-remote-tools", stderr: "connection reset by peer" },
			},
			{},
			{
				serverConfigFile: undefined,
				installTools: true,
				toolsBinary: join(fixture.root, "dist", "omp-remote-tools"),
			},
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("upload");
		// The first binary went through; the error names the one that failed.
		expect(result.error).toContain("upload of omp-remote-tools failed");
		expect(result.error).toContain("connection reset by peer");
		expect(result.error).not.toContain("upload of omp-remote failed");
		expect(result.stages.some(event => event.stage === "upload" && event.status === "error")).toBe(true);
		expect(harness.calls.some(call => call.command === "openssl")).toBe(false);
	});

	test("generated systemd units allow AF_NETLINK for getifaddrs", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{ configExists: false },
			{},
			{
				serverConfigFile: undefined,
				installTools: true,
				toolsBinary: join(fixture.root, "dist", "omp-remote-tools"),
			},
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const writes = harness.calls.filter(
			call =>
				call.command === "ssh" &&
				typeof call.options?.stdin === "string" &&
				call.options.stdin.includes("[Service]"),
		);
		const relayUnit = writes.find(call => scriptOf(call).includes("/omp-remote.service"));
		const toolsUnit = writes.find(call => scriptOf(call).includes("/omp-remote-tools.service"));
		expect(relayUnit?.options?.stdin).toContain("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK");
		expect(toolsUnit?.options?.stdin).toContain("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK");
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
				baseUrl: "https://other.example",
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

	test("--egress pin discovers the relay egress IP and generates enforce + failClosed", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{ configExists: false, egressProbeStdout: "fl=123\nip=203.0.113.9\nloc=GB\n" },
			{},
			{ serverConfigFile: undefined, egress: "pin" },
		);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toBeDefined();
		expect(config).toContain("policy: enforce");
		expect(config).toContain("failClosed: true");
		expect(config).toContain('- "203.0.113.9"');
		expect(config).toContain(`- "${DEFAULT_EGRESS_PROBE_URLS[0]}"`);
		expect(result.warnings.join("\n")).not.toContain("could not be discovered");
		expect(result.warnings.join("\n")).toContain("egress is pinned to 203.0.113.9");

		const probe = harness.calls.find(call => call.command === "ssh" && scriptOf(call).includes("openssl s_client"));
		expect(probe).toBeDefined();
		expect(scriptOf(probe!)).toContain("chatgpt.com");
	});

	test("--egress pin falls back to monitor with a warning when discovery fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{ configExists: false },
			{},
			{ serverConfigFile: undefined, egress: "pin" },
		);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toContain("policy: monitor");
		expect(config).toContain("failClosed: false");
		expect(config).not.toContain("policy: enforce");
		const warnings = result.warnings.join("\n");
		expect(warnings).toContain("egress pin requested");
		expect(warnings).toContain("could not be discovered");
		expect(warnings).toContain("uses monitor");
	});

	test("--egress pin reuses the relay's gate probe URLs instead of a hardcoded endpoint", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				configExists: false,
				gateConfig: JSON.stringify({ egress: { probeUrls: ["https://gate.example/trace"] } }),
				egressProbeStdout: "ip=198.51.100.4\n",
			},
			{},
			{ serverConfigFile: undefined, egress: "pin" },
		);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		const config = harness.calls
			.map(call => call.options?.stdin)
			.filter((value): value is string => typeof value === "string")
			.find(value => value.includes("wire: pi-native"));
		expect(config).toContain("policy: enforce");
		expect(config).toContain('- "https://gate.example/trace"');
		expect(config).toContain('- "198.51.100.4"');
		expect(config).not.toContain(`- "${DEFAULT_EGRESS_PROBE_URLS[0]}"`);
		const probe = harness.calls.find(call => call.command === "ssh" && scriptOf(call).includes("openssl s_client"));
		expect(scriptOf(probe!)).toContain("gate.example");
	});

	test("--dry-run on a first install preflights and reports without mutating anything", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{ configExists: false, egressProbeStdout: "ip=203.0.113.9\n" },
			{},
			{
				serverConfigFile: undefined,
				egress: "pin",
				dryRun: true,
				skipIngressProbe: false,
			},
		);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.dryRun).toBe(true);
		expect(result.remoteFile).toBeUndefined();
		expect(result.health).toBeUndefined();
		expect(startStages(result)).toEqual(["ssh"]);
		const plan = result.plan?.join("\n") ?? "";
		expect(plan).toContain("first install");
		expect(plan).toContain("temporary listener");
		expect(plan).toContain("egress enforce + failClosed");
		expect(plan).toContain("skipped in dry-run");

		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(harness.calls.some(call => call.command === "openssl")).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("setsid openssl s_server"))).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("install -D"))).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("systemctl enable"))).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("mkdir -p /tmp/omp-connect"))).toBe(false);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay"))).toBe(false);
	});

	test("--dry-run on an upgrade keeps the read-only public 443 probe and skips installs", async () => {
		const fixture = makeFixture();
		const probes: Array<{ hostname: string; port: number }> = [];
		const harness = installHarness(
			fixture,
			{ configExists: true },
			{},
			{
				serverConfigFile: undefined,
				dryRun: true,
				skipIngressProbe: false,
				probeTcp: async input => {
					probes.push({ hostname: input.hostname, port: input.port });
				},
			},
		);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.dryRun).toBe(true);
		expect(probes).toEqual([{ hostname: "relay.example", port: 443 }]);
		const plan = result.plan?.join("\n") ?? "";
		expect(plan).toContain("would keep the existing /etc/omp-remote/config.yaml unchanged");
		expect(plan).toContain("public TCP probe reached it");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("install -D"))).toBe(false);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay"))).toBe(false);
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
		expect([...new Set(events.filter(event => event.status === "start").map(event => event.stage))]).toEqual([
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
