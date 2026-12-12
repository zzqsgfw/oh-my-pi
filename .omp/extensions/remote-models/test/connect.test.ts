import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	ADDON_FILENAME,
	ADDON_VERSION,
	DEFAULT_EGRESS_PROBE_URLS,
	allocatePorts,
	buildGeneratedServerConfig,
	choosePorts,
	connectRemote,
	extractManagedEgressBlock,
	parseConnectTarget,
	parseGateEgressProbeUrls,
	parseListeningPorts,
	parseRemoteManifest,
	portsFromExistingFiles,
	sanitizeRemoteId,
	type ConnectExecOptions,
	type ConnectExecResult,
	type ConnectFetch,
	type ConnectOptions,
	type ConnectRunner,
	type ConnectResult,
	type TransferProgress,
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

interface LegacyPlan {
	v6Units?: string[];
	optUnits?: string[];
	files?: string[];
	fragmentPaths?: Record<string, string>;
	failBackup?: boolean;
	failStop?: boolean;
}

interface FakePlan {
	resolvedHost?: string;
	uname?: string;
	group?: string;
	requirePassword?: boolean;
	hostKeyFailure?: boolean;
	badChecksum?: boolean;
	sshFailure?: (script: string) => ConnectExecResult | undefined;
	/** Remote installed path -> sha256; absent means the file does not exist. */
	installedHashes?: Record<string, string>;
	/** Fail an rsync whose destination ends with `/<target>`. */
	rsyncFailure?: { target: string; stderr: string };
	/** Emit rsync progress2 chunks through options.onOutput. */
	rsyncProgress?: boolean;
	/** Delay each fake rsync so concurrency can be observed. */
	rsyncDelayMs?: number;
	/** Body returned for the relay gate config read (defaults to empty). */
	gateConfig?: string;
	/** cdn-cgi/trace body returned by the relay's openssl egress probe. */
	egressProbeStdout?: string;
	/** Loopback ports currently listening (plus optional 443). */
	listeningPorts?: number[];
	manifest?: Record<string, unknown>;
	configExists?: boolean;
	configText?: string;
	toolsConfigText?: string;
	envs?: { auth?: Record<string, string>; edge?: Record<string, string>; tools?: Record<string, string> };
	brokerToken?: string;
	serviceActive?: string[];
	serviceEnabled?: string[];
	legacy?: LegacyPlan;
	healthzExit?: number;
}

interface FakeFetchPlan {
	healthzStatus?: number;
	modelsStatus?: number;
	ready?: boolean;
	healthzError?: Error;
}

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

const relayHash = createHash("sha256").update("fake-relay-binary").digest("hex");
const authHash = createHash("sha256").update("fake-auth-binary").digest("hex");
const addonHash = createHash("sha256").update("fake-addon").digest("hex");

function envFile(values: Record<string, string>): string {
	return `${Object.entries(values)
		.map(([name, value]) => `${name}=${value}`)
		.join("\n")}\n`;
}

function fakeRunner(plan: FakePlan = {}) {
	const calls: RecordedCall[] = [];
	const stats = { activeRsync: 0, maxActiveRsync: 0 };
	const state = { passwordMode: false };
	const listening = plan.listeningPorts ?? [];
	const installedHash = (target: string): string | undefined => {
		if (plan.installedHashes?.[target] !== undefined) return plan.installedHashes[target];
		// Installed paths only have a hash when the plan says so; staged paths
		// always answer with the local artifact hash.
		if (target.startsWith("/usr/local/bin/") || target.startsWith("/var/lib/omp-relay/")) return undefined;
		const name = target.split("/").pop();
		if (name === "omp-relay") return relayHash;
		if (name === "omp-auth") return authHash;
		if (name === "pi_natives.linux-x64.node") return addonHash;
		return undefined;
	};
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
				stats.activeRsync++;
				stats.maxActiveRsync = Math.max(stats.maxActiveRsync, stats.activeRsync);
				try {
					if (plan.rsyncDelayMs !== undefined) await Bun.sleep(plan.rsyncDelayMs);
					if (plan.rsyncProgress === true) {
						options?.onOutput?.("stdout", "  1,024  50%   1.0MB/s\r");
						options?.onOutput?.("stdout", "  2,048 100%   1.0MB/s\r");
					}
					return ok(command);
				} finally {
					stats.activeRsync--;
				}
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
			if (script.includes("sudo -n true")) return ok(command);
			if (script.includes("id -gn")) return ok(command, `${plan.group ?? "deploy"}\n`);

			// -- read-only relay state ---------------------------------------
			if (script.includes("cat /etc/omp-relay/install.json")) {
				return ok(command, plan.manifest === undefined ? "" : JSON.stringify(plan.manifest));
			}
			if (script.includes("cat /etc/omp-relay/config.yaml")) {
				return ok(command, plan.configText ?? "");
			}
			if (script.includes("cat /etc/omp-relay/tools.json")) {
				return ok(command, plan.toolsConfigText ?? "");
			}
			if (script.includes("cat /etc/omp-relay/auth.env")) {
				return ok(command, envFile(plan.envs?.auth ?? {}));
			}
			if (script.includes("cat /etc/omp-relay/edge.env")) {
				return ok(command, envFile(plan.envs?.edge ?? {}));
			}
			if (script.includes("cat /etc/omp-relay/tools.env")) {
				return ok(command, envFile(plan.envs?.tools ?? {}));
			}
			if (script.includes("cat /var/lib/omp-relay/.omp/auth-broker.token")) {
				return ok(command, plan.brokerToken ?? "");
			}
			if (script.includes("test -f /etc/omp-relay/config.yaml")) {
				return plan.configExists === true ? ok(command) : exit(command, 1, "");
			}
			if (script.includes("systemctl is-active --quiet")) {
				const units = script.match(/for u in ([^;]+);/)?.[1]?.trim().split(/\s+/) ?? [];
				return ok(
					command,
					units
						.map(
							unit =>
								`${unit} ${plan.serviceActive?.includes(unit) ? "active" : "inactive"} ${
									plan.serviceEnabled?.includes(unit) ? "enabled" : "disabled"
								}`,
						)
						.join("\n") + "\n",
				);
			}

			// -- legacy discovery --------------------------------------------
			if (script.includes("/usr/local/bin/omp-remote") && script.includes("systemctl cat")) {
				return ok(command, `${(plan.legacy?.v6Units ?? []).join("\n")}\n`);
			}
			if (script.includes("/opt/omp-uk/") && script.includes("grep -lE")) {
				return ok(command, `${(plan.legacy?.optUnits ?? []).join("\n")}\n`);
			}
			if (script.includes("[ -d /etc/omp-remote ]")) {
				return ok(command, (plan.legacy?.files ?? []).map(file => `file ${file}`).join("\n") + "\n");
			}
			if (script.includes("systemctl show -p FragmentPath")) {
				const units = script.match(/for u in ([^;]+);/)?.[1]?.trim().split(/\s+/) ?? [];
				return ok(
					command,
					units
						.filter(unit => plan.legacy?.fragmentPaths?.[unit] !== undefined)
						.map(unit => `${unit} ${plan.legacy!.fragmentPaths![unit]}`)
						.join("\n") + "\n",
				);
			}
			if (script.includes("tar -C / -czf")) {
				if (plan.legacy?.failBackup === true) return exit(command, 1, "tar: write failed");
				return ok(command);
			}
			if (script.includes("systemctl disable --now") && !script.includes("omp-relay-tools")) {
				if (plan.legacy?.failStop === true) return exit(command, 1, "systemctl: unit is masked");
				return ok(command);
			}
			if (script.includes("ss -ltn") && script.includes("grep -Eq '[.:]443")) {
				return ok(command, listening.includes(443) ? "busy\n" : "free\n");
			}
			if (script.includes("ss -Hltn") || script.includes("netstat -ltn")) {
				return ok(
					command,
					listening.map(port => `LISTEN 0 4096 127.0.0.1:${port} 0.0.0.0:*`).join("\n") + "\n",
				);
			}
			if (script.includes("sha256sum")) {
				const target = /sha256sum\s+([^\s'"]+)/.exec(script)?.[1] ?? "";
				if (plan.badChecksum === true && target.includes("/tmp/omp-connect")) {
					return ok(command, `${"0".repeat(64)}  ${target}\n`);
				}
				const hash = installedHash(target);
				return hash === undefined ? exit(command, 1, "") : ok(command, `${hash}  ${target}\n`);
			}
			if (script.includes("setsid openssl s_server")) return ok(command, "12345\n");
			if (script.includes("while [ $i -lt 100 ]")) return ok(command);
			if (script.includes("OMP_GATE_CONFIG")) return ok(command, plan.gateConfig ?? "");
			if (script.includes("openssl s_client")) {
				return plan.egressProbeStdout === undefined
					? exit(command, 1, "probe failed")
					: ok(command, plan.egressProbeStdout);
			}
			if (script.includes("http://127.0.0.1:") && script.includes("/healthz")) {
				const code = plan.healthzExit ?? 0;
				return code === 0 ? ok(command, '{"ok":true}\n') : exit(command, code, "unhealthy");
			}
			if (script.includes("cat ") && script.includes("server.csr")) {
				return ok(command, "-----BEGIN CERTIFICATE REQUEST-----\nREMOTE-CSR\n-----END CERTIFICATE REQUEST-----\n");
			}
			return ok(command);
		},
	};
	return { runner, calls, stats };
}

function fakeFetch(plan: FakeFetchPlan = {}) {
	const calls: Array<{ url: string; init?: RequestInit & { tls?: unknown } }> = [];
	const impl: ConnectFetch = async (url, init) => {
		calls.push({ url, init });
		const tls = init?.tls as { ca?: unknown; cert?: unknown; key?: unknown } | undefined;
		// Mirrors server.tls.requireClientCert: no client certificate → handshake fails.
		if (tls !== undefined && (tls.cert === undefined || tls.key === undefined)) {
			throw new Error("handshake failed: client certificate required");
		}
		const authorization = (init?.headers as Record<string, string> | undefined)?.authorization;
		if (url.endsWith("/healthz")) {
			if (plan.healthzError !== undefined) throw plan.healthzError;
			const status = plan.healthzStatus ?? 200;
			return new Response(
				JSON.stringify({ ok: status < 400, ready: plan.ready ?? true, version: "0.1.0", upstreams: [] }),
				{ status, headers: { "content-type": "application/json" } },
			);
		}
		if (authorization === "Bearer invalid-token") {
			return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
		}
		const status = plan.modelsStatus ?? 200;
		return new Response(
			JSON.stringify({
				models: status < 400 ? [{ id: "model-a", provider: "openai-codex" }] : [],
			}),
			{ status, headers: { "content-type": "application/json" } },
		);
	};
	return { impl, calls };
}

interface Fixture {
	root: string;
	home: string;
	env: Record<string, string | undefined>;
	distRelay: string;
	distAuth: string;
	addon: string;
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
	const distRelay = writeFile(join(root, "dist", "omp-relay"), "fake-relay-binary", 0o755);
	const distAuth = writeFile(join(root, "dist", "omp-auth"), "fake-auth-binary", 0o755);
	const addon = writeFile(
		join(root, "addon", "pi_natives.linux-x64.node"),
		"fake-addon",
		0o644,
	);
	const certsDir = join(root, "certs");
	const certFiles = {
		caFile: writeFile(join(certsDir, "ca.pem"), "FAKE-CA-PEM\n"),
		certFile: writeFile(join(certsDir, "client.crt"), "FAKE-CLIENT-CERT\n"),
		keyFile: writeFile(join(certsDir, "client.key"), "FAKE-CLIENT-KEY\n", 0o600),
	};
	const tokenFile = writeFile(join(root, "attach-token"), "attach-token-1234567890\n", 0o600);
	return { root, home, env, distRelay, distAuth, addon, tokenFile, certFiles };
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
		distRelay: fixture.distRelay,
		distAuth: fixture.distAuth,
		addonBinary: fixture.addon,
		installTools: true,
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
	return [...new Set(result.stages.filter(event => event.status === "start").map(event => event.stage))];
}

function entryFile(fixture: Fixture, id: string): string {
	return join(fixture.home, "remotes", `${id}.json`);
}

function stdinOf(calls: RecordedCall[], marker: string): string | undefined {
	return calls
		.map(call => call.options?.stdin)
		.filter((value): value is string => typeof value === "string")
		.find(value => value.includes(marker));
}

// ---------------------------------------------------------------------------
// Target parsing and pure helpers
// ---------------------------------------------------------------------------

test("addon version tracks the installed pi-natives package", () => {
	const pkg = JSON.parse(
		readFileSync(join(import.meta.dir, "../../../../packages/natives/package.json"), "utf8"),
	) as { name: string; version: string };
	expect(pkg.name).toBe("@oh-my-pi/pi-natives");
	expect(ADDON_VERSION).toBe(pkg.version);
});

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

describe("port and manifest helpers", () => {
	test("parses ss and netstat listening output", () => {
		const ports = parseListeningPorts(
			[
				"LISTEN 0 4096 127.0.0.1:8787 0.0.0.0:*",
				"LISTEN 0 4096 [::]:443 [::]:*",
				"tcp 0 0 0.0.0.0:8789 0.0.0.0:* LISTEN",
			].join("\n"),
		);
		expect([...ports].sort((a, b) => a - b)).toEqual([443, 8787, 8789]);
	});

	test("allocates the preferred ports when free and avoids reserved sibling ports", () => {
		expect(allocatePorts({ listening: new Set(), upgrade: false })).toEqual({
			gateway: 8787,
			broker: 8788,
			tools: 8789,
		});
		// 8787 is taken; 8788/8789 stay reserved for their roles.
		expect(allocatePorts({ listening: new Set([8787]), upgrade: false })).toEqual({
			gateway: 8790,
			broker: 8788,
			tools: 8789,
		});
	});

	test("upgrades reuse manifest ports even when they are still listening", () => {
		const ports = allocatePorts({
			listening: new Set([8787, 8788, 8789]),
			upgrade: true,
			existing: { gateway: 8787, broker: 8788, tools: 8789 },
		});
		expect(ports).toEqual({ gateway: 8787, broker: 8788, tools: 8789 });
		expect(choosePorts({ role: "gateway", preferred: 8787, listening: new Set(), chosen: new Set(), existing: 9000 })).toBe(9000);
	});

	test("recovers ports from managed config/env files", () => {
		expect(
			portsFromExistingFiles({
				config: "baseUrl: http://127.0.0.1:8790\nupstreamUrl: ws://127.0.0.1:8791/v1/tools/bridge\n",
				authEnv: { OMP_AUTH_BROKER_URL: "http://127.0.0.1:8792" },
			}),
		).toEqual({ gateway: 8790, broker: 8792, tools: 8791 });
	});

	test("reuses only a managed egress block on upgrade", () => {
		const config = [
			"# managed by /remote-models connect",
			"upstreams:",
			"  - id: gateway",
			"    egress:",
			"      policy: enforce",
			"      failClosed: true",
			"      allowed:",
			'        - "203.0.113.7"',
			"tools:",
			"  enabled: false",
			"",
		].join("\n");
		expect(extractManagedEgressBlock(config)).toContain("policy: enforce");
		expect(extractManagedEgressBlock(config)).not.toContain("tools:");
		expect(extractManagedEgressBlock(config.replace("# managed by /remote-models connect\n", ""))).toBeUndefined();
	});

	test("parses the v7 manifest leniently", () => {
		expect(
			parseRemoteManifest(
				JSON.stringify({
					schema: 2,
					service: { user: "root" },
					ports: { gateway: 8787, broker: 8788, tools: "nope" },
				}),
			),
		).toEqual({ user: "root", ports: { gateway: 8787, broker: 8788 } });
		expect(parseRemoteManifest("not json")).toBeUndefined();
	});
});

describe("buildGeneratedServerConfig", () => {
	const base = {
		id: "uk",
		tokenEnv: "OMP_REMOTE_CLIENT_TOKEN_UK",
		gatewayBaseUrl: "http://127.0.0.1:8787",
		gatewayTokenEnv: "OMP_GATEWAY_TOKEN",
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

	test("renders the tools section against the chosen loopback port", () => {
		const config = buildGeneratedServerConfig({
			...base,
			tools: { port: 8791, clientTokenEnv: "OMP_REMOTE_TOOLS_CLIENT_TOKEN_UK" },
		});
		expect(config).toContain("upstreamUrl: ws://127.0.0.1:8791/v1/tools/bridge");
		expect(config).toContain("tokenEnv: OMP_REMOTE_TOOLS_CLIENT_TOKEN_UK");
		expect(config).toContain("upstreamTokenEnv: OMP_REMOTE_TOOLS_BRIDGE_TOKEN");
	});

	test("reuses a verbatim egress block on upgrade", () => {
		const config = buildGeneratedServerConfig({
			...base,
			egressBlock: "    egress:\n      policy: enforce\n      failClosed: true\n",
		});
		expect(config).toContain("policy: enforce");
		expect(config).not.toContain("policy: monitor");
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
		expect(startStages(result)).toEqual(["health", "local"]);
		expect(result.health).toEqual({ healthz: true, ready: true, models: 1, serverVersion: "0.1.0" });
		expect(harness.calls).toEqual([]);
		expect(harness.fetch.calls.map(call => call.url)).toEqual([
			"https://relay.example/healthz",
			"https://relay.example/v1/pi/models",
		]);

		const file = entryFile(fixture, "relay.example");
		const entry = await readRemoteEntry(file, { homeDir: fixture.env.HOME! });
		expect(entry).toMatchObject({
			id: "relay.example",
			baseUrl: "https://relay.example",
			tokenFile: fixture.tokenFile,
			tls: fixture.certFiles,
		});
		expect(result.warnings.join("\n")).toContain("will not auto-connect");
	});

	test("writes nothing when healthz or mTLS rejects", async () => {
		const fixture = makeFixture();
		const unhealthy = attachHarness(fixture, { healthzError: new Error("connect ECONNREFUSED") });
		const first = await connectRemote(unhealthy.options);
		expect(first.ok).toBe(false);
		expect(first.errorCode).toBe("health");

		const rejected = attachHarness(fixture, { modelsStatus: 401 });
		const second = await connectRemote(rejected.options);
		expect(second.ok).toBe(false);
		expect(second.error).toContain("mTLS or bearer token rejected");
		expect(existsSync(entryFile(fixture, "relay.example"))).toBe(false);
	});

	test("refuses to retarget an existing remote id", async () => {
		const fixture = makeFixture();
		await writeRemoteEntryAtomic(
			{
				id: "relay",
				provider: "relay",
				baseUrl: "https://old.example",
				tokenFile: fixture.tokenFile,
				tls: fixture.certFiles,
				bridge: { enabled: false },
			},
			{ home: fixture.home, env: fixture.env },
		);
		const harness = attachHarness(fixture, {}, { provider: "relay", target: "https://new.example" });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("existing-remote");
	});

	test("preserves an existing install block on attach", async () => {
		const fixture = makeFixture();
		await writeRemoteEntryAtomic(
			{
				id: "relay.example",
				provider: "relay.example",
				baseUrl: "https://relay.example",
				tokenFile: fixture.tokenFile,
				tls: fixture.certFiles,
				bridge: { enabled: false },
				install: {
					schema: 2,
					binaries: { relay: "/usr/local/bin/omp-relay", auth: "/usr/local/bin/omp-auth" },
					login: { command: ["/usr/local/bin/omp-relay", "login"] },
					service: { user: "deploy", home: "/var/lib/omp-relay" },
					services: { edge: "omp-relay" },
					ports: { gateway: 8787 },
				},
			},
			{ home: fixture.home, env: fixture.env },
		);
		const harness = attachHarness(fixture);
		expect((await connectRemote(harness.options)).ok).toBe(true);
		const entry = await readRemoteEntry(entryFile(fixture, "relay.example"), { homeDir: fixture.env.HOME! });
		expect(entry.install).toMatchObject({ schema: 2, login: { command: ["/usr/local/bin/omp-relay", "login"] } });
	});
});

// ---------------------------------------------------------------------------
// Install path
// ---------------------------------------------------------------------------

describe("connectRemote install", () => {
	test("uploads the two binaries and addon, installs four units, and writes manifest + inventory", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture);
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.mode).toBe("install");
		expect(startStages(result)).toEqual(["ssh", "upload", "certs", "install", "health", "local"]);
		expect(result.health).toEqual({ healthz: true, ready: true, models: 1, serverVersion: "0.1.0" });

		// Uploads: exactly the two binaries + addon; no template tree.
		const rsyncCalls = harness.calls.filter(call => call.command === "rsync");
		expect(rsyncCalls).toHaveLength(3);
		// The pool runs three rsyncs concurrently, so completion (and call) order
		// is not guaranteed; compare the uploaded source set, not positions.
		const expectedSources = [fixture.distRelay, fixture.distAuth, fixture.addon];
		const uploadedSources = rsyncCalls.map(call => expectedSources.find(source => call.args.includes(source)));
		expect(uploadedSources.sort()).toEqual([...expectedSources].sort());
		for (const call of rsyncCalls) {
			expect(call.args).toContain("-a");
			expect(call.args).toContain("-z");
			expect(call.args.join(" ")).toContain("ServerAliveInterval=30");
			expect(call.options?.timeoutMs).toBe(20 * 60_000);
		}
		const uploadMessages = result.stages
			.filter(event => event.stage === "upload")
			.map(event => event.message)
			.join("\n");
		expect(uploadMessages).toContain("omp-relay: verified");
		expect(uploadMessages).toContain("omp-auth: verified");
		expect(uploadMessages).toContain("pi_natives.linux-x64.node: verified");

		// The three artifacts upload concurrently instead of serially.
		const parallelHarness = installHarness(fixture, { rsyncDelayMs: 10 });
		const parallelResult = await connectRemote({ ...parallelHarness.options, uploadConcurrency: 3 });
		expect(parallelResult.ok).toBe(true);
		expect(parallelHarness.stats.maxActiveRsync).toBeGreaterThan(1);

		// Byte progress streams separately from the persisted stage history.
		const transfers: TransferProgress[] = [];
		const progressHarness = installHarness(fixture, { rsyncProgress: true });
		const progressResult = await connectRemote(progressHarness.options, {
			onTransfer: progress => transfers.push(progress),
		});
		expect(progressResult.ok).toBe(true);
		expect(transfers.length).toBeGreaterThan(0);
		expect(transfers.some(progress => progress.stage === "upload" && progress.label === "omp-relay")).toBe(true);
		expect(transfers.some(progress => progress.transferred > 0 && progress.total > 0)).toBe(true);

		// Units: exact v7 ExecStart/User/Group/StateDirectory/env file.
		const unitWrites = harness.calls.filter(
			call => call.command === "ssh" && typeof call.options?.stdin === "string" && call.options.stdin.includes("[Service]"),
		);
		const unit = (name: string): string => {
			const write = unitWrites.find(call => scriptOf(call).includes(`/${name}.service`));
			expect(write).toBeDefined();
			return write!.options!.stdin!;
		};
		const broker = unit("omp-relay-broker");
		const gateway = unit("omp-relay-gateway");
		const tools = unit("omp-relay-tools");
		const edge = unit("omp-relay");
		expect(broker).toContain("ExecStart=/usr/local/bin/omp-auth broker --bind=127.0.0.1:8788");
		expect(gateway).toContain("ExecStart=/usr/local/bin/omp-auth gateway --bind=127.0.0.1:8787");
		expect(tools).toContain("ExecStart=/usr/local/bin/omp-relay tools --config /etc/omp-relay/tools.json");
		expect(edge).toContain("ExecStart=/usr/local/bin/omp-relay edge --config /etc/omp-relay/config.yaml");
		for (const text of [broker, gateway, tools, edge]) {
			expect(text).toContain("User=deploy");
			expect(text).toContain("Group=deploy");
			expect(text).toContain("Environment=HOME=/var/lib/omp-relay");
			expect(text).toContain("StateDirectory=omp-relay");
			expect(text).toContain("StateDirectoryMode=0700");
		}
		expect(broker).toContain("EnvironmentFile=-/etc/omp-relay/auth.env");
		expect(gateway).toContain("EnvironmentFile=-/etc/omp-relay/auth.env");
		expect(tools).toContain("EnvironmentFile=-/etc/omp-relay/tools.env");
		expect(edge).toContain("EnvironmentFile=/etc/omp-relay/edge.env");
		expect(edge).toContain("AmbientCapabilities=CAP_NET_BIND_SERVICE");
		expect(edge).toContain("CapabilityBoundingSet=CAP_NET_BIND_SERVICE");

		// Generated config/env files.
		const config = stdinOf(harness.calls, "wire: pi-native");
		expect(config).toContain("baseUrl: http://127.0.0.1:8787");
		expect(config).toContain("upstreamUrl: ws://127.0.0.1:8789/v1/tools/bridge");
		expect(config).toContain("enabled: true");
		const authEnv = stdinOf(harness.calls, "OMP_AUTH_BROKER_URL=");
		expect(authEnv).toContain("http://127.0.0.1:8788");
		const edgeEnv = stdinOf(harness.calls, "OMP_REMOTE_CLIENT_TOKEN_RELAY=");
		expect(edgeEnv).toContain("OMP_GATEWAY_TOKEN=");
		expect(edgeEnv).toContain("OMP_REMOTE_TOOLS_BRIDGE_TOKEN=");
		expect(stdinOf(harness.calls, "OMP_REMOTE_TOOLS_BRIDGE_TOKEN=")).toBeDefined();

		// Addon and broker token land under the service HOME.
		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain(
			"install -D -m 0644 -o deploy -g deploy",
		);
		expect(scripts).toContain(`/var/lib/omp-relay/.omp/natives/${ADDON_VERSION}/${ADDON_FILENAME}`);
		expect(scripts).toContain("/var/lib/omp-relay/.omp/auth-broker.token");
		expect(scripts).toContain("install -D -m 0755");
		expect(scripts).toContain("systemctl daemon-reload");
		expect(scripts).toContain("systemctl enable omp-relay-broker omp-relay-gateway omp-relay-tools omp-relay");
		expect(scripts).toContain("systemctl restart omp-relay-broker");
		expect(scripts).toContain("systemctl restart omp-relay-gateway");
		expect(scripts).toContain("systemctl restart omp-relay-tools");
		expect(scripts).toContain("systemctl restart omp-relay");
		expect(scripts).toMatch(/rm -rf \/tmp\/omp-connect-relay-/);

		// Manifest (schema 2) only after smoke.
		const manifestText = stdinOf(harness.calls, '"profile": "relay"');
		expect(manifestText).toBeDefined();
		const manifest = JSON.parse(manifestText!) as Record<string, any>;
		expect(manifest.schema).toBe(2);
		expect(manifest.binaries).toEqual({
			relay: "/usr/local/bin/omp-relay",
			auth: "/usr/local/bin/omp-auth",
		});
		expect(manifest.login.command).toEqual(["/usr/local/bin/omp-relay", "login"]);
		expect(manifest.service).toEqual({ user: "deploy", home: "/var/lib/omp-relay" });
		expect(manifest.services).toEqual({
			edge: "omp-relay",
			broker: "omp-relay-broker",
			gateway: "omp-relay-gateway",
			tools: "omp-relay-tools",
		});
		expect(manifest.ports).toEqual({ gateway: 8787, broker: 8788, tools: 8789 });
		expect(manifest.legacyCleanup).toEqual({ removed: [] });

		// Local inventory.
		const file = entryFile(fixture, "relay");
		expect(statSync(file).mode & 0o777).toBe(0o600);
		const entry = await readRemoteEntry(file, { homeDir: fixture.env.HOME! });
		expect(entry.install).toEqual({
			schema: 2,
			binaries: { relay: "/usr/local/bin/omp-relay", auth: "/usr/local/bin/omp-auth" },
			login: { command: ["/usr/local/bin/omp-relay", "login"] },
			service: { user: "deploy", home: "/var/lib/omp-relay" },
			services: {
				edge: "omp-relay",
				broker: "omp-relay-broker",
				gateway: "omp-relay-gateway",
				tools: "omp-relay-tools",
			},
			ports: { gateway: 8787, broker: 8788, tools: 8789 },
		});
		expect(entry.bridge.enabled).toBe(true);
		expect(entry.bridge.url).toBe("wss://relay.example/v1/tools/bridge");
		expect(existsSync(entry.bridge.tokenFile!)).toBe(true);

		// No secret in argv or result.
		const token = readFileSync(join(fixture.home, "relay", "model.token"), "utf8").trim();
		const argv = harness.calls.map(callText).join("\n");
		expect(argv).not.toContain(token);
		expect(JSON.stringify(result)).not.toContain(token);
		expect(statSync(join(fixture.home, "relay", "ca.key")).mode & 0o777).toBe(0o600);
	});

	test("is idempotent: reuses the CA, model token and remote gateway/tools tokens on upgrade", async () => {
		const fixture = makeFixture();
		const first = installHarness(fixture);
		expect((await connectRemote(first.options)).ok).toBe(true);
		const caBefore = readFileSync(join(fixture.home, "relay", "ca.pem"), "utf8");
		const tokenBefore = readFileSync(join(fixture.home, "relay", "model.token"), "utf8");
		const toolsTokenBefore = readFileSync(join(fixture.home, "relay", "tools.token"), "utf8").trim();

		const second = installHarness(
			fixture,
			{
				manifest: {
					schema: 2,
					service: { user: "deploy", home: "/var/lib/omp-relay" },
					ports: { gateway: 8787, broker: 8788, tools: 8789 },
				},
				configExists: true,
				configText: "# managed by /remote-models connect\nserver:\n  listen: 0.0.0.0:443\n",
				envs: {
					auth: { OMP_AUTH_BROKER_URL: "http://127.0.0.1:8788", OMP_AUTH_BROKER_TOKEN: "broker-kept-0123456789" },
					edge: { OMP_GATEWAY_TOKEN: "gateway-kept-0123456789", OMP_REMOTE_TOOLS_BRIDGE_TOKEN: "tools-kept-0123456789" },
					tools: { OMP_REMOTE_TOOLS_BRIDGE_TOKEN: "tools-kept-0123456789" },
				},
			},
		);
		const result = await connectRemote(second.options);
		expect(result.ok).toBe(true);
		expect(readFileSync(join(fixture.home, "relay", "ca.pem"), "utf8")).toBe(caBefore);
		expect(readFileSync(join(fixture.home, "relay", "model.token"), "utf8")).toBe(tokenBefore);
		expect(readFileSync(join(fixture.home, "relay", "tools.token"), "utf8").trim()).toBe(toolsTokenBefore);
		const authEnv = stdinOf(second.calls, "OMP_AUTH_BROKER_URL=");
		expect(authEnv).toContain("OMP_AUTH_BROKER_TOKEN=broker-kept-0123456789");
		const edgeEnv = stdinOf(second.calls, "OMP_GATEWAY_TOKEN=");
		expect(edgeEnv).toContain("gateway-kept-0123456789");
		expect(edgeEnv).not.toContain("broker-kept-0123456789");
		expect(edgeEnv).toContain(toolsTokenBefore);
		const brokerTokenWrite = stdinOf(second.calls, "broker-kept-0123456789");
		expect(brokerTokenWrite).toBeDefined();
		const gatewayTokenWrite = stdinOf(second.calls, "gateway-kept-0123456789");
		expect(gatewayTokenWrite).toBeDefined();
		const scripts = second.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("/var/lib/omp-relay/.omp/auth-broker.token");
		expect(scripts).toContain("/var/lib/omp-relay/.omp/auth-gateway.token");
		expect(result.warnings.join("\n")).toContain("regenerated the managed config");
		expect(JSON.stringify(result)).not.toContain("gateway-kept-0123456789");
	});

	test("--bridge off skips the tools unit/config and reports the bridge as disabled", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, {}, { installTools: false });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);

		const unitWrites = harness.calls.filter(
			call => call.command === "ssh" && typeof call.options?.stdin === "string" && call.options.stdin.includes("[Service]"),
		);
		expect(unitWrites).toHaveLength(3);
		expect(unitWrites.some(call => scriptOf(call).includes("/omp-relay-tools.service"))).toBe(false);
		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("systemctl disable --now omp-relay-tools");
		expect(stdinOf(harness.calls, "OMP_REMOTE_TOOLS_BRIDGE_TOKEN=")).toBeUndefined();
		const config = stdinOf(harness.calls, "wire: pi-native");
		expect(config).toContain("tools:\n  enabled: false");
		const entry = await readRemoteEntry(entryFile(fixture, "relay"), { homeDir: fixture.env.HOME! });
		expect(entry.bridge.enabled).toBe(false);
		expect(entry.install?.services).toEqual({
			edge: "omp-relay",
			broker: "omp-relay-broker",
			gateway: "omp-relay-gateway",
		});
		expect(entry.install?.ports).toEqual({ gateway: 8787, broker: 8788 });
		expect(result.warnings.join("\n")).toContain("tool bridge is disabled");
	});

	test("skips unchanged installed binaries by sha256 without copying or reinstalling them", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			installedHashes: {
				"/usr/local/bin/omp-relay": relayHash,
				"/usr/local/bin/omp-auth": authHash,
				[`/var/lib/omp-relay/.omp/natives/${ADDON_VERSION}/${ADDON_FILENAME}`]: addonHash,
			},
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).not.toContain("cp /usr/local/bin/omp-relay ");
		expect(scripts).not.toContain("install -D -m 0755");
		const messages = result.stages
			.filter(event => event.stage === "upload")
			.map(event => event.message)
			.join("\n");
		expect(messages).toContain("installed copy already matches sha256");
		expect(messages).toContain("nothing was uploaded");
	});

	test("rejects a checksum mismatch without installing or keeping local PKI state", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { badChecksum: true });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("upload");
		expect(result.error).toContain("checksum mismatch");
		// Certificates may run concurrently with the upload; only the install
		// step must be skipped and local PKI state rolled back.
		expect(harness.calls.map(scriptOf).join("\n")).not.toContain("install -D");
		expect(existsSync(join(fixture.home, "relay", "model.token"))).toBe(false);
	});

	test("names the failing file when an rsync upload fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			rsyncFailure: { target: "omp-auth", stderr: "connection reset by peer" },
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("upload");
		expect(result.error).toContain("upload of omp-auth failed");
		expect(result.error).toContain("connection reset by peer");
		expect(result.error).not.toContain("upload of omp-relay failed");
		// Upload and PKI issuance overlap; the failure must be reported under
		// the stage that actually failed, not whichever stage started last.
		expect(result.stages.filter(event => event.status === "error").map(event => event.stage)).toEqual(["upload"]);
	});

	test("keeps a certificate failure beside an upload failure and attributes both stages", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			badChecksum: true,
			// Fail the relay-side server key/CSR command while the upload is
			// still in flight, so both concurrent stages reject.
			sshFailure: script =>
				script.includes("server.csr") ? exit("ssh", 1, "csr generation failed") : undefined,
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("upload");
		expect(result.error).toContain("checksum mismatch");
		expect(result.stages.filter(event => event.status === "error").map(event => event.stage).sort()).toEqual([
			"certs",
			"upload",
		]);
		// The secondary failure is not silently dropped.
		expect(result.warnings.join("\n")).toMatch(/certs also failed: .*csr/i);
	});

	test("keeps the staging backup when the remote rollback cannot complete", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			// The rollback script is the only ssh call carrying `ok=1`; make it
			// fail so the install is left partially applied.
			sshFailure: script =>
				script.includes("ok=1") && script.includes("systemctl daemon-reload")
					? exit("ssh", 1, "rollback cp failed")
					: undefined,
		}, { modelsStatus: 401 });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("health");
		expect(result.rolledBack).toBe(false);
		const warnings = result.warnings.join("\n");
		expect(warnings).toMatch(/remote rollback did not complete/);
		expect(warnings).toMatch(/kept the staging directory \/tmp\/omp-connect-/);

		// The backup under <stage>/backup is the only copy of the replaced
		// files; the cleanup must not delete it after a failed rollback.
		const stage = harness.calls
			.map(call => /\/tmp\/omp-connect-[A-Za-z0-9-]+/.exec(scriptOf(call))?.[0])
			.find(candidate => candidate !== undefined);
		expect(stage).toBeDefined();
		expect(harness.calls.some(call => scriptOf(call).includes(`rm -rf ${stage}`))).toBe(false);
	});

	test("chooses free loopback ports when 8787/8789 are occupied", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { listeningPorts: [8787, 8789] });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const config = stdinOf(harness.calls, "wire: pi-native");
		expect(config).toContain("baseUrl: http://127.0.0.1:8790");
		expect(config).toContain("upstreamUrl: ws://127.0.0.1:8791/v1/tools/bridge");
		const brokerUnit = harness.calls
			.filter(call => typeof call.options?.stdin === "string" && call.options.stdin.includes("[Service]"))
			.find(call => scriptOf(call).includes("/omp-relay-broker.service"));
		expect(brokerUnit?.options?.stdin).toContain("--bind=127.0.0.1:8788");
		const entry = await readRemoteEntry(entryFile(fixture, "relay"), { homeDir: fixture.env.HOME! });
		expect(entry.install?.ports).toEqual({ gateway: 8790, broker: 8788, tools: 8791 });
	});

	test("backfills legacy v6 and /opt layouts: backs up, stops, removes, then installs v7", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			listeningPorts: [443],
			serviceActive: ["omp-remote.service", "omp-remote-tools.service", "omp-auth-gateway.service"],
			legacy: {
				v6Units: ["omp-remote.service", "omp-remote-tools.service"],
				optUnits: ["omp-auth-gateway.service"],
				files: ["/usr/local/bin/omp-remote", "/etc/omp-remote", "/opt/omp-uk"],
				fragmentPaths: {
					"omp-remote.service": "/etc/systemd/system/omp-remote.service",
					"omp-remote-tools.service": "/etc/systemd/system/omp-remote-tools.service",
					"omp-auth-gateway.service": "/etc/systemd/system/omp-auth-gateway.service",
				},
			},
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);

		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("tar -C / -czf");
		expect(scripts).toContain(
			"systemctl disable --now omp-remote.service omp-remote-tools.service omp-auth-gateway.service",
		);
		expect(scripts).toContain("rm -rf");
		expect(scripts).toContain("/etc/omp-remote");
		expect(scripts).toContain("/opt/omp-uk");
		expect(result.warnings.join("\n")).toMatch(/backed up the legacy relay layout to \/var\/lib\/omp-relay\/backup\/legacy-/);

		const manifestText = stdinOf(harness.calls, '"profile": "relay"');
		const manifest = JSON.parse(manifestText!) as Record<string, any>;
		expect(manifest.legacyCleanup.removed).toContain("/usr/local/bin/omp-remote");
		expect(manifest.legacyCleanup.removed).toContain("/etc/omp-remote");
		expect(manifest.legacyCleanup.removed).toContain("/opt/omp-uk");
		expect(manifest.legacyCleanup.removed).toContain("/etc/systemd/system/omp-remote.service");
		expect(manifest.legacyCleanup.backup).toMatch(/\/var\/lib\/omp-relay\/backup\/legacy-/);
	});

	test("--keep-legacy-omp preserves the /opt tree and its unit file", async () => {
		const fixture = makeFixture();
		const harness = installHarness(
			fixture,
			{
				listeningPorts: [443],
				serviceActive: ["omp-auth-gateway.service"],
				legacy: {
					optUnits: ["omp-auth-gateway.service"],
					files: ["/opt/omp-uk"],
					fragmentPaths: { "omp-auth-gateway.service": "/etc/systemd/system/omp-auth-gateway.service" },
				},
			},
			{},
			{ keepLegacyOmp: true },
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const scripts = harness.calls.map(scriptOf).join("\n");
		const remove = scripts
			.split("\n")
			.filter(line => line.includes("rm -rf") && !line.includes("/tmp/omp-connect"))
			.join("\n");
		expect(remove).not.toContain("/opt/omp-uk");
		expect(remove).not.toContain("omp-auth-gateway.service");
		expect(result.warnings.join("\n")).toContain("kept /opt/omp-uk");
		const manifest = JSON.parse(stdinOf(harness.calls, '"profile": "relay"')!) as Record<string, any>;
		expect(manifest.legacyCleanup.removed).not.toContain("/opt/omp-uk");
	});

	test("aborts before installing when the legacy backup fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			listeningPorts: [443],
			serviceActive: ["omp-remote.service"],
			legacy: {
				v6Units: ["omp-remote.service"],
				files: ["/usr/local/bin/omp-remote"],
				failBackup: true,
			},
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("install");
		expect(result.error).toContain("cannot back up the legacy relay layout");
		expect(harness.calls.map(scriptOf).join("\n")).not.toContain("install -D -m 0755");
		expect(existsSync(entryFile(fixture, "relay"))).toBe(false);
	});

	test("aborts when the legacy units cannot be stopped", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {
			listeningPorts: [443],
			serviceActive: ["omp-remote.service"],
			legacy: {
				v6Units: ["omp-remote.service"],
				files: ["/usr/local/bin/omp-remote"],
				failStop: true,
			},
		});
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("install");
		expect(result.error).toContain("cannot stop the legacy relay units");
		// stopLegacy may already have disabled old units before the failure;
		// the catch path must restore the legacy backup rather than claiming a
		// clean rollback.
		expect(result.rolledBack).toBe(true);
		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("tar -C / -xzf");
		expect(result.warnings.join("\n")).toContain("backed up the legacy relay layout");
	});

	test("rolls back remote files and local state when health fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, { modelsStatus: 401 });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(false);
		expect(result.errorCode).toBe("health");
		expect(result.rolledBack).toBe(true);
		expect(existsSync(entryFile(fixture, "relay"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay", "model.token"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay", "ca.key"))).toBe(false);

		const scripts = harness.calls.map(scriptOf).join("\n");
		expect(scripts).toContain("exit $ok");
		expect(scripts).toContain("systemctl stop omp-relay");
		expect(scripts).toMatch(/rm -rf \/tmp\/omp-connect-relay-/);
	});

	test("reuses an existing gateway token from the broker token file without exposing it", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { brokerToken: "gateway-secret-0123456789\n" });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const authEnv = stdinOf(harness.calls, "OMP_AUTH_BROKER_TOKEN=");
		expect(authEnv).toContain("gateway-secret-0123456789");
		expect(JSON.stringify(result)).not.toContain("gateway-secret-0123456789");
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
		expect(passwordRequested).toBe(false);
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
	});

	test("uses the controlled PTY only as a password fallback and never leaks the password", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, { requirePassword: true });
		const result = await connectRemote(harness.options, {
			requestPassword: async () => "s3cret-password",
		});
		expect(result.ok).toBe(true);
		const ptyCall = harness.calls.find(call => call.options?.pty === true);
		expect(ptyCall?.options?.stdin).toBe("s3cret-password\n");
		expect(harness.calls.map(callText).join("\n")).not.toContain("s3cret-password");
		expect(JSON.stringify(result)).not.toContain("s3cret-password");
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
			{ egressProbeStdout: "fl=123\nip=203.0.113.9\nloc=GB\n" },
			{},
			{ egress: "pin" },
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const config = stdinOf(harness.calls, "wire: pi-native");
		expect(config).toContain("policy: enforce");
		expect(config).toContain("failClosed: true");
		expect(config).toContain('- "203.0.113.9"');
		expect(result.warnings.join("\n")).toContain("egress is pinned to 203.0.113.9");
	});

	test("--egress pin falls back to monitor with a warning when discovery fails", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, {}, { egress: "pin" });
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		const config = stdinOf(harness.calls, "wire: pi-native");
		expect(config).toContain("policy: monitor");
		expect(result.warnings.join("\n")).toContain("could not be discovered");
	});

	test("--dry-run preflights and reports the v7 plan without mutating anything", async () => {
		const fixture = makeFixture();
		const harness = installHarness(fixture, {}, {}, { dryRun: true });
		const result = await connectRemote(harness.options);

		expect(result.ok).toBe(true);
		expect(result.dryRun).toBe(true);
		expect(result.remoteFile).toBeUndefined();
		expect(result.health).toBeUndefined();
		expect(startStages(result)).toEqual(["ssh"]);
		const plan = result.plan?.join("\n") ?? "";
		expect(plan).toContain("first install");
		expect(plan).toContain("remote build is not supported");
		expect(plan).toContain("ports: gateway 8787, broker 8788, tools 8789");
		expect(plan).toContain("units: would install omp-relay-broker");
		expect(plan).toContain("legacy: none detected");
		expect(plan).toContain("skipped in dry-run");

		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(harness.calls.some(call => call.command === "openssl")).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("setsid openssl s_server"))).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("install -D"))).toBe(false);
		expect(harness.calls.some(call => scriptOf(call).includes("systemctl enable"))).toBe(false);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
		expect(existsSync(join(fixture.home, "relay"))).toBe(false);
	});

	test("--dry-run on an upgrade keeps the read-only public 443 probe and skips installs", async () => {
		const fixture = makeFixture();
		const probes: Array<{ hostname: string; port: number }> = [];
		const harness = installHarness(
			fixture,
			{
				configExists: true,
				serviceActive: ["omp-relay"],
				listeningPorts: [443, 8787, 8788, 8789],
				configText: "# managed by /remote-models connect\nserver:\n  listen: 0.0.0.0:443\n",
				manifest: {
					schema: 2,
					service: { user: "deploy" },
					ports: { gateway: 8787, broker: 8788, tools: 8789 },
				},
			},
			{},
			{
				dryRun: true,
				skipIngressProbe: false,
				probeTcp: async input => {
					probes.push({ hostname: input.hostname, port: input.port });
				},
			},
		);
		const result = await connectRemote(harness.options);
		expect(result.ok).toBe(true);
		expect(probes).toEqual([{ hostname: "relay.example", port: 443 }]);
		const plan = result.plan?.join("\n") ?? "";
		expect(plan).toContain("upgrade of an existing relay");
		expect(plan).toContain("v7 relay listener");
		expect(harness.calls.some(call => call.command === "rsync")).toBe(false);
		expect(existsSync(join(fixture.home, "remotes", "relay.json"))).toBe(false);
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
