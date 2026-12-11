import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { createDefaultGateConfig, resolveGatePaths } from "@oh-my-pi/omp-gate";
import type { GatePaths } from "@oh-my-pi/omp-gate";
import {
	BOOTSTRAP_TRACE_URLS,
	type EgressObservation,
	bootstrapGateConfig,
	createBootstrapGateConfig,
	detectDnsServers,
	parseResolvConfNameservers,
	parseResolvectlStatus,
} from "@oh-my-pi/omp-gate/host/bootstrap";
import { createFileConfigStore, readIntegrityMarker } from "@oh-my-pi/omp-gate/host/config";
import { createFakeClock } from "./fake-gate";

const EGRESS: EgressObservation = { ip: "203.0.113.9", loc: "SG", url: BOOTSTRAP_TRACE_URLS[0] };

describe("gate config bootstrap", () => {
	let home: string;
	let paths: GatePaths;

	beforeEach(async () => {
		home = await fs.mkdtemp(path.join(os.tmpdir(), "omp-gate-bootstrap-"));
		paths = resolveGatePaths({ home, env: {} });
	});

	afterEach(async () => {
		await fs.rm(home, { recursive: true, force: true });
	});

	it("creates a dry-run config with detected DNS and egress values", async () => {
		const { clock } = createFakeClock();
		const result = await bootstrapGateConfig({
			paths,
			clock,
			detectDns: async () => ["10.0.0.53", "10.0.0.54"],
			probeEgress: async () => EGRESS,
		});

		expect(result.created).toBe(true);
		expect(result.defaultMode).toBe("dry-run");
		expect(result.dnsServers).toEqual(["165.21.83.88", "165.21.100.88", "10.0.0.53", "10.0.0.54"]);
		expect(result.egress).toEqual(EGRESS);
		expect(result.hash).toHaveLength(64);

		const config = JSON.parse(await fs.readFile(paths.configPath, "utf8"));
		expect(config.gate.defaultMode).toBe("dry-run");
		expect(config.dns.servers).toEqual(["165.21.83.88", "165.21.100.88", "10.0.0.53", "10.0.0.54"]);
		expect(config.dns.candidates).toEqual([
			["165.21.83.88", "165.21.100.88"],
			["10.0.0.53", "10.0.0.54"],
			["1.1.1.1", "1.0.0.1"],
			["8.8.8.8", "8.8.4.4"],
		]);
		expect(config.dns.leak.requireAnyResolver).toBe(true);
		expect(config.egress.probeUrls).toEqual([...BOOTSTRAP_TRACE_URLS]);
		expect(config.egress.allowed).toEqual([EGRESS.ip]);
		expect(config.purity.requireSources).toEqual(["cdnping", "ip125"]);

		// Everything not derived from this host keeps the shipped defaults.
		const defaults = createDefaultGateConfig();
		expect(config.gate.port).toBe(defaults.gate.port);
		expect(config.traces).toEqual(defaults.traces);
		expect(config.purity.hardFlags).toEqual(defaults.purity.hardFlags);
		expect(config.purity.maxRisk).toBe(defaults.purity.maxRisk);
		expect(config.purity.minTrustScore).toBe(defaults.purity.minTrustScore);
		expect(config.purity.country).toEqual(defaults.purity.country);
		expect(config.providers).toEqual(defaults.providers);
		expect(config.tuning).toEqual(defaults.tuning);
		expect(config.egress.intervalMs).toBe(defaults.egress.intervalMs);
		expect(config.egress.freshnessMs).toBe(defaults.egress.freshnessMs);
		expect(config.egress.failClosed).toBe(defaults.egress.failClosed);

		const configStat = await fs.stat(paths.configPath);
		expect(configStat.mode & 0o777).toBe(0o600);
		const dirStat = await fs.stat(path.dirname(paths.configPath));
		expect(dirStat.mode & 0o777).toBe(0o700);
	});

	it("writes an integrity marker that verifies", async () => {
		const { clock } = createFakeClock();
		await bootstrapGateConfig({
			paths,
			clock,
			detectDns: async () => ["10.0.0.53"],
			probeEgress: async () => EGRESS,
		});

		const loaded = await createFileConfigStore({ paths, clock }).load();
		const marker = await readIntegrityMarker(paths.configPath);
		expect(marker).not.toBeNull();
		expect(marker?.hash).toBe(loaded.hash);
		expect(marker?.guardrailHash).toBe(loaded.guardrailHash);
		expect(marker?.writtenAt).toBe(clock.isoNow());

		const integrity = await createFileConfigStore({ paths, clock }).verifyIntegrity();
		expect(integrity.ok).toBe(true);
		expect(integrity.signed).toBe(true);
		expect(integrity.guardrailsMatch).toBe(true);
	});

	it("falls back to off with an empty allow-list when egress probing fails", async () => {
		const result = await bootstrapGateConfig({
			paths,
			detectDns: async () => ["10.0.0.53"],
			probeEgress: async () => null,
		});

		expect(result.created).toBe(true);
		expect(result.defaultMode).toBe("off");
		expect(result.egress).toBeNull();

		const config = JSON.parse(await fs.readFile(paths.configPath, "utf8"));
		expect(config.gate.defaultMode).toBe("off");
		expect(config.egress.allowed).toEqual([]);
		expect(config.dns.servers).toEqual(["10.0.0.53"]);
		expect(config.egress.probeUrls).toEqual([...BOOTSTRAP_TRACE_URLS]);
	});

	it("never overwrites an existing config and skips detection", async () => {
		const existing = createDefaultGateConfig();
		existing.gate.port = 3999;
		existing.dns.servers = ["192.0.2.53"];
		const raw = `${JSON.stringify(existing, null, 2)}\n`;
		await fs.mkdir(path.dirname(paths.configPath), { recursive: true });
		await fs.writeFile(paths.configPath, raw);

		let dnsCalls = 0;
		let egressCalls = 0;
		const result = await bootstrapGateConfig({
			paths,
			detectDns: async () => {
				dnsCalls++;
				return ["10.0.0.53"];
			},
			probeEgress: async () => {
				egressCalls++;
				return EGRESS;
			},
		});

		expect(result.created).toBe(false);
		expect(result.path).toBe(paths.configPath);
		expect(dnsCalls).toBe(0);
		expect(egressCalls).toBe(0);
		expect(await fs.readFile(paths.configPath, "utf8")).toBe(raw);
		expect(await readIntegrityMarker(paths.configPath)).toBeNull();
	});

	it("re-checks existence after detection and leaves a concurrent config alone", async () => {
		const raw = `${JSON.stringify(createDefaultGateConfig(), null, 2)}\n`;
		let checks = 0;
		const result = await bootstrapGateConfig({
			paths,
			detectDns: async () => ["10.0.0.53"],
			probeEgress: async () => EGRESS,
			fileExists: async filePath => {
				checks++;
				if (checks === 1) return false;
				await fs.mkdir(path.dirname(filePath), { recursive: true });
				await fs.writeFile(filePath, raw);
				return true;
			},
		});

		expect(result.created).toBe(false);
		expect(checks).toBe(2);
		expect(await fs.readFile(paths.configPath, "utf8")).toBe(raw);
	});

	it("dedupes candidate groups and keeps at least the public resolvers", () => {
		const cloudflareOnly = createBootstrapGateConfig({
			dnsServers: ["1.1.1.1", "1.0.0.1", "127.0.0.53", "1.1.1.1"],
			egress: null,
		});
		expect(cloudflareOnly.dns.servers).toEqual(["1.1.1.1", "1.0.0.1"]);
		expect(cloudflareOnly.dns.candidates).toEqual([
			["165.21.83.88", "165.21.100.88"],
			["1.1.1.1", "1.0.0.1"],
			["8.8.8.8", "8.8.4.4"],
		]);
		expect(cloudflareOnly.gate.defaultMode).toBe("off");
		expect(cloudflareOnly.egress.allowed).toEqual([]);

		const fallback = createBootstrapGateConfig({ dnsServers: [], egress: null });
		expect(fallback.dns.servers).toEqual(["1.1.1.1", "8.8.8.8"]);
	});
});

describe("bootstrap DNS detection", () => {
	it("prefers resolvectl servers and drops loopback stubs", async () => {
		const status = [
			"Global",
			"         DNS Servers: 10.0.0.1 10.0.0.2 127.0.0.53",
			"Link 2 (eth0)",
			"         DNS Servers: 10.0.0.2 ::1 10.0.0.1",
		].join("\n");
		const servers = await detectDnsServers({
			runResolvectl: async () => status,
			readFile: async () => {
				throw new Error("resolv.conf should not be read when resolvectl answers");
			},
		});
		expect(servers).toEqual(["10.0.0.1", "10.0.0.2"]);
		expect(parseResolvectlStatus(status)).toEqual(["10.0.0.1", "10.0.0.2"]);
	});

	it("falls back to systemd-resolved's resolv.conf, then /etc/resolv.conf", async () => {
		const systemd = await detectDnsServers({
			runResolvectl: async () => "",
			readFile: async filePath => {
				if (filePath === "/run/systemd/resolve/resolv.conf") return "nameserver 10.10.0.1\nnameserver 127.0.0.53\n";
				return "nameserver 10.20.0.1\n";
			},
		});
		expect(systemd).toEqual(["10.10.0.1"]);

		const etc = await detectDnsServers({
			runResolvectl: async () => null,
			readFile: async filePath => {
				if (filePath === "/run/systemd/resolve/resolv.conf") return null;
				if (filePath === "/etc/resolv.conf") return "nameserver 127.0.0.53\nnameserver ::1\nnameserver 10.30.0.1\n";
				return null;
			},
		});
		expect(etc).toEqual(["10.30.0.1"]);
		expect(parseResolvConfNameservers("nameserver 127.0.0.53\nnameserver 10.30.0.1\n")).toEqual(["10.30.0.1"]);
	});

	it("uses public resolvers when the host exposes none", async () => {
		const servers = await detectDnsServers({
			runResolvectl: async () => null,
			readFile: async filePath =>
				filePath === "/etc/resolv.conf" ? "nameserver 127.0.0.53\nnameserver ::1\n" : null,
		});
		expect(servers).toEqual(["1.1.1.1", "8.8.8.8"]);
	});
});
