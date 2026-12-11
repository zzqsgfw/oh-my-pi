import { describe, expect, it } from "bun:test";
import { GateLauncherError, computeGateProcessEnv, parseGateLauncherArgv } from "@oh-my-pi/omp-gate/host/launcher";

describe("gate launcher CLI contract", () => {
	it("exports the gate URL, provider list, and pinned provider proxies", () => {
		const env = computeGateProcessEnv({ port: 3128, providers: ["openai-codex", "anthropic", "uk-relay"] });
		expect(env.PI_PROXY).toBe("http://127.0.0.1:3128");
		expect(env.OMP_GATE_URL).toBe(env.PI_PROXY);
		expect(env.OMP_GATE_PROVIDERS).toBe("openai-codex,anthropic,uk-relay");
		expect(env.PI_PROXY_OPENAI_CODEX).toBe(env.PI_PROXY);
		expect(env.PI_PROXY_ANTHROPIC).toBe(env.PI_PROXY);
		expect(env.PI_PROXY_UK_RELAY).toBe(env.PI_PROXY);
		expect(env.NO_PROXY).toContain("127.0.0.1");
		expect(env.NO_PROXY).toContain("localhost");
		// Standard proxy variables would also route unrelated shell traffic.
		expect(env.HTTP_PROXY).toBeUndefined();
		expect(env.HTTPS_PROXY).toBeUndefined();
		expect(env.ALL_PROXY).toBeUndefined();
	});

	it("parses ensure flags", () => {
		expect(parseGateLauncherArgv([], "/repo")).toEqual({ command: "ensure", repoRoot: "/repo", json: false });
		expect(parseGateLauncherArgv(["ensure", "--json"], "/repo")).toEqual({
			command: "ensure",
			repoRoot: "/repo",
			json: true,
		});
		expect(parseGateLauncherArgv(["--repo-root", "/checkout"], "/repo")).toEqual({
			command: "ensure",
			repoRoot: "/checkout",
			json: false,
		});
	});

	it("rejects unknown arguments", () => {
		expect(() => parseGateLauncherArgv(["--nope"], "/repo")).toThrow(GateLauncherError);
		expect(() => parseGateLauncherArgv(["--repo-root"], "/repo")).toThrow(GateLauncherError);
	});
});
