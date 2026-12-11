import { describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { ConfigError, loadConfig, parseConfig, parseListenAddress, RESERVED_V1_MESSAGE } from "../src/shared/config";
import { joinUpstreamUrl, resolveModelRoute, staticExposedModels } from "../src/shared/models";

const FORWARD_UPSTREAM = `  - id: uk
    type: forward
    baseUrl: "http://127.0.0.1:8788"
    models:
      source: static
      entries:
        - id: gpt-5
        - id: gpt-5-mini
`;

function loopbackForward(serverExtra = ""): string {
	return `version: 1
server:
  listen: "127.0.0.1:8787"
${serverExtra}upstreams:
${FORWARD_UPSTREAM}`;
}

const SERVE_DISCOVER = `version: 1
server:
  listen: "localhost:8080"
upstreams:
  - id: vllm
    type: serve
    baseUrl: "https://inference.example.test/v1"
    models:
      source: discover
`;

describe("parseConfig: valid configs", () => {
	test("accepts a loopback forward config with defaults", () => {
		const config = parseConfig(loopbackForward());
		expect(config.version).toBe(1);
		expect(config.server.auth.mode).toBe("none");
		expect(config.server.auth.clients).toEqual([]);
		expect(config.server.limits.maxConcurrentStreams).toBeGreaterThan(0);
		expect(config.tools.enabled).toBe(false);

		const upstream = config.upstreams[0]!;
		expect(upstream.id).toBe("uk");
		expect(upstream.type).toBe("forward");
		expect(upstream.auth.type).toBe("none");
		expect(upstream.lifecycle.type).toBe("none");
		expect(upstream.ingress.anthropicMessages).toBe(false);
		expect(upstream.egress.policy).toBe("enforce");
		expect(upstream.egress.failClosed).toBe(true);
		expect(upstream.models.source).toBe("static");
		if (upstream.models.source === "static") {
			expect(upstream.models.prefix).toBe("");
			expect(staticExposedModels(upstream).map(model => model.id)).toEqual(["gpt-5", "gpt-5-mini"]);
		}
	});

	test("accepts a loopback serve config and defaults egress to monitor", () => {
		const config = parseConfig(SERVE_DISCOVER);
		const upstream = config.upstreams[0]!;
		expect(upstream.type).toBe("serve");
		expect(upstream.egress.policy).toBe("monitor");
		expect(upstream.egress.failClosed).toBe(false);
		expect(upstream.egress.probeUrls).toEqual([]);
		expect(upstream.egress.allowed).toEqual([]);
		if (upstream.models.source === "discover") {
			expect(upstream.models.prefix).toBe("");
			expect(upstream.models.discoveryPath).toBe("/v1/models");
		} else {
			throw new Error("expected discover models");
		}
	});
});

describe("parseConfig: public listeners", () => {
	const publicListen = (yaml: string): string => yaml.replace('listen: "127.0.0.1:8787"', 'listen: "0.0.0.0:8787"');
	const mtlsTls = `  tls:
    certPath: "/etc/omp-remote/tls/fullchain.pem"
    keyPath: "/etc/omp-remote/tls/privkey.pem"
    clientCaPath: "/etc/omp-remote/tls/client-ca.pem"
    requireClientCert: true
`;
	const mtlsAuth = `  auth:
    mode: mtls+bearer
    clients:
      - id: laptop
        tokenEnv: OMP_REMOTE_TOKEN
        allowModels:
          - "gpt-5"
`;

	test("rejects a non-loopback listen without TLS", () => {
		const yaml = publicListen(loopbackForward());
		expect(() => parseConfig(yaml)).toThrow(ConfigError);
		expect(() => parseConfig(yaml)).toThrow(/server\.tls/);
	});

	test("rejects public TLS that does not require a client certificate", () => {
		const yaml = publicListen(
			loopbackForward(`  tls:
    certPath: "/etc/omp-remote/tls/fullchain.pem"
    keyPath: "/etc/omp-remote/tls/privkey.pem"
    clientCaPath: "/etc/omp-remote/tls/client-ca.pem"
`),
		);
		expect(() => parseConfig(yaml)).toThrow(/server\.tls\.requireClientCert/);
	});

	test("rejects public mTLS without a client CA bundle", () => {
		const yaml = publicListen(
			loopbackForward(`  tls:
    certPath: "/etc/omp-remote/tls/fullchain.pem"
    keyPath: "/etc/omp-remote/tls/privkey.pem"
    requireClientCert: true
${mtlsAuth}`),
		);
		expect(() => parseConfig(yaml)).toThrow(/server\.tls\.clientCaPath/);
	});

	test("rejects public bearer-only auth even with client-cert TLS", () => {
		const yaml = publicListen(
			loopbackForward(`${mtlsTls}  auth:
    mode: bearer
    clients:
      - id: laptop
        tokenEnv: OMP_REMOTE_TOKEN
`),
		);
		expect(() => parseConfig(yaml)).toThrow(/server\.auth\.mode/);
		expect(() => parseConfig(yaml)).toThrow(/mtls\+bearer/);
	});

	test("requires at least one client in mtls+bearer mode", () => {
		const yaml = publicListen(
			loopbackForward(`${mtlsTls}  auth:
    mode: mtls+bearer
`),
		);
		expect(() => parseConfig(yaml)).toThrow(/at least one client/);
	});

	test("accepts a non-loopback listen with mutual TLS and bearer clients", () => {
		const yaml = publicListen(loopbackForward(`${mtlsTls}${mtlsAuth}`));
		const config = parseConfig(yaml);
		expect(config.server.tls?.certPath).toBe("/etc/omp-remote/tls/fullchain.pem");
		expect(config.server.tls?.clientCaPath).toBe("/etc/omp-remote/tls/client-ca.pem");
		expect(config.server.tls?.requireClientCert).toBe(true);
		expect(config.server.auth.mode).toBe("mtls+bearer");
		expect(config.server.auth.clients).toHaveLength(1);
		expect(config.server.auth.clients[0]!.tokenEnv).toBe("OMP_REMOTE_TOKEN");
		expect(config.server.auth.clients[0]!.allowModels).toEqual(["gpt-5"]);
	});

	test("rejects requireClientCert without a client CA bundle on any listener", () => {
		const yaml = loopbackForward(`  tls:
    certPath: "/etc/omp-remote/tls/fullchain.pem"
    keyPath: "/etc/omp-remote/tls/privkey.pem"
    requireClientCert: true
`);
		expect(() => parseConfig(yaml)).toThrow(/server\.tls\.clientCaPath/);
	});

	test("keeps loopback bearer auth working for tunnels", () => {
		const config = parseConfig(loopbackForward(`  auth:
    mode: bearer
    clients:
      - id: laptop
        tokenEnv: OMP_REMOTE_TOKEN
`));
		expect(config.server.auth.mode).toBe("bearer");
		expect(config.server.auth.clients).toHaveLength(1);
	});
});

describe("parseConfig: upstream wire", () => {
	const geminiUpstream = `  - id: gemini
    type: forward
    wire: gemini
    baseUrl: "https://generativelanguage.example.test"
    models:
      source: static
      entries:
        - id: gemini-2.5-pro
`;

	test("defaults wire to openai", () => {
		const config = parseConfig(loopbackForward());
		expect(config.upstreams[0]!.wire).toBe("openai");
	});

	test("accepts one forward upstream with wire gemini and defaults its discovery path", () => {
		const config = parseConfig(`version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: gemini
    type: forward
    wire: gemini
    baseUrl: "https://generativelanguage.example.test"
    models:
      source: discover
`);
		expect(config.upstreams[0]!.wire).toBe("gemini");
		expect(config.upstreams[0]!.models.source).toBe("discover");
		if (config.upstreams[0]!.models.source === "discover") {
			expect(config.upstreams[0]!.models.discoveryPath).toBe("/v1beta/models");
		}
	});

	test("rejects wire gemini on a serve upstream", () => {
		const yaml = `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: gemini
    type: serve
    wire: gemini
    baseUrl: "https://generativelanguage.example.test"
    models:
      source: static
      entries:
        - id: gemini-2.5-pro
`;
		expect(() => parseConfig(yaml)).toThrow(/wire/);
	});

	test("rejects more than one gemini upstream", () => {
		const yaml = `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
${geminiUpstream}${geminiUpstream.replace("id: gemini", "id: gemini2")}`;
		expect(() => parseConfig(yaml)).toThrow(/at most one upstream may use wire "gemini"/);
	});

	test("accepts openai and one gemini upstream together", () => {
		const yaml = `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
${FORWARD_UPSTREAM}${geminiUpstream}`;
		const config = parseConfig(yaml);
		expect(config.upstreams.map(upstream => upstream.wire)).toEqual(["openai", "gemini"]);
	});
});

describe("parseConfig: upstream transport security", () => {
	function upstreamYaml(options: {
		baseUrl: string;
		auth: string;
		type?: "serve" | "forward";
		wire?: "openai" | "gemini";
	}): string {
		return `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: up
    type: ${options.type ?? "forward"}
${options.wire === "gemini" ? "    wire: gemini\n" : ""}    baseUrl: "${options.baseUrl}"
    auth: ${options.auth}
    models:
      source: static
      entries:
        - id: m
`;
	}

	test("rejects bearer or inject over cleartext non-loopback upstreams", () => {
		for (const auth of ["{ type: bearer, tokenEnv: UPSTREAM_TOKEN }", "{ type: inject, tokenEnv: UPSTREAM_TOKEN, header: x-api-key }"]) {
			expect(() => parseConfig(upstreamYaml({ baseUrl: "http://upstream.example.test/v1", auth }))).toThrow(
				/baseUrl: must use https when auth\.type is bearer or inject/,
			);
		}
	});

	test("applies the rule to serve upstreams and the gemini wire", () => {
		expect(() =>
			parseConfig(
				upstreamYaml({
					baseUrl: "http://inference.example.test/v1",
					auth: "{ type: bearer, tokenEnv: UPSTREAM_TOKEN }",
					type: "serve",
				}),
			),
		).toThrow(/must use https/);

		expect(() =>
			parseConfig(
				upstreamYaml({
					baseUrl: "http://generativelanguage.example.test",
					auth: "{ type: inject, tokenEnv: GEMINI_API_KEY, header: x-goog-api-key }",
					wire: "gemini",
				}),
			),
		).toThrow(/must use https/);
	});

	test("allows https with credentials and cleartext without credentials", () => {
		const https = parseConfig(
			upstreamYaml({ baseUrl: "https://upstream.example.test/v1", auth: "{ type: bearer, tokenEnv: UPSTREAM_TOKEN }" }),
		);
		expect(https.upstreams[0]!.baseUrl).toBe("https://upstream.example.test/v1");

		const none = parseConfig(
			upstreamYaml({ baseUrl: "http://upstream.example.test/v1", auth: "{ type: none }" }),
		);
		expect(none.upstreams[0]!.auth.type).toBe("none");
	});

	test("keeps loopback http valid for tunnels and local engines", () => {
		for (const baseUrl of [
			"http://127.0.0.1:8788",
			"http://localhost:8788/v1",
			"http://127.0.0.2:8788/v1",
			"http://[::1]:8788/v1",
		]) {
			const config = parseConfig(
				upstreamYaml({ baseUrl, auth: "{ type: bearer, tokenEnv: UPSTREAM_TOKEN }" }),
			);
			expect(config.upstreams[0]!.baseUrl).toBe(baseUrl);
		}
	});
});

describe("parseConfig: reserved v1 features", () => {
	test("rejects lifecycle types other than none", () => {
		const yaml = loopbackForward().replace(
			"    models:",
			`    lifecycle:
      type: ssh
    models:`,
		);
		expect(() => parseConfig(yaml)).toThrow(new RegExp(RESERVED_V1_MESSAGE));
	});

	test("rejects anthropicMessages ingress", () => {
		const yaml = loopbackForward().replace(
			"    models:",
			`    ingress:
      anthropicMessages: true
    models:`,
		);
		expect(() => parseConfig(yaml)).toThrow(new RegExp(RESERVED_V1_MESSAGE));
	});

	test("rejects unknown config fields", () => {
		const yaml = loopbackForward(`  limits:
    maxBodyByte: 1024
`);
		expect(() => parseConfig(yaml)).toThrow(/server\.limits\.maxBodyByte: unknown field/);
	});
});

describe("parseConfig: model ids and prefixes", () => {
	test("applies prefixes and resolves routes for static and discover upstreams", () => {
		const config = parseConfig(`version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: openai
    type: forward
    baseUrl: "https://gateway.example.test/v1"
    models:
      source: static
      prefix: "openai/"
      entries:
        - id: gpt-5
  - id: vllm
    type: serve
    baseUrl: "https://vllm.example.test"
    models:
      source: discover
      prefix: "vllm/"
`);
		const staticUpstream = config.upstreams[0]!;
		expect(staticExposedModels(staticUpstream).map(model => model.id)).toEqual(["openai/gpt-5"]);

		const staticRoute = resolveModelRoute("openai/gpt-5", config.upstreams);
		expect(staticRoute?.upstreamId).toBe("openai");
		expect(staticRoute?.upstreamModelId).toBe("gpt-5");

		const discoverRoute = resolveModelRoute("vllm/qwen3-32b", config.upstreams);
		expect(discoverRoute?.upstreamId).toBe("vllm");
		expect(discoverRoute?.upstreamModelId).toBe("qwen3-32b");

		expect(resolveModelRoute("unknown-model", config.upstreams)).toBeNull();
	});

	test("rejects duplicate exposed ids across upstreams", () => {
		const yaml = `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: first
    type: forward
    baseUrl: "https://first.example.test"
    models:
      source: static
      prefix: "shared/"
      entries:
        - id: model-a
  - id: second
    type: serve
    baseUrl: "https://second.example.test"
    models:
      source: static
      prefix: "shared/"
      entries:
        - id: model-a
`;
		expect(() => parseConfig(yaml)).toThrow(/exposed model id "shared\/model-a" is already provided/);
	});

	test("rejects duplicate model ids inside one static catalog", () => {
		const yaml = loopbackForward().replace(`        - id: gpt-5-mini`, `        - id: gpt-5`);
		expect(() => parseConfig(yaml)).toThrow(/duplicate model id "gpt-5"/);
	});

	test("rejects duplicate upstream ids", () => {
		const yaml = `version: 1
server:
  listen: "127.0.0.1:8787"
upstreams:
  - id: same
    type: forward
    baseUrl: "https://a.example.test"
    models:
      source: static
      entries:
        - id: a
  - id: same
    type: serve
    baseUrl: "https://b.example.test"
    models:
      source: static
      entries:
        - id: b
`;
		expect(() => parseConfig(yaml)).toThrow(/duplicate upstream id "same"/);
	});
});

describe("helpers", () => {
	test("joinUpstreamUrl does not duplicate /v1", () => {
		expect(joinUpstreamUrl("https://host.example.test/v1", "/v1/chat/completions")).toBe(
			"https://host.example.test/v1/chat/completions",
		);
		expect(joinUpstreamUrl("https://host.example.test", "/v1/chat/completions")).toBe(
			"https://host.example.test/v1/chat/completions",
		);
		expect(joinUpstreamUrl("http://127.0.0.1:8080/v1/", "/v1/models?limit=1")).toBe(
			"http://127.0.0.1:8080/v1/models?limit=1",
		);
		expect(joinUpstreamUrl("https://host.example.test/api", "/v1/models")).toBe(
			"https://host.example.test/api/v1/models",
		);
	});

	test("parseListenAddress handles IPv4 and bracketed IPv6", () => {
		expect(parseListenAddress("localhost:8787")).toEqual({ hostname: "localhost", port: 8787 });
		expect(parseListenAddress("[::1]:8443")).toEqual({ hostname: "::1", port: 8443 });
		expect(() => parseListenAddress("localhost")).toThrow(/host:port/);
	});

	test("loadConfig reads and validates YAML from disk", async () => {
		const dir = await mkdtemp(path.join(tmpdir(), "omp-remote-models-"));
		try {
			const file = path.join(dir, "config.yaml");
			await writeFile(file, loopbackForward(), "utf8");
			const config = await loadConfig(file);
			expect(config.upstreams[0]?.id).toBe("uk");
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
