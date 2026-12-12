import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import type { BunFile } from "bun";
import { buildTlsFetchOptions, startTlsProxy, TlsProxyRegistry, type TlsProxyHandle } from "../src/tls-proxy";

function opensslAvailable(): boolean {
	try {
		execFileSync("openssl", ["version"], { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
}

interface TestCerts {
	ca: string;
	cert: string;
	key: string;
	clientCert: string;
	clientKey: string;
}

/** Generate a throwaway CA and server certificate for 127.0.0.1 in a temp dir. */
function generateCerts(dir: string): TestCerts {
	const run = (args: string[]) => execFileSync("openssl", args, { stdio: "ignore" });
	const caKey = join(dir, "ca.key");
	const caCrt = join(dir, "ca.crt");
	const srvKey = join(dir, "server.key");
	const srvCsr = join(dir, "server.csr");
	const srvCrt = join(dir, "server.crt");
	const ext = join(dir, "server.ext");
	run([
		"req",
		"-x509",
		"-newkey",
		"rsa:2048",
		"-nodes",
		"-keyout",
		caKey,
		"-out",
		caCrt,
		"-days",
		"1",
		"-subj",
		"/CN=remote-models-test-ca",
	]);
	run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=localhost"]);
	writeFileSync(ext, "subjectAltName=IP:127.0.0.1,DNS:localhost\n");
	run([
		"x509",
		"-req",
		"-in",
		srvCsr,
		"-CA",
		caCrt,
		"-CAkey",
		caKey,
		"-CAcreateserial",
		"-out",
		srvCrt,
		"-days",
		"1",
		"-extfile",
		ext,
	]);
	const cliKey = join(dir, "client.key");
	const cliCsr = join(dir, "client.csr");
	const cliCrt = join(dir, "client.crt");
	run([
		"req",
		"-newkey",
		"rsa:2048",
		"-nodes",
		"-keyout",
		cliKey,
		"-out",
		cliCsr,
		"-subj",
		"/CN=remote-models-test-client",
	]);
	run([
		"x509",
		"-req",
		"-in",
		cliCsr,
		"-CA",
		caCrt,
		"-CAkey",
		caKey,
		"-CAserial",
		join(dir, "ca.srl"),
		"-out",
		cliCrt,
		"-days",
		"1",
	]);
	return { ca: caCrt, cert: srvCrt, key: srvKey, clientCert: cliCrt, clientKey: cliKey };
}

const describeTls = opensslAvailable() ? describe : describe.skip;

describeTls("TLS CA proxy", () => {
	let dir = "";
	let upstream: ReturnType<typeof Bun.serve> | undefined;
	let remoteBaseUrl = "";
	let handle: TlsProxyHandle | undefined;

	beforeAll(async () => {
		dir = mkdtempSync(join(tmpdir(), "omp-remote-models-tls-"));
		const certs = generateCerts(dir);
		const encoder = new TextEncoder();
		upstream = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			tls: { cert: Bun.file(certs.cert), key: Bun.file(certs.key) },
			async fetch(request) {
				const url = new URL(request.url);
				if (url.pathname === "/healthz") return new Response("ok");
				if (url.pathname === "/v1/pi/models") {
					return Response.json({ data: [{ id: "proxied-model" }] }, { headers: { "x-upstream": "yes" } });
				}
				if (url.pathname === "/v1/echo") {
					return Response.json({
						method: request.method,
						authorization: request.headers.get("authorization"),
						body: await request.text(),
					});
				}
				if (url.pathname === "/v1/redirect") {
					return new Response(null, { status: 302, headers: { location: "/v1/pi/models" } });
				}
				if (url.pathname === "/v1/gzip") {
					const body = gzipSync(encoder.encode("hello-gzip"));
					return new Response(body, {
						headers: { "content-encoding": "gzip", "content-type": "text/plain" },
					});
				}
				if (url.pathname === "/v1/stream") {
					return new Response(
						new ReadableStream({
							start(controller) {
								controller.enqueue(encoder.encode("first,"));
								setTimeout(() => {
									controller.enqueue(encoder.encode("second"));
									controller.close();
								}, 10);
							},
						}),
					);
				}
				return new Response("not found", { status: 404 });
			},
		});
		remoteBaseUrl = `https://127.0.0.1:${upstream.port}/v1`;
		handle = await startTlsProxy({ remoteBaseUrl, caFile: certs.ca });
	});

	afterAll(() => {
		handle?.close();
		if (upstream) void upstream.stop(true);
		if (dir) rmSync(dir, { recursive: true, force: true });
	});

	test("listens only on loopback and mirrors the remote path", () => {
		expect(handle).toBeDefined();
		expect(handle!.baseUrl.startsWith("http://127.0.0.1:")).toBe(true);
		expect(handle!.baseUrl.endsWith("/v1")).toBe(true);
	});

	test("forwards GET and preserves upstream headers", async () => {
		const response = await fetch(`${handle!.baseUrl}/pi/models`);
		expect(response.status).toBe(200);
		expect(response.headers.get("x-upstream")).toBe("yes");
		const payload = (await response.json()) as { data: Array<{ id: string }> };
		expect(payload.data[0]!.id).toBe("proxied-model");
	});

	test("forwards POST bodies and the authorization header", async () => {
		const response = await fetch(`${handle!.baseUrl}/echo`, {
			method: "POST",
			headers: { authorization: "Bearer test-token", "content-type": "application/json" },
			body: JSON.stringify({ hello: "world" }),
		});
		const payload = (await response.json()) as { method: string; authorization: string; body: string };
		expect(payload.method).toBe("POST");
		expect(payload.authorization).toBe("Bearer test-token");
		expect(JSON.parse(payload.body)).toEqual({ hello: "world" });
	});

	test("streams the response body through", async () => {
		const response = await fetch(`${handle!.baseUrl}/stream`);
		expect(await response.text()).toBe("first,second");
	});

	test("delivers a decoded body without stale encoding headers", async () => {
		const response = await fetch(`${handle!.baseUrl}/gzip`);
		expect(response.status).toBe(200);
		expect(response.headers.get("content-encoding")).toBeNull();
		const body = await response.text();
		expect(body).toBe("hello-gzip");
		// Bun may re-add a content-length for the local reply; it must describe
		// the decoded body, never the compressed bytes.
		const length = response.headers.get("content-length");
		if (length !== null) expect(Number(length)).toBe(new TextEncoder().encode(body).length);
	});

	test("does not follow upstream redirects", async () => {
		const response = await fetch(`${handle!.baseUrl}/redirect`, { redirect: "manual" });
		expect(response.status).toBe(302);
		expect(response.headers.get("location")).toBe("/v1/pi/models");
	});

	test("rejects a missing CA file", async () => {
		await expect(startTlsProxy({ remoteBaseUrl, caFile: join(dir, "absent.pem") })).rejects.toThrow(/does not exist/);
	});

	test("rejects a cleartext remote URL when TLS files are configured", async () => {
		await expect(
			startTlsProxy({ remoteBaseUrl: "http://127.0.0.1:9/v1", caFile: handle!.caFile }),
		).rejects.toThrow(/must use https/);
		await expect(
			startTlsProxy({
				remoteBaseUrl: "http://127.0.0.1:9/v1",
				certFile: handle!.certFile ?? "/tmp/unused-client.pem",
				keyFile: handle!.keyFile ?? "/tmp/unused-client.key",
			}),
		).rejects.toThrow(/must use https/);
	});

	test("registry shares one listener and stops after the last release", async () => {
		const registry = new TlsProxyRegistry();
		const first = await registry.acquire({ remoteBaseUrl, caFile: handle!.caFile });
		const second = await registry.acquire({ remoteBaseUrl, caFile: handle!.caFile });
		try {
			expect(second.handle.port).toBe(first.handle.port);
			expect(registry.count()).toBe(1);
			first.release();
			expect(registry.count()).toBe(1);
			const response = await fetch(`${second.handle.baseUrl}/pi/models`);
			expect(response.status).toBe(200);
			second.release();
			expect(registry.count()).toBe(0);
		} finally {
			registry.closeAll();
		}
	});
});

describe("buildTlsFetchOptions", () => {
	test("maps ca, cert and key paths to Bun files", () => {
		const dir = mkdtempSync(join(tmpdir(), "omp-remote-models-tlsopts-"));
		try {
			const ca = join(dir, "ca.pem");
			const cert = join(dir, "client.pem");
			const key = join(dir, "client.key");
			for (const file of [ca, cert, key]) writeFileSync(file, "pem");
			const tls = buildTlsFetchOptions({ caFile: ca, certFile: cert, keyFile: key });
			expect((tls.ca as BunFile).name).toBe(ca);
			expect((tls.cert as BunFile).name).toBe(cert);
			expect((tls.key as BunFile).name).toBe(key);

			const caOnly = buildTlsFetchOptions({ caFile: ca });
			expect((caOnly.ca as BunFile).name).toBe(ca);
			expect(caOnly.cert).toBeUndefined();
			expect(caOnly.key).toBeUndefined();

			// A half-configured pair must never be attached silently.
			const halfPair = buildTlsFetchOptions({ certFile: cert });
			expect(halfPair.ca).toBeUndefined();
			expect(halfPair.cert).toBeUndefined();
			expect(halfPair.key).toBeUndefined();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describeTls("TLS CA proxy mTLS", () => {
	let dir = "";
	let certs: TestCerts;
	let upstream: ReturnType<typeof Bun.serve> | undefined;
	let remoteBaseUrl = "";

	beforeAll(() => {
		dir = mkdtempSync(join(tmpdir(), "omp-remote-models-mtls-"));
		certs = generateCerts(dir);
		upstream = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			tls: {
				cert: Bun.file(certs.cert),
				key: Bun.file(certs.key),
				ca: Bun.file(certs.ca),
				requestCert: true,
				rejectUnauthorized: true,
			},
			fetch(request) {
				const url = new URL(request.url);
				if (url.pathname === "/healthz") return new Response("ok");
				return new Response("mtls-ok");
			},
		});
		remoteBaseUrl = `https://127.0.0.1:${upstream.port}`;
	});

	afterAll(() => {
		if (upstream) void upstream.stop(true);
		if (dir) rmSync(dir, { recursive: true, force: true });
	});

	test("presents the client certificate to a gateway that requires mTLS", async () => {
		const handle = await startTlsProxy({
			remoteBaseUrl,
			caFile: certs.ca,
			certFile: certs.clientCert,
			keyFile: certs.clientKey,
		});
		try {
			expect(handle.mtls).toBe(true);
			const response = await fetch(`${handle.baseUrl}/healthz`);
			expect(response.status).toBe(200);
			expect(await response.text()).toBe("ok");
		} finally {
			handle.close();
		}
	});

	test("reports a missing client certificate instead of silently downgrading", async () => {
		const handle = await startTlsProxy({ remoteBaseUrl, caFile: certs.ca });
		try {
			expect(handle.mtls).toBe(false);
			const response = await fetch(`${handle.baseUrl}/healthz`);
			expect(response.status).toBe(502);
			const payload = (await response.json()) as { error?: { message?: string } };
			expect(payload.error?.message).toContain("mTLS");
			const stats = handle.stats();
			expect(stats.failures).toBe(1);
			expect(stats.lastFailure).toContain("TLS handshake failed");
			expect(stats.lastFailure).toContain("tls.certFile/tls.keyFile");
		} finally {
			handle.close();
		}
	});

	test("rejects a client certificate without its key", async () => {
		await expect(startTlsProxy({ remoteBaseUrl, certFile: certs.clientCert })).rejects.toThrow(/provided together/);
	});

	test("rejects a TLS proxy with no TLS files", async () => {
		await expect(startTlsProxy({ remoteBaseUrl })).rejects.toThrow(/requires/);
	});

	test("rejects a missing client key file", async () => {
		await expect(
			startTlsProxy({
				remoteBaseUrl,
				caFile: certs.ca,
				certFile: certs.clientCert,
				keyFile: join(dir, "absent.key"),
			}),
		).rejects.toThrow(/does not exist/);
	});

	test("keeps CA-only and mTLS proxy entries apart", async () => {
		const registry = new TlsProxyRegistry();
		const caOnly = await registry.acquire({ remoteBaseUrl, caFile: certs.ca });
		const full = await registry.acquire({
			remoteBaseUrl,
			caFile: certs.ca,
			certFile: certs.clientCert,
			keyFile: certs.clientKey,
		});
		try {
			expect(registry.count()).toBe(2);
			expect(full.handle.mtls).toBe(true);
			expect(caOnly.handle.mtls).toBe(false);
		} finally {
			caOnly.release();
			full.release();
			registry.closeAll();
		}
	});
});
