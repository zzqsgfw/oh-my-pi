import { describe, expect, test } from "bun:test";
import {
	assertBaseUrlTransport,
	isLoopbackHostname,
	normalizeBaseUrl,
	RemoteConfigError,
	tlsFilesConfigured,
} from "../src/config";

describe("normalizeBaseUrl", () => {
	test("trims a trailing slash but keeps a path prefix", () => {
		expect(normalizeBaseUrl("https://gateway.example/")).toBe("https://gateway.example");
		expect(normalizeBaseUrl("https://gateway.example/gw/")).toBe("https://gateway.example/gw");
		expect(normalizeBaseUrl("http://127.0.0.1:8080/relay/")).toBe("http://127.0.0.1:8080/relay");
	});

	test("rejects a missing or malformed baseUrl", () => {
		expect(() => normalizeBaseUrl("gateway.example")).toThrow(/absolute URL/);
		expect(() => normalizeBaseUrl("ftp://gateway.example")).toThrow(/http or https/);
		expect(() => normalizeBaseUrl("https://user:pass@gateway.example")).toThrow(/credentials/);
		expect(() => normalizeBaseUrl("https://gateway.example/?x=1")).toThrow(/query or fragment/);
		expect(() => normalizeBaseUrl("https://gateway.example/#frag")).toThrow(/query or fragment/);
	});
});

describe("isLoopbackHostname", () => {
	test("accepts localhost, IPv4 loopback and ::1", () => {
		for (const host of ["localhost", "LOCALHOST", "127.0.0.1", "127.9.9.9", "::1", "[::1]"]) {
			expect(isLoopbackHostname(host)).toBe(true);
		}
	});

	test("rejects other hosts", () => {
		for (const host of ["gateway.example", "10.0.0.1", "128.0.0.1", "::2"]) {
			expect(isLoopbackHostname(host)).toBe(false);
		}
	});
});

describe("tlsFilesConfigured", () => {
	test("is true when any TLS file is set", () => {
		expect(tlsFilesConfigured(undefined)).toBe(false);
		expect(tlsFilesConfigured({})).toBe(false);
		expect(tlsFilesConfigured({ caFile: "/tmp/ca.pem" })).toBe(true);
		expect(tlsFilesConfigured({ certFile: "/tmp/client.pem", keyFile: "/tmp/client.key" })).toBe(true);
		expect(tlsFilesConfigured({ pinFile: "/tmp/server.pin" })).toBe(true);
	});
});

describe("transport security", () => {
	test("rejects plain http for a non-loopback baseUrl", () => {
		expect(() => assertBaseUrlTransport("http://gateway.example", undefined)).toThrow(
			/baseUrl must use https for a non-loopback host/,
		);
	});

	test("any TLS file forces https even on loopback", () => {
		for (const tls of [
			{ caFile: "/tmp/remote-models-test/ca.pem" },
			{ certFile: "/tmp/remote-models-test/client.pem", keyFile: "/tmp/remote-models-test/client.key" },
			{ pinFile: "/tmp/remote-models-test/server.pin" },
		]) {
			expect(() => assertBaseUrlTransport("http://127.0.0.1:8080", tls)).toThrow(/must use https when tls\./);
		}
	});

	test("allows loopback http only without TLS files", () => {
		for (const baseUrl of ["http://127.0.0.1:8080", "http://127.0.0.2:8080", "http://localhost:8080"]) {
			expect(() => assertBaseUrlTransport(baseUrl, undefined)).not.toThrow();
		}
		expect(() => assertBaseUrlTransport("http://[::1]:8080", undefined)).not.toThrow();
	});

	test("allows https for non-loopback hosts with or without TLS files", () => {
		expect(() => assertBaseUrlTransport("https://gateway.example", undefined)).not.toThrow();
		expect(() => assertBaseUrlTransport("https://gateway.example", { caFile: "/tmp/ca.pem" })).not.toThrow();
	});

	test("uses the provided label in errors", () => {
		expect(() => assertBaseUrlTransport("http://gateway.example", undefined, "upstream.baseUrl")).toThrow(
			/upstream\.baseUrl must use https/,
		);
	});

	test("RemoteConfigError is exported for callers that distinguish config failures", () => {
		expect(() => normalizeBaseUrl("not-a-url")).toThrow(RemoteConfigError);
	});
});
