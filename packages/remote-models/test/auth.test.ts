import { describe, expect, test } from "bun:test";
import { AuthLiteUsageError, parseAuthLiteArgs } from "../src/auth";

describe("parseAuthLiteArgs", () => {
	test("broker with no flags", () => {
		expect(parseAuthLiteArgs(["broker"])).toEqual({ kind: "broker", flags: {} });
	});

	test("broker --bind=host:port", () => {
		expect(parseAuthLiteArgs(["broker", "--bind=127.0.0.1:9000"])).toEqual({
			kind: "broker",
			flags: { bind: "127.0.0.1:9000" },
		});
	});

	test("broker --bind host:port --trust-proxy-headers", () => {
		expect(parseAuthLiteArgs(["broker", "--bind", "0.0.0.0:81", "--trust-proxy-headers"])).toEqual({
			kind: "broker",
			flags: { bind: "0.0.0.0:81", trustProxyHeaders: true },
		});
	});

	test("broker rejects --no-auth", () => {
		expect(() => parseAuthLiteArgs(["broker", "--no-auth"])).toThrow(AuthLiteUsageError);
	});

	test("gateway with all flags", () => {
		expect(
			parseAuthLiteArgs(["gateway", "--bind=127.0.0.1:4000", "--trust-proxy-headers", "--no-auth"]),
		).toEqual({
			kind: "gateway",
			flags: { bind: "127.0.0.1:4000", trustProxyHeaders: true, noAuth: true },
		});
	});

	test("gateway boolean flags reject inline values", () => {
		expect(() => parseAuthLiteArgs(["gateway", "--no-auth=false"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["gateway", "--trust-proxy-headers=1"])).toThrow(AuthLiteUsageError);
	});

	test("login maps provider into flags.provider", () => {
		expect(parseAuthLiteArgs(["login", "anthropic"])).toEqual({
			kind: "login",
			flags: { provider: "anthropic" },
		});
	});

	test("login requires exactly one provider", () => {
		expect(() => parseAuthLiteArgs(["login"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "anthropic", "openai"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["login", "--provider=anthropic"])).toThrow(AuthLiteUsageError);
	});

	test("help", () => {
		expect(parseAuthLiteArgs(["help"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["--help"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["-h"])).toEqual({ kind: "help" });
		expect(parseAuthLiteArgs(["broker", "--help"])).toEqual({ kind: "help" });
	});

	test("usage errors", () => {
		expect(() => parseAuthLiteArgs([])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["frobnicate"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bogus"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bind"])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "--bind="])).toThrow(AuthLiteUsageError);
		expect(() => parseAuthLiteArgs(["broker", "stray"])).toThrow(AuthLiteUsageError);
	});
});
