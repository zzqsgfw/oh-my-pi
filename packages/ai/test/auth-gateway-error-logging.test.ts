import { describe, expect, it, vi } from "bun:test";
import { logger } from "@oh-my-pi/pi-utils";
import { loggedErrorMessage, MAX_LOGGED_ERROR_LENGTH } from "../src/auth-gateway/logging";
import { gatewayFailureResponse } from "../src/auth-gateway/routes/gateway-request";

describe("loggedErrorMessage", () => {
	it("keeps short provider messages intact", () => {
		expect(loggedErrorMessage(new Error("HTTP 429: slow down"))).toBe("HTTP 429: slow down");
	});

	it("stringifies throwables that are not Errors", () => {
		expect(loggedErrorMessage("HTTP 429: body")).toBe("HTTP 429: body");
	});

	it("leaves a message at the limit alone and truncates one character past it", () => {
		const atLimit = "a".repeat(MAX_LOGGED_ERROR_LENGTH);
		expect(loggedErrorMessage(new Error(atLimit))).toBe(atLimit);

		const pastLimit = `${atLimit}b`;
		const logged = loggedErrorMessage(new Error(pastLimit));
		expect(logged).toHaveLength(MAX_LOGGED_ERROR_LENGTH);
		expect(logged).toBe(`${atLimit.slice(0, -1)}…`);
	});

	it("caps a full upstream 429 body and appends an ellipsis", () => {
		const body = `OpenAI API error (429): ${"x".repeat(64 * 1024)}`;
		const logged = loggedErrorMessage(new Error(body));
		expect(logged.length).toBe(MAX_LOGGED_ERROR_LENGTH);
		expect(logged.endsWith("…")).toBe(true);
		expect(logged).toBe(`${body.slice(0, MAX_LOGGED_ERROR_LENGTH - 1)}…`);
	});

	it("never serializes extra error fields that could carry credentials", () => {
		const error = Object.assign(new Error("invalid_grant"), {
			apiKey: "sk-secret",
			accessToken: "access-secret",
		});
		const logged = loggedErrorMessage(error);
		expect(logged).toBe("invalid_grant");
		expect(logged).not.toContain("secret");
	});
});

describe("gateway failure log fields", () => {
	it("logs the truncated message, not the raw upstream body", () => {
		const warn = vi.spyOn(logger, "warn").mockImplementation(() => {});
		try {
			const body = `OpenAI API error (429): ${"z".repeat(8192)}`;
			const response = gatewayFailureResponse(new Error(body), new AbortController().signal, "unit", "chat", "peer");
			expect(response.status).toBe(429);

			const fields = warn.mock.calls.at(-1)?.[1] as { error?: string } | undefined;
			expect(fields?.error).toHaveLength(MAX_LOGGED_ERROR_LENGTH);
			expect(fields?.error?.endsWith("…")).toBe(true);
			expect(fields?.error?.length).toBeLessThan(body.length);
		} finally {
			warn.mockRestore();
		}
	});
});
