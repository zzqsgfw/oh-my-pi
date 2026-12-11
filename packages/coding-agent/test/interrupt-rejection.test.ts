import { describe, expect, it } from "bun:test";
import { AGENT_KILL_LABEL, USER_INTERRUPT_LABEL } from "@oh-my-pi/pi-coding-agent/session/messages";
import {
	installDeliberateInterruptRejectionInterceptor,
	isDeliberateInterruptReason,
} from "@oh-my-pi/pi-coding-agent/session/interrupt-rejection";

describe("isDeliberateInterruptReason", () => {
	it("accepts exactly the deliberate interrupt labels", () => {
		expect(isDeliberateInterruptReason(USER_INTERRUPT_LABEL)).toBe(true);
		expect(isDeliberateInterruptReason(AGENT_KILL_LABEL)).toBe(true);
	});

	it("rejects everything else", () => {
		const others = [
			undefined,
			null,
			"",
			"Interrupted",
			`${USER_INTERRUPT_LABEL} `,
			new Error(USER_INTERRUPT_LABEL),
			new DOMException("aborted", "AbortError"),
			{ message: USER_INTERRUPT_LABEL },
			42,
		];
		for (const reason of others) expect(isDeliberateInterruptReason(reason)).toBe(false);
	});
});

describe("installDeliberateInterruptRejectionInterceptor", () => {
	it("consumes deliberate interrupt rejections and leaves other reasons on the fatal path", () => {
		const uninstall = installDeliberateInterruptRejectionInterceptor();
		try {
			// With no other listener, postmortem's embedded rejection listener
			// rethrows an unconsumed reason, so not throwing means the interceptor
			// returned true.
			expect(() => process.emit("unhandledRejection", USER_INTERRUPT_LABEL)).not.toThrow();
			expect(() => process.emit("unhandledRejection", AGENT_KILL_LABEL)).not.toThrow();
			expect(() => process.emit("unhandledRejection", new Error("real failure"))).toThrow("real failure");
		} finally {
			uninstall();
		}
	});

	it("shares one registration across repeated installs", () => {
		const first = installDeliberateInterruptRejectionInterceptor();
		try {
			expect(installDeliberateInterruptRejectionInterceptor()).toBe(first);
		} finally {
			first();
		}
	});
});
