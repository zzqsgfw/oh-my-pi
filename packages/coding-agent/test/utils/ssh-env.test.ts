import { describe, expect, it } from "bun:test";
import { dropInheritedLoopbackSshEnv } from "../../src/utils/ssh-env";

describe("dropInheritedLoopbackSshEnv", () => {
	it("drops loopback SSH vars inherited by a local TTY with a display", () => {
		const env: NodeJS.ProcessEnv = {
			SSH_CLIENT: "127.0.0.1 37302 22",
			SSH_CONNECTION: "127.0.0.1 37302 127.0.0.1 22",
			DISPLAY: ":1",
		};
		expect(dropInheritedLoopbackSshEnv(env, true)).toBe(true);
		expect(env.SSH_CLIENT).toBeUndefined();
		expect(env.SSH_CONNECTION).toBeUndefined();
		expect(env.DISPLAY).toBe(":1");
	});

	it("keeps real SSH sessions and remote endpoints", () => {
		const remote = {
			SSH_CONNECTION: "10.0.0.2 50000 10.0.0.1 22",
			DISPLAY: ":1",
		};
		expect(dropInheritedLoopbackSshEnv(remote, true)).toBe(false);
		expect(remote.SSH_CONNECTION).toBe("10.0.0.2 50000 10.0.0.1 22");

		const withTty = {
			SSH_TTY: "/dev/pts/3",
			SSH_CONNECTION: "127.0.0.1 1 127.0.0.1 22",
			DISPLAY: ":1",
		};
		expect(dropInheritedLoopbackSshEnv(withTty, true)).toBe(false);
	});

	it("does nothing without a local TTY or display", () => {
		const noTty = { SSH_CONNECTION: "127.0.0.1 1 127.0.0.1 22", DISPLAY: ":1" };
		expect(dropInheritedLoopbackSshEnv(noTty, false)).toBe(false);
		const noDisplay = { SSH_CONNECTION: "127.0.0.1 1 127.0.0.1 22" };
		expect(dropInheritedLoopbackSshEnv(noDisplay, true)).toBe(false);
	});
});
