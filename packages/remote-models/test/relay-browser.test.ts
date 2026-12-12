import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseVncTarget, prepareVncBrowserOpener } from "../src/relay/browser";

describe("vnc browser opener", () => {
	test("parses the X socket and the VNC desktop user", () => {
		expect(parseVncTarget(["X2"], "wuji  vncserver-x11-core\n")).toEqual({
			user: "wuji",
			display: ":2",
			home: "/home/wuji",
			xauthority: "/home/wuji/.Xauthority",
		});
		expect(parseVncTarget([], "wuji vncserver")).toBeUndefined();
		expect(parseVncTarget(["X0"], "root Xorg")).toBeUndefined();
	});

	test("installs a PATH shim and cleans it up", () => {
		const socketsDir = mkdtempSync(join(tmpdir(), "omp-vnc-test-"));
		writeFileSync(join(socketsDir, "X2"), "");
		const env: Record<string, string | undefined> = { PATH: "/usr/bin:/bin" };
		const opener = prepareVncBrowserOpener(env, {
			socketsDir,
			psOutput: () => "wuji  vncserver-x11-core\n",
			fileExists: () => true,
		});
		expect(opener).toBeDefined();
		expect(env.DISPLAY).toBe(":2");
		expect(env.XAUTHORITY).toBe("/home/wuji/.Xauthority");
		const shimDir = env.PATH!.split(":")[0]!;
		expect(shimDir.startsWith(tmpdir())).toBe(true);
		const shim = readFileSync(join(shimDir, "xdg-open"), "utf8");
		expect(shim).toContain("sudo -n -u wuji");
		expect(shim).toContain("DISPLAY=:2");
		opener!.cleanup();
		expect(() => readFileSync(join(shimDir, "xdg-open"))).toThrow();
		rmSync(socketsDir, { recursive: true, force: true });
	});
});
