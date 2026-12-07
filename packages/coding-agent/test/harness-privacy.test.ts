import { afterEach, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import { harnessPrivacySettings } from "@oh-my-pi/pi-coding-agent/privacy-settings";
import { buildSystemPrompt } from "@oh-my-pi/pi-coding-agent/system-prompt";
import {
	displayHarnessCwd,
	displayHarnessPath,
	formatDateInTimeZone,
	formatHarnessDate,
	harnessPrivacy,
	HARNESS_PRIVACY_OFF,
	isSupportedTimeZone,
} from "@oh-my-pi/pi-coding-agent/utils/harness-privacy";
import { formatLocalCalendarDate } from "@oh-my-pi/pi-coding-agent/utils/local-date";
import { removeSyncWithRetries } from "@oh-my-pi/pi-utils";

const PRIVACY = harnessPrivacy(true, "UTC");

describe("harness privacy date", () => {
	const at = new Date("2026-12-07T17:30:00.000Z");

	it("formats the model-visible date as ISO in the configured neutral zone", () => {
		expect(formatDateInTimeZone(at, "Asia/Singapore")).toBe("2026-12-08");
		expect(formatDateInTimeZone(at, "UTC")).toBe("2026-12-07");
		expect(formatDateInTimeZone(at, "Not/AZone")).toBe("2026-12-07");
		expect(formatHarnessDate(at, harnessPrivacy(true, "Asia/Singapore"))).toBe("2026-12-08");
	});

	it("keeps the host-local date when privacy is off", () => {
		expect(formatHarnessDate(at, HARNESS_PRIVACY_OFF)).toBe(formatLocalCalendarDate(at));
	});

	it("accepts IANA zones and rejects unknown ones", () => {
		expect(isSupportedTimeZone("Asia/Singapore")).toBe(true);
		expect(isSupportedTimeZone("UTC")).toBe(true);
		expect(isSupportedTimeZone("Not/AZone")).toBe(false);
	});
});

describe("harness privacy paths", () => {
	const home = "/home/alice";
	const cwd = "/home/alice/work/project";

	it("makes workspace paths cwd-relative and home paths home-relative", () => {
		expect(displayHarnessPath(`${cwd}/src/a.ts`, PRIVACY, { cwd, home })).toBe("src/a.ts");
		expect(displayHarnessPath(cwd, PRIVACY, { cwd, home })).toBe(".");
		expect(displayHarnessPath(`${home}/notes.md`, PRIVACY, { cwd, home })).toBe("~/notes.md");
		expect(displayHarnessPath(home, PRIVACY, { cwd, home })).toBe("~");
		expect(displayHarnessPath(`${home}/.omp/agent/AGENTS.md`, PRIVACY, { cwd, home })).toBe("~/.omp/agent/AGENTS.md");
	});

	it("never emits the absolute path or username when a relative path is usable", () => {
		const outside = "/opt/team/data";
		const shown = displayHarnessPath(outside, PRIVACY, { cwd, home });
		expect(shown).toBe("../../../../opt/team/data");
		expect(shown).not.toContain(home);
		expect(displayHarnessPath("local://PLAN.md", PRIVACY, { cwd, home })).toBe("local://PLAN.md");
	});

	it("renders the cwd as home-relative, or as the neutral current-directory marker", () => {
		expect(displayHarnessCwd(cwd, PRIVACY, home)).toBe("~/work/project");
		expect(displayHarnessCwd(home, PRIVACY, home)).toBe("~");
		expect(displayHarnessCwd("/srv/app", PRIVACY, home)).toBe(".");
	});

	it("leaves paths untouched when privacy is off", () => {
		expect(displayHarnessPath(`${cwd}/src/a.ts`, HARNESS_PRIVACY_OFF, { cwd, home })).toBe(`${cwd}/src/a.ts`);
		expect(displayHarnessCwd(cwd, HARNESS_PRIVACY_OFF, home)).toBe(cwd);
	});
});

describe("harness privacy settings", () => {
	it("reads the opt-in flag and neutral zone from settings", () => {
		expect(harnessPrivacySettings(Settings.isolated())).toMatchObject({ enabled: false });
		expect(harnessPrivacySettings(Settings.isolated({ "privacy.harness": true, "privacy.timezone": "UTC" }))).toEqual(
			{
				enabled: true,
				timeZone: "UTC",
			},
		);
	});

	it("reads the documented environment overrides", () => {
		const flag = Bun.env.PI_HARNESS_PRIVACY;
		const zone = Bun.env.PI_HARNESS_PRIVACY_TIMEZONE;
		try {
			Bun.env.PI_HARNESS_PRIVACY = "1";
			Bun.env.PI_HARNESS_PRIVACY_TIMEZONE = "UTC";
			expect(harnessPrivacySettings(Settings.isolated())).toEqual({ enabled: true, timeZone: "UTC" });
		} finally {
			if (flag === undefined) delete Bun.env.PI_HARNESS_PRIVACY;
			else Bun.env.PI_HARNESS_PRIVACY = flag;
			if (zone === undefined) delete Bun.env.PI_HARNESS_PRIVACY_TIMEZONE;
			else Bun.env.PI_HARNESS_PRIVACY_TIMEZONE = zone;
		}
	});
});

describe("system prompt harness privacy", () => {
	let tempRoot: string | undefined;

	afterEach(() => {
		if (tempRoot) removeSyncWithRetries(tempRoot);
		tempRoot = undefined;
	});

	it("renders no home path, OS release, or absolute workspace path while enabled", async () => {
		tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "omp-harness-privacy-"));
		const home = path.join(tempRoot, "alice");
		const cwd = path.join(home, "work", "project");
		const cwdContext = path.join(cwd, "AGENTS.md");
		const parentContext = path.join(home, "AGENTS.md");
		const subContext = path.join(home, "deep", "AGENTS.md");
		const extraRoot = path.join(home, "shared");
		for (const dir of [cwd, home, path.dirname(subContext), extraRoot]) fs.mkdirSync(dir, { recursive: true });

		const homedir = spyOn(os, "homedir").mockReturnValue(home);
		const platform = spyOn(os, "platform").mockReturnValue("linux");
		const release = spyOn(os, "release").mockReturnValue("6.8.0-private-kernel");
		try {
			const build = (privacy: typeof PRIVACY) =>
				buildSystemPrompt({
					cwd,
					contextFiles: [
						{ path: cwdContext, content: "cwd rules" },
						{ path: parentContext, content: "parent rules" },
					],
					skills: [],
					rules: [],
					toolNames: [],
					activeRepoContext: null,
					additionalWorkspaceRoots: [extraRoot],
					workspaceTree: {
						rootPath: cwd,
						rendered: "",
						truncated: false,
						totalLines: 0,
						agentsMdFiles: [subContext],
					},
					harnessPrivacy: privacy,
				});

			const privateText = (await build(PRIVACY)).systemPrompt.join("\n\n");
			expect(privateText).not.toContain(home);
			expect(privateText).not.toContain("6.8.0-private-kernel");
			expect(privateText).toContain("OS: linux");
			expect(privateText).toContain(`<file path="AGENTS.md">`);
			expect(privateText).toContain(`<file path="~/AGENTS.md">`);
			expect(privateText).toContain("- ~/deep/AGENTS.md");
			expect(privateText).toContain("- ~/shared");

			const defaultText = (await build(HARNESS_PRIVACY_OFF)).systemPrompt.join("\n\n");
			expect(defaultText).toContain(`<file path="${cwdContext}">`);
			expect(defaultText).toContain("6.8.0-private-kernel");
			expect(defaultText).toContain(subContext);
		} finally {
			homedir.mockRestore();
			platform.mockRestore();
			release.mockRestore();
		}
	});
});
