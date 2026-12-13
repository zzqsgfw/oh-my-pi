import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import * as oauth from "@oh-my-pi/pi-ai/oauth";
import type { JSXNode } from "@oh-my-pi/pi-tui";
import { resetSettingsForTest, Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import { openLoginSheet, type LoginSheetHandle } from "../../../../src/ui/overlays/panels/login-sheet";

function fakeHost() {
	let closed = 0;
	const views: Array<() => JSXNode> = [];
	const handle: LoginSheetHandle = {
		close: () => {
			closed += 1;
		},
	};
	return {
		views,
		get closed() {
			return closed;
		},
		showDialog: (view: () => JSXNode): LoginSheetHandle => {
			views.push(view);
			return handle;
		},
	};
}

beforeAll(async () => {
	resetSettingsForTest();
	await Settings.init({ inMemory: true });
});

afterAll(() => resetSettingsForTest());

describe("openLoginSheet", () => {
	it("mounts one login dialog and closes it with the sheet", () => {
		const host = fakeHost();
		const sheet = openLoginSheet(host.showDialog, { providerId: "openrouter" });
		expect(host.views).toHaveLength(1);
		sheet.close();
		expect(host.closed).toBe(1);
	});

	it("opens sign-in URLs only when the local browser is asked for", () => {
		const providers = spyOn(oauth, "getOAuthProviders").mockReturnValue([]);
		try {
			const opened: string[] = [];
			const host = fakeHost();
			const local = openLoginSheet(host.showDialog, {
				providerId: "example",
				openUrl: url => opened.push(url),
			});
			local.presentation.auth({ url: "https://auth.example.com/start" });
			expect(opened).toEqual(["https://auth.example.com/start"]);
			expect(local.state.allowOpen).toBe(true);
			local.close();

			const remote = openLoginSheet(host.showDialog, {
				providerId: "remote-box",
				providerName: "Build box",
				openBrowser: false,
				openUrl: url => opened.push(url),
			});
			remote.presentation.auth({
				url: "https://auth.example.com/remote",
				launchUrl: "http://relay-host:1455/start",
				instructions: "Approve on the build box",
			});
			// The browser stays where the callback lands; the URL is still on the sheet to copy,
			// but nothing local may open it (no launch shortcut either: that one is the relay's).
			expect(opened).toEqual(["https://auth.example.com/start"]);
			expect(remote.state.allowOpen).toBe(false);
			expect(remote.state.auth()?.url).toBe("https://auth.example.com/remote");
			expect(remote.state.auth()?.label).toBeUndefined();
			expect(remote.state.auth()?.launchUrl).toBeUndefined();
			expect(remote.state.sheetTitle).toBe("Sign in to Build box");
			remote.close();
		} finally {
			providers.mockRestore();
		}
	});

	it("drops the browser-handoff label and launch shortcut when opening is off", () => {
		const providers = spyOn(oauth, "getOAuthProviders").mockReturnValue([
			{
				id: "remote-box",
				name: "Build box",
				available: true,
				loginGroup: { title: "Build", label: "Choose a build box", order: 1 },
			},
		]);
		try {
			const opened: string[] = [];
			const host = fakeHost();
			const sheet = openLoginSheet(host.showDialog, {
				providerId: "remote-box",
				providerName: "Ignored display name",
				openBrowser: false,
				openUrl: url => opened.push(url),
			});
			sheet.presentation.auth({
				url: "https://auth.example.com/remote",
				launchUrl: "http://relay-host:1455/start",
			});
			expect(sheet.state.sheetTitle).toBe("Build box");
			expect(sheet.state.auth()?.label).toBeUndefined();
			expect(sheet.state.auth()?.launchUrl).toBeUndefined();
			// No piece (the Ctrl+click hint or the launch row) carries a local open href.
			expect(sheet.state.pieces().some(piece => piece.kind === "text" && piece.href)).toBe(false);
			expect(opened).toEqual([]);
			sheet.close();
		} finally {
			providers.mockRestore();
		}
	});

	it("answers prompts and manual-code input from the sheet", async () => {
		const host = fakeHost();
		const sheet = openLoginSheet(host.showDialog, {
			providerId: "openrouter",
			manualCode: true,
			openBrowser: false,
		});
		const answer = sheet.presentation.prompt({ message: "API key", secret: true });
		sheet.state.paste("sk-123");
		sheet.state.submit();
		expect(await answer).toBe("sk-123");

		const code = sheet.presentation.manualCode!();
		sheet.state.paste("http://127.0.0.1:1455/callback?code=abc");
		sheet.state.submit();
		expect(await code).toBe("http://127.0.0.1:1455/callback?code=abc");
		sheet.close();
	});

	it("omits manual-code input when the caller does not offer it", () => {
		const host = fakeHost();
		const sheet = openLoginSheet(host.showDialog, { providerId: "openrouter" });
		expect(sheet.presentation.manualCode).toBeUndefined();
		sheet.close();
	});

	it("aborts pending input and surfaces the cancel status", async () => {
		const host = fakeHost();
		const statuses: string[] = [];
		const sheet = openLoginSheet(host.showDialog, {
			providerId: "openrouter",
			openBrowser: false,
			onCancel: message => statuses.push(message),
		});
		const pending = sheet.presentation.prompt({ message: "Continue?" });
		sheet.state.cancel();
		expect(sheet.signal.aborted).toBe(true);
		expect(statuses).toEqual(["Login cancelled"]);
		expect(host.closed).toBe(1);
		await expect(pending).rejects.toThrow("Login cancelled");
	});
});
