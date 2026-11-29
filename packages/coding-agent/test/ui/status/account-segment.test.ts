/**
 * The status line names the account whose quota the session is spending.
 * A pinned login wins; otherwise the highest configured priority does.
 */
import { describe, expect, it } from "bun:test";
import { accountForStatus, type StatusListedAccount } from "../../../src/modes/view-model/status-line/host";
import { effectiveStatusSettings, segmentView } from "../../../src/ui/status/segments";
import { corpusStatusFacts } from "./fixture";

const qq: StatusListedAccount = {
	email: "one@qq.com",
	accountId: "qq",
	active: false,
	position: 2,
};
const outlook: StatusListedAccount = {
	email: "one@outlook.com",
	accountId: "outlook",
	active: false,
	position: 1,
};
const priority = (account: StatusListedAccount) => (account.accountId === "qq" ? 99 : 1);

describe("account in use", () => {
	it("shows the highest-priority login before a session has pinned one", () => {
		expect(accountForStatus([outlook, qq], priority)?.email).toBe("one@qq.com");
	});

	it("shows the pinned login even when another account has higher priority", () => {
		const pinned = { ...outlook, active: true };
		expect(accountForStatus([pinned, qq], priority)?.email).toBe("one@outlook.com");
	});

	it("skips an account parked at priority -1, including when that row is pinned", () => {
		const parked = { ...outlook, active: true };
		const priorityOf = (account: StatusListedAccount) => (account.accountId === "outlook" ? -1 : 99);
		expect(accountForStatus([parked, qq], priorityOf)?.email).toBe("one@qq.com");
	});

	it("draws the email on the account segment and hides the segment without one", () => {
		const settings = effectiveStatusSettings({ preset: "custom", sessionAccent: false });
		const shown = segmentView(
			"account",
			{ ...corpusStatusFacts(), accountEmail: "one@qq.com" },
			settings,
		);
		expect(shown?.spans.map(part => part.t).join("")).toBe("one@qq.com");
		expect(segmentView("account", corpusStatusFacts(), settings)).toBeNull();
	});
});
