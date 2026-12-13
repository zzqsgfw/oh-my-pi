import { describe, expect, test } from "bun:test";
import { CredentialPool, type StoredCredential } from "@oh-my-pi/pi-ai/auth/pool";
import type { OAuthCredential } from "@oh-my-pi/pi-ai/auth/types";

function oauth(fields: Partial<OAuthCredential>): OAuthCredential {
	return {
		type: "oauth",
		refresh: `refresh-${fields.email ?? fields.accountId ?? "x"}`,
		access: `access-${fields.email ?? fields.accountId ?? "x"}`,
		expires: 0,
		...fields,
	} as OAuthCredential;
}

function makePool(deleted: number[]): CredentialPool {
	const store = {
		deleteAuthCredential: async (id: number) => {
			deleted.push(id);
			return true;
		},
		acknowledgeLocalChanges: () => {},
	};
	return new CredentialPool(
		store as never,
		{
			policies: {},
			blockHealth: {} as never,
			sources: {} as never,
			onReset: () => {},
		} as never,
	);
}

describe("CredentialPool duplicate pruning", () => {
	test("merges the same account stored under accountId and email identity keys", async () => {
		const deleted: number[] = [];
		const pool = makePool(deleted);
		const entries: StoredCredential[] = [
			// Older login only exposed the account id.
			{ id: 3, credential: oauth({ accountId: "acct-example-0001", email: "user@example.test" }) },
			// Later login exposed the email as the identity key.
			{ id: 4, credential: oauth({ email: "user@example.test" }) },
		];
		const kept = await pool.pruneDuplicates("antigravity-cli", entries);
		expect(kept.map(entry => entry.id)).toEqual([4]);
		expect(deleted).toEqual([3]);
	});

	test("keeps credentials for different accounts", async () => {
		const deleted: number[] = [];
		const pool = makePool(deleted);
		const kept = await pool.pruneDuplicates("antigravity-cli", [
			{ id: 1, credential: oauth({ email: "a@example.test" }) },
			{ id: 2, credential: oauth({ email: "b@example.test" }) },
		]);
		expect(kept.map(entry => entry.id)).toEqual([1, 2]);
		expect(deleted).toEqual([]);
	});
});
