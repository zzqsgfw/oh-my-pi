/**
 * Regression: trace ETags must stay fixed-size even when the child-transcript
 * fingerprint is large. The dashboard echoes the ETag in `If-None-Match`; an
 * unbounded fingerprint makes that request header exceed Bun's 16 KiB limit
 * and the next poll fails with HTTP 431.
 */

import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { handleApi } from "@oh-my-pi/omp-stats/server";
import { buildSessionTrace, TRACE_ETAG_VERSION, traceFingerprintForEtag } from "@oh-my-pi/omp-stats/trace";
import { getAgentDir, getSessionsDir } from "@oh-my-pi/pi-utils";
import { installStatsTestIsolation } from "./helpers/temp-agent";

installStatsTestIsolation("pi-stats-trace-etag-");

const T = 1_700_000_000_000;
const PROJECT = "--tmp--proj--";
const STEM = "1700000000000_etag";
const ROOT_BASE = `${STEM}.jsonl`;

async function writeHeavyFixture(childCount: number): Promise<string> {
	const projectDir = path.join(getSessionsDir(), PROJECT);
	const rootFile = path.join(projectDir, ROOT_BASE);
	const childDir = path.join(projectDir, STEM);
	await fs.mkdir(childDir, { recursive: true });
	await Bun.write(
		rootFile,
		`${JSON.stringify({ type: "session", version: 3, id: "root", timestamp: new Date(T).toISOString() })}\n`,
	);
	const child = `${JSON.stringify({ type: "session", version: 3, id: "child", timestamp: new Date(T).toISOString() })}\n`;
	for (let i = 0; i < childCount; i++) {
		// Long names mirror nested subagent transcripts and make the unbounded
		// fingerprint exceed the header budget quickly.
		const name = `agent-${String(i).padStart(4, "0")}-${"x".repeat(48)}.jsonl`;
		await Bun.write(path.join(childDir, name), child);
	}
	return rootFile;
}

describe("trace ETag", () => {
	it("misses the cached trace when a provider metadata sidecar appears", async () => {
		const projectDir = path.join(getSessionsDir(), PROJECT);
		const rootFile = path.join(projectDir, "1700000000099_provider.jsonl");
		const iso = (ms: number) => new Date(ms).toISOString();
		const at = T + 1000;
		const entries = [
			{ type: "session", version: 3, id: "provider", timestamp: iso(T), cwd: "/tmp/proj" },
			{
				type: "message",
				id: "u1",
				parentId: null,
				timestamp: iso(at),
				message: { role: "user", content: [{ type: "text", text: "hi" }], timestamp: at },
			},
			{
				type: "message",
				id: "a1",
				parentId: "u1",
				timestamp: iso(T + 3000),
				message: {
					role: "assistant",
					model: "m-1",
					provider: "p",
					timestamp: T + 2000,
					completedAt: T + 3000,
					clientRequestId: "req-etag",
					content: [{ type: "text", text: "done" }],
					usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2, cost: { total: 0.001 } },
					stopReason: "stop",
				},
			},
		];
		await fs.mkdir(projectDir, { recursive: true });
		await Bun.write(rootFile, entries.map(entry => JSON.stringify(entry)).join("\n"));

		const url = `http://127.0.0.1/api/session/trace?file=${encodeURIComponent(rootFile)}`;
		const first = await handleApi(new Request(url));
		expect(first.status).toBe(200);
		const etag = first.headers.get("ETag");
		expect(etag).not.toBeNull();
		const firstBody = (await first.json()) as { tracks: Array<{ spans: Array<Record<string, unknown>> }> };
		const firstSpan = firstBody.tracks[0].spans.find(span => span.kind === "model");
		expect(firstSpan?.clientRequestId).toBe("req-etag");
		expect(firstSpan?.relayRequestId).toBeUndefined();

		const unchanged = await handleApi(new Request(url, { headers: { "If-None-Match": etag! } }));
		expect(unchanged.status).toBe(304);
		await unchanged.arrayBuffer();

		const sidecarDir = path.join(getAgentDir(), "provider-events");
		await fs.mkdir(sidecarDir, { recursive: true });
		await Bun.write(
			path.join(sidecarDir, "req-etag.json"),
			JSON.stringify({
				v: 1,
				event: "request.end",
				clientRequestId: "req-etag",
				relayRequestId: "relay-etag",
				account: { email: "dev@example.com" },
				ttftMs: 120,
				durationMs: 900,
				status: 200,
				usage: { input: 1, output: 2, cacheRead: 0, cacheWrite: 0, totalTokens: 3 },
			}),
		);

		const changed = await handleApi(new Request(url, { headers: { "If-None-Match": etag! } }));
		expect(changed.status).toBe(200);
		const changedEtag = changed.headers.get("ETag");
		expect(changedEtag).not.toBe(etag);
		const changedBody = (await changed.json()) as { tracks: Array<{ spans: Array<Record<string, unknown>> }> };
		const changedSpan = changedBody.tracks[0].spans.find(span => span.kind === "model");
		expect(changedSpan).toMatchObject({
			relayRequestId: "relay-etag",
			account: { email: "dev@example.com" },
			server: { ttft: 120, duration: 900, status: 200 },
			serverUsage: { input: 1, output: 2, totalTokens: 3 },
		});
	});

	it("hashes an oversized child fingerprint to a fixed-size header value", async () => {
		const rootFile = await writeHeavyFixture(400);
		const fingerprint = await traceFingerprintForEtag(rootFile);
		expect(fingerprint).toBeDefined();
		// The raw fingerprint is intentionally large; only its digest is sent back.
		expect(fingerprint?.childFingerprint.length).toBeGreaterThan(16 * 1024);

		const trace = await buildSessionTrace(rootFile, fingerprint);
		const wireEtag = `"${TRACE_ETAG_VERSION}:${trace.etag}"`;
		expect(wireEtag.length).toBeLessThan(128);
		expect(new TextEncoder().encode(`If-None-Match: ${wireEtag}`).length).toBeLessThan(1024);

		// The HTTP layer must emit that same compact value and still revalidate.
		const url = `http://127.0.0.1/api/session/trace?file=${encodeURIComponent(rootFile)}`;
		const first = await handleApi(new Request(url));
		expect(first.status).toBe(200);
		const responseEtag = first.headers.get("ETag");
		expect(responseEtag).toBe(wireEtag);
		await first.arrayBuffer();

		const revalidated = await handleApi(new Request(url, { headers: { "If-None-Match": responseEtag! } }));
		expect(revalidated.status).toBe(304);
	});
});
