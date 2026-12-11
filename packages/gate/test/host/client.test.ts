import { afterEach, describe, expect, it } from "bun:test";
import type { GateMode } from "@oh-my-pi/omp-gate";
import { FetchHostClient, GateClientError, createHostClient } from "@oh-my-pi/omp-gate/host/client";
import { startFakeGate } from "./fake-gate";
import type { FakeGate } from "./fake-gate";

describe("host gate client", () => {
	const gates: FakeGate[] = [];
	const servers: Array<{ stop(force?: boolean): Promise<void> }> = [];

	afterEach(async () => {
		for (const gate of gates.splice(0)) {
			await gate.stop();
		}
		for (const server of servers.splice(0)) {
			await server.stop(true);
		}
	});

	function gate(options: Parameters<typeof startFakeGate>[0] = {}): FakeGate {
		const started = startFakeGate(options);
		gates.push(started);
		return started;
	}

	function server(fetch: (request: Request) => Response | Promise<Response>): { url: string } {
		const started = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch });
		servers.push(started);
		return { url: `http://127.0.0.1:${started.port}` };
	}

	it("reads health, state, and sends the admin token", async () => {
		const fake = gate({ token: "secret-token" });
		const client = createHostClient({ baseUrl: fake.url, token: "secret-token" });

		const health = await client.health();
		expect(health.ok).toBe(true);
		expect(health.mode).toBe("dry-run");
		expect(health.version).toBe("test-gate");

		const state = await client.state();
		expect(state.mode).toBe("dry-run");
		expect(state.configHash).toBe("hash-live");
		expect(fake.requests.length).toBe(2);
		for (const request of fake.requests) {
			expect(request.token).toBe("secret-token");
		}
	});

	it("switches modes, runs checks, and reloads config", async () => {
		const fake = gate();
		const client = createHostClient({ baseUrl: `${fake.url}/` });

		const off = await client.setMode("off");
		expect(off.mode).toBe("off");
		expect(fake.state.mode).toBe("off");

		const verdict = await client.check();
		expect(verdict.ok).toBe(true);
		expect(verdict.mode).toBe("off");

		const reloaded = await client.reload({ configHash: "next-hash" });
		expect(reloaded.configHash).toBe("next-hash");
		expect(fake.requests.map(request => request.path)).toEqual(["/admin/mode", "/admin/check", "/admin/reload"]);
	});

	it("rejects an invalid mode before making a request", async () => {
		const fake = gate();
		const client = createHostClient({ baseUrl: fake.url });
		await expect(client.setMode("lock" as GateMode)).rejects.toMatchObject({ code: "invalid_response" });
		expect(fake.requests.length).toBe(0);
	});

	it("maps HTTP failures to structured http_error", async () => {
		const target = server(() => Response.json({ error: "gate exploded" }, { status: 500 }));
		const client = createHostClient({ baseUrl: target.url });
		try {
			await client.health();
			throw new Error("expected health to fail");
		} catch (error) {
			expect(error).toBeInstanceOf(GateClientError);
			const clientError = error as GateClientError;
			expect(clientError.code).toBe("http_error");
			expect(clientError.status).toBe(500);
			expect(clientError.message).toContain("gate exploded");
			expect(clientError.body).toContain("gate exploded");
		}
	});

	it("maps malformed JSON and malformed documents to invalid_response", async () => {
		const badJson = server(() => new Response("not json", { status: 200 }));
		await expect(createHostClient({ baseUrl: badJson.url }).health()).rejects.toMatchObject({
			code: "invalid_response",
		});

		const badShape = server(() => Response.json({ nonsense: true }));
		await expect(createHostClient({ baseUrl: badShape.url }).state()).rejects.toMatchObject({
			code: "invalid_response",
		});
	});

	it("rejects a non-http base URL", () => {
		expect(() => createHostClient({ baseUrl: "ftp://127.0.0.1:1" })).toThrow();
		try {
			new FetchHostClient({ baseUrl: "ftp://127.0.0.1:1" });
		} catch (error) {
			expect((error as GateClientError).code).toBe("invalid_url");
		}
	});

	it("maps connection failures to network_error", async () => {
		const target = server(() => Response.json({}));
		const client = createHostClient({ baseUrl: target.url });
		await servers.splice(servers.length - 1, 1)[0].stop(true);
		await expect(client.health()).rejects.toMatchObject({ code: "network_error" });
	});

	it("times out hanging requests", async () => {
		const target = server(async () => {
			await Bun.sleep(250);
			return Response.json({});
		});
		const client = createHostClient({ baseUrl: target.url, timeoutMs: 20 });
		await expect(client.health()).rejects.toMatchObject({ code: "timeout" });
	});
});
