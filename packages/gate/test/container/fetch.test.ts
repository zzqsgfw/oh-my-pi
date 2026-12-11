import { afterEach, describe, expect, it } from "bun:test";
import type { Server } from "bun";
import { createDnsFetch } from "../../src/container/fetch";
import type { HostResolver } from "../../src/shared/interfaces";

interface RunningServer {
	server: Server<undefined>;
	url: string;
	hosts: string[];
}

const servers: Server<undefined>[] = [];

function resolverFor(address: string): HostResolver & { calls: string[] } {
	const calls: string[] = [];
	return {
		calls,
		async resolve(hostname: string) {
			calls.push(hostname);
			return [{ address, family: 4 }];
		},
	};
}

function startServer(): RunningServer {
	const hosts: string[] = [];
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(request) {
			const url = new URL(request.url);
			hosts.push(request.headers.get("host") ?? "");
			if (url.pathname === "/redirect") {
				return Response.redirect(`${url.protocol}//${url.host}/final`, 302);
			}
			if (url.pathname === "/final") {
				return Response.json({ final: true, host: request.headers.get("host") });
			}
			return Response.json({ ok: true, host: request.headers.get("host") });
		},
	});
	servers.push(server);
	return { server, url: `http://127.0.0.1:${server.port}`, hosts };
}

afterEach(() => {
	for (const server of servers.splice(0)) server.stop(true);
});

describe("DNS-bound fetch", () => {
	it("resolves through the injected resolver and preserves the Host header", async () => {
		const target = startServer();
		const resolver = resolverFor("127.0.0.1");
		const fetchDns = createDnsFetch(resolver);

		const response = await fetchDns(`http://bench.test:${target.server.port}/echo`);
		expect(response.ok).toBe(true);
		const body = (await response.json()) as { ok: boolean; host: string };
		expect(body.ok).toBe(true);
		expect(body.host).toBe(`bench.test:${target.server.port}`);
		expect(resolver.calls).toEqual(["bench.test"]);
	});

	it("follows redirects and honors redirect: manual", async () => {
		const target = startServer();
		const resolver = resolverFor("127.0.0.1");
		const fetchDns = createDnsFetch(resolver);

		const followed = await fetchDns(`http://bench.test:${target.server.port}/redirect`);
		expect(followed.status).toBe(200);
		expect(((await followed.json()) as { final: boolean }).final).toBe(true);

		const manual = await fetchDns(`http://bench.test:${target.server.port}/redirect`, { redirect: "manual" });
		expect(manual.status).toBe(302);
		await manual.body?.cancel();
	});

	it("rejects with the resolver error instead of falling back to system DNS", async () => {
		const failing: HostResolver = {
			async resolve() {
				throw new Error("no dns.servers configured");
			},
		};
		const fetchDns = createDnsFetch(failing);
		await expect(fetchDns("http://bench.test/")).rejects.toThrow("no dns.servers configured");
	});
});
