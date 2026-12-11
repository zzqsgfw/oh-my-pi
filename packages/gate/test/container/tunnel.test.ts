import { describe, expect, it } from "bun:test";
import { Duplex } from "node:stream";
import { ContainerTunnelRegistry } from "../../src/container/tunnel";
import type { TunnelCloseReason, TunnelHandle, TunnelInfo } from "../../src/shared/types";

/**
 * One-way fake duplex: readable side only emits what the test pushes, writable
 * side records writes. Two of these do not form the echo loop that two
 * cross-piped PassThroughs would.
 */
class FakeDuplex extends Duplex {
	written: Buffer[] = [];

	override _read(): void {}

	override _write(chunk: Buffer | string, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
		this.written.push(typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk));
		callback();
	}
}

function tick(): Promise<void> {
	return new Promise(resolve => setImmediate(resolve));
}

describe("ContainerTunnelRegistry", () => {
	it("pipes bidirectionally and counts bytes", async () => {
		const registry = new ContainerTunnelRegistry();
		const client = new FakeDuplex();
		const upstream = new FakeDuplex();
		let closedReason: TunnelCloseReason | null = null;

		const handle = registry.open({
			id: registry.nextId(),
			target: { host: "example.com", port: 443 },
			provider: "openai",
			client,
			upstream,
			openedAt: new Date().toISOString(),
			onClose: (_info, reason) => {
				closedReason = reason;
			},
		});
		expect(registry.size).toBe(1);

		client.push(Buffer.from("up-1"));
		await tick();
		expect(upstream.written.map(chunk => chunk.toString())).toEqual(["up-1"]);

		upstream.push(Buffer.from("down-1"));
		await tick();
		expect(client.written.map(chunk => chunk.toString())).toEqual(["down-1"]);

		const info = registry.list()[0];
		expect(info.bytesUp).toBe(4);
		expect(info.bytesDown).toBe(6);

		handle.close("shutdown");
		expect(closedReason!).toBe("shutdown");
		expect(registry.size).toBe(0);
		expect(client.destroyed).toBe(true);
		expect(upstream.destroyed).toBe(true);
		// close is idempotent
		handle.close("shutdown");
	});

	it("closeAll closes every tunnel exactly once and returns the count", () => {
		const registry = new ContainerTunnelRegistry();
		const reasons: TunnelCloseReason[] = [];
		for (let index = 0; index < 3; index++) {
			registry.open({
				id: registry.nextId(),
				target: { host: `example-${index}.test`, port: 443 },
				client: new FakeDuplex(),
				upstream: new FakeDuplex(),
				openedAt: new Date().toISOString(),
				onClose: (_info, reason) => reasons.push(reason),
			});
		}
		expect(registry.size).toBe(3);
		expect(registry.closeAll("egress_ip_drift")).toBe(3);
		expect(reasons).toEqual(["egress_ip_drift", "egress_ip_drift", "egress_ip_drift"]);
		expect(registry.size).toBe(0);
		expect(registry.list()).toEqual([]);
	});

	it("closes when the client side goes away", async () => {
		const registry = new ContainerTunnelRegistry();
		const client = new FakeDuplex();
		const upstream = new FakeDuplex();
		let reason: TunnelCloseReason | null = null;
		registry.open({
			id: registry.nextId(),
			target: { host: "example.test", port: 443 },
			client,
			upstream,
			openedAt: new Date().toISOString(),
			onClose: (_info, closed) => {
				reason = closed;
			},
		});
		client.destroy();
		await tick();
		expect(reason!).toBe("peer_close");
		expect(registry.size).toBe(0);
		expect(upstream.destroyed).toBe(true);
	});

	it("register/unregister/get manage externally built handles", () => {
		const registry = new ContainerTunnelRegistry();
		const info: TunnelInfo = {
			id: "external-1",
			target: { host: "example.test", port: 443 },
			provider: null,
			openedAt: new Date().toISOString(),
			bytesUp: 0,
			bytesDown: 0,
		};
		let closed = false;
		const handle: TunnelHandle = {
			info,
			close() {
				closed = true;
			},
		};
		const unregister = registry.register(handle);
		expect(registry.get("external-1")).toBe(handle);
		expect(registry.list()).toHaveLength(1);
		unregister();
		expect(registry.get("external-1")).toBeNull();

		registry.register(handle);
		expect(registry.closeAll("shutdown")).toBe(1);
		expect(closed).toBe(true);
	});
});
