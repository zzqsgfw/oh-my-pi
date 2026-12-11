/**
 * CONNECT tunnel bookkeeping and bidirectional piping.
 *
 * The registry exists so the watcher can tear down every live tunnel when the
 * egress IP drifts (`closeAll("egress_ip_drift")`). Each tunnel destroys both
 * sockets exactly once, which also releases the client and upstream fds; the
 * `closeAll`/`stop` paths never leave a socket half-open.
 */

import type { Duplex } from "node:stream";
import type { TunnelCloseReason, TunnelHandle, TunnelInfo, TunnelRegistry, TunnelTarget } from "../shared/types";

export interface OpenTunnelOptions {
	id: string;
	target: TunnelTarget;
	provider?: string | null;
	client: Duplex;
	upstream: Duplex;
	openedAt: string;
	onClose?: (info: TunnelInfo, reason: TunnelCloseReason) => void;
}

class ContainerTunnel implements TunnelHandle {
	private readonly record: {
		id: string;
		target: TunnelTarget;
		provider: string | null;
		openedAt: string;
		bytesUp: number;
		bytesDown: number;
	};
	private readonly client: Duplex;
	private readonly upstream: Duplex;
	private readonly onClose: OpenTunnelOptions["onClose"];
	private closed = false;

	constructor(options: OpenTunnelOptions) {
		this.record = {
			id: options.id,
			target: options.target,
			provider: options.provider ?? null,
			openedAt: options.openedAt,
			bytesUp: 0,
			bytesDown: 0,
		};
		this.client = options.client;
		this.upstream = options.upstream;
		this.onClose = options.onClose;
		this.wire();
	}

	get info(): TunnelInfo {
		return {
			id: this.record.id,
			target: this.record.target,
			provider: this.record.provider,
			openedAt: this.record.openedAt,
			bytesUp: this.record.bytesUp,
			bytesDown: this.record.bytesDown,
		};
	}

	close(reason: TunnelCloseReason): void {
		if (this.closed) return;
		this.closed = true;
		// destroy() is safe on already-ended sockets and releases both fds.
		this.client.destroy();
		this.upstream.destroy();
		this.onClose?.(this.info, reason);
	}

	private wire(): void {
		const client = this.client;
		const upstream = this.upstream;

		client.on("data", chunk => {
			this.record.bytesUp += chunk.length;
		});
		upstream.on("data", chunk => {
			this.record.bytesDown += chunk.length;
		});
		client.on("error", () => this.close("peer_close"));
		upstream.on("error", () => this.close("peer_close"));
		client.on("close", () => this.close("peer_close"));
		upstream.on("close", () => this.close("peer_close"));

		// pipe() carries backpressure in both directions; each side's end also
		// ends the other, then the close handlers above destroy both sockets.
		client.pipe(upstream);
		upstream.pipe(client);
	}
}

export class ContainerTunnelRegistry implements TunnelRegistry {
	private readonly tunnels = new Map<string, TunnelHandle>();
	private sequence = 0;

	get size(): number {
		return this.tunnels.size;
	}

	/** Opens, wires, and registers a tunnel. */
	open(options: Omit<OpenTunnelOptions, "onClose"> & { onClose?: OpenTunnelOptions["onClose"] }): TunnelHandle {
		const handle = new ContainerTunnel({
			...options,
			onClose: (info, reason) => {
				this.tunnels.delete(info.id);
				options.onClose?.(info, reason);
			},
		});
		this.tunnels.set(handle.info.id, handle);
		return handle;
	}

	nextId(): string {
		this.sequence += 1;
		return `t${this.sequence}`;
	}

	register(tunnel: TunnelHandle): () => void {
		this.tunnels.set(tunnel.info.id, tunnel);
		return () => {
			const current = this.tunnels.get(tunnel.info.id);
			if (current === tunnel) this.tunnels.delete(tunnel.info.id);
		};
	}

	get(id: string): TunnelHandle | null {
		return this.tunnels.get(id) ?? null;
	}

	list(): TunnelInfo[] {
		return [...this.tunnels.values()].map(tunnel => tunnel.info);
	}

	closeAll(reason: TunnelCloseReason): number {
		const handles = [...this.tunnels.values()];
		this.tunnels.clear();
		for (const handle of handles) {
			handle.close(reason);
		}
		return handles.length;
	}

	/** Close every tunnel except those whose info passes `keep`. */
	closeWhere(reason: TunnelCloseReason, keep: (info: TunnelInfo) => boolean): number {
		let closed = 0;
		for (const handle of this.tunnels.values()) {
			if (keep(handle.info)) continue;
			if (!this.tunnels.delete(handle.info.id)) continue;
			handle.close(reason);
			closed += 1;
		}
		return closed;
	}
}
