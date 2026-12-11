/**
 * Process-level sharing for the outbound tool bridge.
 *
 * Every OMP session (subagents included) binds its own extension factory, but
 * the broker accepts only one active bridge per bridge id. A module-level
 * manager therefore keeps at most one RemoteBridge per url + bridgeId and
 * counts session references: session_start/connect acquire, session_shutdown
 * releases, and the last release stops the socket. Commands from any session
 * act on the same shared instance.
 */
import { AuditLog } from "./audit";
import { RemoteBridge, type BridgeLogger } from "./bridge";
import type { BridgeConfig } from "./config";

export interface SharedBridge {
	bridge: RemoteBridge;
	release(): void;
}

interface Entry {
	key: string;
	refs: number;
	bridge: RemoteBridge;
}

export function bridgeKey(config: Pick<BridgeConfig, "url" | "bridgeId">): string {
	return `${config.url}\n${config.bridgeId ?? ""}`;
}

export class BridgeManager {
	readonly #entries = new Map<string, Entry>();

	/** Acquire a reference, creating the shared bridge on first use. */
	acquire(config: BridgeConfig, log: BridgeLogger): SharedBridge {
		const key = bridgeKey(config);
		let entry = this.#entries.get(key);
		if (!entry) {
			const bridge = new RemoteBridge(config, new AuditLog(config.auditLog), log);
			entry = { key, refs: 0, bridge };
			this.#entries.set(key, entry);
		}
		entry.refs++;
		const target = entry;
		let released = false;
		return {
			bridge: target.bridge,
			release: () => {
				if (released) return;
				released = true;
				target.refs = Math.max(0, target.refs - 1);
				if (target.refs > 0) return;
				try {
					target.bridge.stop();
				} catch {
					// Stopping is best-effort; the process is dropping the entry anyway.
				}
				if (this.#entries.get(key) === target) this.#entries.delete(key);
			},
		};
	}

	/** The live shared bridge for this config, if any session created it. */
	peek(config: Pick<BridgeConfig, "url" | "bridgeId">): RemoteBridge | undefined {
		return this.#entries.get(bridgeKey(config))?.bridge;
	}

	count(): number {
		return this.#entries.size;
	}
}
