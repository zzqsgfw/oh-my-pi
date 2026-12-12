/**
 * Process-level sharing for the outbound tool bridge.
 *
 * Every OMP session (subagents included) binds its own extension factory, but
 * the broker accepts only one active bridge per bridge id. A module-level
 * manager therefore keeps at most one RemoteBridge per remote/bridge key and
 * counts session references: the first acquire auto-connects, later session
 * acquire calls join the same socket, and the last release stops it.
 *
 * Pause is a manager-level hold keyed by the same remote/bridge key. It
 * survives the absence of a live entry (pause before first use is honored)
 * and makes acquire/session_start a no-op until resume, so a paused bridge is
 * never silently reconnected by a later session. Commands from any session
 * act on the same shared instance.
 */
import { createHash } from "node:crypto";
import { AuditLog } from "./audit";
import { RemoteBridge, type BridgeLogger, type BridgeState } from "./bridge";
import type { BridgeConfig } from "./config";

export interface SharedBridge {
	/** Remote/bridge key this instance is filed under. */
	readonly key: string;
	bridge: RemoteBridge;
	release(): void;
}

/**
 * Everything that identifies one remote/bridge instance. The full config is
 * hashed below, so two remotes that share a URL and token source but differ
 * in policy (allowlist, cwdRoot, safePath, timeouts, env, guard, ...) never
 * share a socket.
 */
export type BridgeKeySource = BridgeConfig;

export interface BridgeManagerEntryView {
	key: string;
	refs: number;
	state: BridgeState;
	paused: boolean;
}

interface Entry {
	key: string;
	refs: number;
	bridge: RemoteBridge;
}

function hashSecret(value: string | undefined): string {
	return createHash("sha256")
		.update(value ?? "")
		.digest("hex")
		.slice(0, 16);
}

/** JSON with sorted object keys, so equivalent configs hash identically. */
function stableStringify(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(item => stableStringify(item)).join(",")}]`;
	if (typeof value === "object" && value !== null) {
		const record = value as Record<string, unknown>;
		const keys = Object.keys(record)
			.filter(key => record[key] !== undefined)
			.sort();
		return `{${keys.map(key => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(",")}}`;
	}
	return JSON.stringify(value) ?? "null";
}

/**
 * Stable identity for a bridge instance: a digest of the whole effective
 * config (endpoint, bridge id, enabled flag, token source, TLS files, policy
 * and limits). The resolved tools-token value is hashed, never embedded, so
 * rotated tokens separate instances without leaking the secret into a key
 * that status or tests may print.
 */
export function bridgeKey(config: BridgeKeySource): string {
	const { resolvedToken, ...rest } = config;
	const digest = createHash("sha256")
		.update(stableStringify({ ...rest, token: hashSecret(resolvedToken) }))
		.digest("hex")
		.slice(0, 32);
	return `bridge:${digest}`;
}

export class BridgeManager {
	readonly #entries = new Map<string, Entry>();
	readonly #paused = new Set<string>();

	/**
	 * Acquire a reference, creating the shared bridge on first use. The
	 * first acquire connects immediately (default-on bridge); later acquires
	 * ensure a non-paused bridge is started but reuse the same socket. While
	 * the key is paused, acquire only records the reference and never starts
	 * or reconnects until {@link resume}.
	 */
	acquire(config: BridgeConfig, log: BridgeLogger, key: string = bridgeKey(config)): SharedBridge {
		let entry = this.#entries.get(key);
		if (!entry) {
			const bridge = new RemoteBridge(config, new AuditLog(config.auditLog), log);
			entry = { key, refs: 0, bridge };
			this.#entries.set(key, entry);
		}
		entry.refs++;
		if (this.#paused.has(key)) {
			entry.bridge.pause();
		} else {
			entry.bridge.start();
		}
		const target = entry;
		let released = false;
		return {
			key,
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

	/** The live shared bridge for this config/key, if any session created it. */
	peek(config: BridgeKeySource, key: string = bridgeKey(config)): RemoteBridge | undefined {
		return this.#entries.get(key)?.bridge;
	}

	/**
	 * Pause one remote/bridge key. A live socket closes immediately (new jobs
	 * are blocked), and future acquire calls stay stopped until resume, even
	 * if no entry existed yet.
	 */
	pause(target: string | BridgeKeySource): string {
		const key = this.#resolveKey(target);
		this.#paused.add(key);
		this.#entries.get(key)?.bridge.pause();
		return key;
	}

	/** Clear a pause and reconnect a live entry; otherwise connect on next acquire. */
	resume(target: string | BridgeKeySource): string {
		const key = this.#resolveKey(target);
		this.#paused.delete(key);
		this.#entries.get(key)?.bridge.resume();
		return key;
	}

	/**
	 * Forget a pause hold without reconnecting. Used when the remote or its
	 * bridge configuration disappears, so a later remote with the same key is
	 * not silently paused by a hold left from the removed one.
	 */
	clearPause(target: string | BridgeKeySource): string {
		const key = this.#resolveKey(target);
		this.#paused.delete(key);
		return key;
	}

	isPaused(target: string | BridgeKeySource): boolean {
		return this.#paused.has(this.#resolveKey(target));
	}

	pausedKeys(): string[] {
		return [...this.#paused];
	}

	/** Snapshot of live entries (status/tests). */
	list(): BridgeManagerEntryView[] {
		return [...this.#entries.values()].map(entry => ({
			key: entry.key,
			refs: entry.refs,
			state: entry.bridge.state,
			paused: entry.bridge.status().paused,
		}));
	}

	count(): number {
		return this.#entries.size;
	}

	#resolveKey(target: string | BridgeKeySource): string {
		return typeof target === "string" ? target : bridgeKey(target);
	}
}
