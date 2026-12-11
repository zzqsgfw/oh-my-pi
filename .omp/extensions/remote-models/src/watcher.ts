/**
 * File watcher for the multi-remote inventory.
 *
 * The remote runtime wants every declarative change (a `remotes/*.json` edit,
 * a rotated token file, a renewed certificate) applied without a reload
 * command. `fs.watch` only reports direct children of a directory, so this
 * watcher takes the set of directories that matter — the `remotes/` directory
 * plus the parent directory of every token/certificate file — and coalesces
 * bursts with a short debounce before asking the runtime to reload.
 *
 * Directories that do not exist yet are watched through their nearest
 * existing ancestor; a later reload re-targets the watcher once the real
 * directory appears (e.g. the first `connect` creating `remotes/`).
 *
 * One watcher instance is shared by every session in the process; the runtime
 * starts it on the first session and stops it on the last.
 */
import * as fs from "node:fs";
import * as path from "node:path";

/** Default debounce: long enough to absorb temp-file + rename writes. */
export const DEFAULT_WATCH_DEBOUNCE_MS = 150;

export interface RemoteWatcherOptions {
	/** Coalescing window before `onReload` fires. Defaults to 150 ms. */
	debounceMs?: number;
	/** Called (at most one in flight) after a quiet period. */
	onReload(reason: string): void | Promise<void>;
	/** Watcher-level failure (a directory vanished, permissions changed). */
	onError?(message: string): void;
}

/**
 * Debounced directory watcher. `setDirs` is idempotent and cheap; call it
 * after every inventory load so newly referenced token/cert directories are
 * watched and stale ones are dropped.
 */
export class RemoteWatcher {
	readonly #debounceMs: number;
	readonly #onReload: RemoteWatcherOptions["onReload"];
	readonly #onError: RemoteWatcherOptions["onError"];
	/** Directories the runtime asked for (may not exist yet). */
	#desired = new Set<string>();
	/** Directories actually watched after resolving to existing ancestors. */
	readonly #watchers = new Map<string, fs.FSWatcher>();
	#timer: ReturnType<typeof setTimeout> | undefined;
	#running = false;
	#firing = false;
	#dirty = false;

	constructor(options: RemoteWatcherOptions) {
		this.#debounceMs = Math.max(1, options.debounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS);
		this.#onReload = options.onReload;
		this.#onError = options.onError;
	}

	get active(): boolean {
		return this.#running;
	}

	/** Directories currently watched (resolved ancestors, not the request). */
	get watchedDirs(): string[] {
		return [...this.#watchers.keys()];
	}

	start(): void {
		this.#running = true;
		this.#refresh();
	}

	stop(): void {
		this.#running = false;
		this.#dirty = false;
		if (this.#timer !== undefined) {
			clearTimeout(this.#timer);
			this.#timer = undefined;
		}
		for (const dir of this.#watchers.keys()) this.#unwatch(dir);
		this.#desired.clear();
	}

	setDirs(dirs: Iterable<string>): void {
		const next = new Set<string>();
		for (const dir of dirs) next.add(path.resolve(dir));
		if (next.size === this.#desired.size && [...next].every(dir => this.#desired.has(dir))) return;
		this.#desired = next;
		this.#refresh();
	}

	/** Schedule a debounced reload (no-op while stopped or already pending). */
	trigger(reason = "watch"): void {
		if (!this.#running) return;
		if (this.#firing) {
			this.#dirty = true;
			return;
		}
		if (this.#timer !== undefined) return;
		const timer = setTimeout(() => {
			this.#timer = undefined;
			void this.#fire(reason);
		}, this.#debounceMs);
		timer.unref?.();
		this.#timer = timer;
	}

	async #fire(reason: string): Promise<void> {
		if (!this.#running) return;
		this.#firing = true;
		try {
			await this.#onReload(reason);
		} catch (error) {
			this.#onError?.(error instanceof Error ? error.message : String(error));
		} finally {
			this.#firing = false;
			if (this.#dirty && this.#running) {
				this.#dirty = false;
				this.trigger("watch");
			}
		}
	}

	#refresh(): void {
		if (!this.#running) return;
		const watchDirs = new Set<string>();
		for (const dir of this.#desired) {
			const existing = nearestExistingDir(dir);
			if (existing !== undefined) watchDirs.add(existing);
		}
		for (const dir of this.#watchers.keys()) {
			if (!watchDirs.has(dir)) this.#unwatch(dir);
		}
		for (const dir of watchDirs) this.#watch(dir);
	}

	#watch(dir: string): void {
		if (this.#watchers.has(dir)) return;
		let watcher: fs.FSWatcher;
		try {
			watcher = fs.watch(dir, { persistent: false }, () => this.trigger("watch"));
		} catch (error) {
			this.#onError?.(`cannot watch ${dir}: ${error instanceof Error ? error.message : String(error)}`);
			return;
		}
		watcher.on("error", error => {
			this.#unwatch(dir);
			this.#onError?.(`watch on ${dir} failed: ${error instanceof Error ? error.message : String(error)}`);
		});
		this.#watchers.set(dir, watcher);
	}

	#unwatch(dir: string): void {
		const watcher = this.#watchers.get(dir);
		if (!watcher) return;
		this.#watchers.delete(dir);
		try {
			watcher.close();
		} catch {
			// Already closed.
		}
	}
}

/** Closest existing directory at or above `dir` (root always exists). */
function nearestExistingDir(dir: string): string | undefined {
	let current = path.resolve(dir);
	for (;;) {
		try {
			if (fs.statSync(current).isDirectory()) return current;
		} catch {
			// Missing or unreadable: walk up.
		}
		const parent = path.dirname(current);
		if (parent === current) return undefined;
		current = parent;
	}
}
