/** Live-read allowlist used by the gate container. */

import * as fs from "node:fs/promises";
import { emptyGateAllowlist, isHostAllowlisted, parseGateAllowlistText, type GateAllowlist } from "../shared/allowlist";

type Warn = (message: string, fields?: Record<string, unknown>) => void;

interface CachedAllowlist {
	mtimeMs: number;
	size: number;
	list: GateAllowlist;
}

/** Reads the mounted allowlist on demand; keeps the last good list on parse errors. */
export class GateAllowlistStore {
	private cached: CachedAllowlist | null = null;
	private readonly warn: Warn;

	constructor(
		private readonly filePath: string | undefined,
		warn?: Warn,
	) {
		this.warn = warn ?? (() => {});
	}

	async isAllowed(host: string): Promise<boolean> {
		if (!this.filePath) return false;
		let stat;
		try {
			stat = await fs.stat(this.filePath);
		} catch {
			this.cached = null;
			return false;
		}
		if (!this.cached || stat.mtimeMs !== this.cached.mtimeMs || stat.size !== this.cached.size) {
			try {
				const raw = await fs.readFile(this.filePath, "utf8");
				const list = parseGateAllowlistText(raw);
				this.cached = { mtimeMs: stat.mtimeMs, size: stat.size, list };
			} catch (error) {
				this.warn("allowlist reload failed; keeping last good list", {
					path: this.filePath,
					error: error instanceof Error ? error.message : String(error),
				});
				this.cached = {
					mtimeMs: stat.mtimeMs,
					size: stat.size,
					list: this.cached?.list ?? emptyGateAllowlist(),
				};
			}
		}
		return isHostAllowlisted(host, this.cached?.list);
	}
}
