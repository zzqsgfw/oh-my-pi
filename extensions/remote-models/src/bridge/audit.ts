import { appendFile } from "node:fs/promises";

/**
 * Local-only JSONL audit log. Never contains the token, env values or output
 * bytes; argv may include caller-supplied data, so the file stays on the
 * local machine and is created with mode 0600.
 */
export class AuditLog {
	readonly #file: string | undefined;

	constructor(file: string | undefined) {
		this.#file = file;
	}

	async write(event: string, fields: Record<string, unknown>): Promise<void> {
		if (!this.#file) return;
		const line = JSON.stringify({ ts: new Date().toISOString(), event, ...fields });
		try {
			await appendFile(this.#file, `${line}\n`, { encoding: "utf8", mode: 0o600 });
		} catch (error) {
			console.error(`[remote-models] audit write failed: ${error instanceof Error ? error.message : String(error)}`);
		}
	}
}
