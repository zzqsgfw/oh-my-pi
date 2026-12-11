/** Host-side read/write support for the trusted-provider allowlist. */

import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import {
	GateAllowlistError,
	addAllowlistProvider,
	emptyGateAllowlist,
	parseGateAllowlistText,
	providerAllowlistHosts,
	TRUSTED_PROVIDER_HOSTS,
	removeAllowlistProvider,
	serializeGateAllowlist,
	type GateAllowlist,
} from "../shared/allowlist";

/** Default: `~/.omp/gate/allowlist.json`; OMP_GATE_ALLOWLIST overrides the file. */
export function resolveGateAllowlistPath(env: Record<string, string | undefined> = process.env): string {
	const explicit = env.OMP_GATE_ALLOWLIST?.trim();
	if (explicit) return explicit;
	const home = env.HOME?.trim() || os.homedir();
	return path.join(home, ".omp", "gate", "allowlist.json");
}

function enoent(error: unknown): boolean {
	return (
		typeof error === "object" && error !== null && "code" in error && (error as { code?: unknown }).code === "ENOENT"
	);
}

export async function readGateAllowlist(file = resolveGateAllowlistPath()): Promise<GateAllowlist> {
	let raw: string;
	try {
		raw = await fs.readFile(file, "utf8");
	} catch (error) {
		if (enoent(error)) return emptyGateAllowlist();
		throw new GateAllowlistError(
			`cannot read allowlist ${file}: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
	return parseGateAllowlistText(raw);
}

export async function writeGateAllowlist(file: string, list: GateAllowlist): Promise<void> {
	const dir = path.dirname(file);
	await fs.mkdir(dir, { recursive: true, mode: 0o700 });
	const temp = path.join(dir, `.${path.basename(file)}.${process.pid}.tmp`);
	await fs.writeFile(temp, serializeGateAllowlist(list), { mode: 0o600 });
	await fs.rename(temp, file);
}

export interface AllowlistMutationResult {
	path: string;
	list: GateAllowlist;
	changed: string[];
}

export async function addTrustedProviders(
	env: Record<string, string | undefined>,
	providers: readonly string[],
): Promise<AllowlistMutationResult> {
	const file = resolveGateAllowlistPath(env);
	let list = await readGateAllowlist(file);
	const changed: string[] = [];
	for (const raw of providers) {
		const provider = raw.trim().toLowerCase();
		if (!provider) continue;
		const hosts = providerAllowlistHosts(provider);
		if (!hosts) {
			throw new GateAllowlistError(
				`unknown trusted provider "${raw}"; known: ${Object.keys(TRUSTED_PROVIDER_HOSTS).join(", ")}`,
			);
		}
		list = addAllowlistProvider(list, provider, hosts);
		changed.push(provider);
	}
	if (changed.length > 0) await writeGateAllowlist(file, list);
	return { path: file, list, changed };
}

export async function removeTrustedProviders(
	env: Record<string, string | undefined>,
	providers: readonly string[],
): Promise<AllowlistMutationResult> {
	const file = resolveGateAllowlistPath(env);
	let list = await readGateAllowlist(file);
	const changed: string[] = [];
	for (const raw of providers) {
		const provider = raw.trim().toLowerCase();
		if (!provider || !(provider in list.providers)) continue;
		list = removeAllowlistProvider(list, provider);
		changed.push(provider);
	}
	if (changed.length > 0) await writeGateAllowlist(file, list);
	return { path: file, list, changed };
}
