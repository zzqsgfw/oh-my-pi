/**
 * Trusted-provider bypass list.
 *
 * This is deliberately separate from `egress.allowed` (the public egress IP
 * allowlist) and from `providers.gated` (providers that must use the gate).
 * Entries here name providers whose CONNECT targets skip the gate's
 * egress/purity self-check. Target safety (private/metadata/ports) still
 * applies. The file is read live by the gate container.
 */

export interface GateAllowlist {
	version: 1;
	/** provider id -> host patterns. A pattern may be an exact host or `*.suffix`. */
	providers: Record<string, string[]>;
}

export class GateAllowlistError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "GateAllowlistError";
	}
}

export const GATE_ALLOWLIST_VERSION = 1 as const;

/** Known trusted providers and their API hosts. Add entries as providers are onboarded. */
export const TRUSTED_PROVIDER_HOSTS: Readonly<Record<string, readonly string[]>> = {
	"kimi-code": ["api.kimi.com", "api.kimi.ai", "auth.kimi.com"],
	deepseek: ["api.deepseek.com"],
	wuji: ["ai.wuji.tech"],
};

const PROVIDER_PATTERN = /^[a-z0-9][a-z0-9._-]*$/i;
const HOST_PATTERN = /^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i;

export function emptyGateAllowlist(): GateAllowlist {
	return { version: GATE_ALLOWLIST_VERSION, providers: {} };
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizedHost(host: string): string {
	return host.trim().toLowerCase().replace(/\.$/, "");
}

/** Parse and validate the on-disk allowlist document. Throws on malformed input. */
export function parseGateAllowlist(value: unknown): GateAllowlist {
	if (!isRecord(value)) throw new GateAllowlistError("allowlist must be a JSON object");
	if (value.version !== GATE_ALLOWLIST_VERSION) {
		throw new GateAllowlistError(`unsupported allowlist version: ${String(value.version)}`);
	}
	if (!isRecord(value.providers)) throw new GateAllowlistError("allowlist.providers must be an object");
	const providers: Record<string, string[]> = {};
	for (const [provider, hosts] of Object.entries(value.providers)) {
		if (!PROVIDER_PATTERN.test(provider)) {
			throw new GateAllowlistError(`invalid provider name: ${provider}`);
		}
		if (!Array.isArray(hosts) || hosts.length === 0) {
			throw new GateAllowlistError(`provider ${provider} must list at least one host`);
		}
		const normalized: string[] = [];
		for (const host of hosts) {
			if (typeof host !== "string") throw new GateAllowlistError(`provider ${provider} has a non-string host`);
			const value = normalizedHost(host);
			if (!HOST_PATTERN.test(value)) throw new GateAllowlistError(`invalid host for ${provider}: ${host}`);
			if (!normalized.includes(value)) normalized.push(value);
		}
		providers[provider] = normalized;
	}
	return { version: GATE_ALLOWLIST_VERSION, providers };
}

export function parseGateAllowlistText(raw: string): GateAllowlist {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch (error) {
		throw new GateAllowlistError(
			`allowlist is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
	return parseGateAllowlist(parsed);
}

export function serializeGateAllowlist(list: GateAllowlist): string {
	return `${JSON.stringify(list, null, 2)}\n`;
}

/** Host matching for CONNECT targets. Exact or `*.suffix` wildcard. */
export function isHostAllowlisted(host: string, list: GateAllowlist | null | undefined): boolean {
	if (!list) return false;
	const value = normalizedHost(host);
	for (const patterns of Object.values(list.providers)) {
		for (const pattern of patterns) {
			if (pattern === value) return true;
			if (pattern.startsWith("*.")) {
				const suffix = pattern.slice(1); // ".example.com"
				if (value.endsWith(suffix) && value.length > suffix.length) return true;
			}
		}
	}
	return false;
}

export function providerAllowlistHosts(provider: string): string[] | undefined {
	const hosts = TRUSTED_PROVIDER_HOSTS[provider];
	return hosts ? [...hosts] : undefined;
}

export function addAllowlistProvider(list: GateAllowlist, provider: string, hosts: readonly string[]): GateAllowlist {
	const candidate = parseGateAllowlist({
		version: GATE_ALLOWLIST_VERSION,
		providers: { ...list.providers, [provider]: [...(list.providers[provider] ?? []), ...hosts] },
	});
	return candidate;
}

export function removeAllowlistProvider(list: GateAllowlist, provider: string): GateAllowlist {
	const providers = { ...list.providers };
	delete providers[provider];
	return parseGateAllowlist({ version: GATE_ALLOWLIST_VERSION, providers });
}
