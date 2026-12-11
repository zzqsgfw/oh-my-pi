/**
 * Host-side gate config store.
 *
 * The live config (`~/.config/omp/gate/config.json`) is only ever written by
 * this module: `ensure()` stakes defaults, the tuning skill edits a draft, and
 * `apply()` validates guardrails + the tunable whitelist, backs up the old
 * file, and atomically renames the draft into place. Live configs are never
 * edited in place by callers.
 *
 * Validation is strict: unknown properties, malformed URLs, non-IP DNS
 * servers, invalid CIDRs, and regexes that do not compile are rejected with
 * dotted-path issues so `omp gate config apply` can report them verbatim.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import * as fs from "node:fs/promises";
import * as net from "node:net";
import * as path from "node:path";
import type {
	ApplyConfigRequest,
	ApplyConfigResult,
	ConfigStore,
	ConfigStoreOptions,
	ConfigValidationIssue,
	ConfigValidationResult,
	CreateDraftOptions,
	GateDraft,
	LoadedGateConfig,
	TuningSession,
	UpdateSessionInfo,
} from "../shared/interfaces";
import { configWriteIssues, isTunablePath } from "../shared/policy";
import {
	GATE_MODES,
	GUARDRAIL_PATHS,
	PURITY_BENCHMARK_NAMES,
	PURITY_FLAG_NAMES,
	SYSTEM_CLOCK,
	createDefaultGateConfig,
	isGuardrailPath,
} from "../shared/types";
import type { Clock, GateConfig } from "../shared/types";

/** Default lifetime of a tuning session (draft + apply token). */
export const DEFAULT_TUNING_SESSION_TTL_MS = 30 * 60_000;

const CONFIG_MODE = 0o600;
const SESSION_STATUS_ACTIVE = "active";
const SESSION_STATUS_APPLIED = "applied";
const SESSION_STATUS_EXPIRED = "expired";
const SESSION_STATUS_FINISHED = "finished";

/* ------------------------------------------------------------------------- */
/* Errors                                                                     */
/* ------------------------------------------------------------------------- */

export type GateConfigErrorCode = "missing" | "invalid" | "io";

/** Thrown for invalid or unreadable configs. Validation failures carry issues. */
export class GateConfigError extends Error {
	readonly code: GateConfigErrorCode;
	readonly issues: ConfigValidationIssue[];
	readonly path: string | null;

	constructor(
		code: GateConfigErrorCode,
		message: string,
		options: { issues?: ConfigValidationIssue[]; path?: string | null; cause?: unknown } = {},
	) {
		super(message, options.cause === undefined ? undefined : { cause: options.cause });
		this.name = "GateConfigError";
		this.code = code;
		this.issues = options.issues ?? [];
		this.path = options.path ?? null;
	}
}

/* ------------------------------------------------------------------------- */
/* Canonical hashing                                                          */
/* ------------------------------------------------------------------------- */

function canonicalize(value: unknown): string {
	if (value === null || typeof value !== "object") {
		const encoded = JSON.stringify(value);
		return encoded === undefined ? "null" : encoded;
	}
	if (Array.isArray(value)) {
		return `[${value.map(item => canonicalize(item)).join(",")}]`;
	}
	const record = value as Record<string, unknown>;
	const keys = Object.keys(record).sort();
	return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
}

function sha256(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

function readPath(value: unknown, dotted: string): unknown {
	let current: unknown = value;
	for (const key of dotted.split(".")) {
		if (current === null || typeof current !== "object" || Array.isArray(current)) {
			return undefined;
		}
		current = (current as Record<string, unknown>)[key];
	}
	return current;
}

/** Content hash of a config document; insensitive to key order and formatting. */
export function hashGateConfig(config: GateConfig): string {
	return sha256(canonicalize(config));
}

/**
 * Hash of the immutable guardrail subtree. `apply()` compares this against the
 * value captured when the tuning session opened and against the draft.
 */
export function hashGuardrails(config: GateConfig): string {
	const picked: Record<string, unknown> = {};
	for (const guardrail of GUARDRAIL_PATHS) {
		const value = readPath(config, guardrail);
		picked[guardrail] = value === undefined ? null : structuredClone(value);
	}
	return sha256(canonicalize(picked));
}

/**
 * Dotted paths whose values differ between two configs. Arrays compare as a
 * single atomic path (`dns.servers`, `dns.candidates`, ...), matching the
 * granularity of `tuning.allowedPaths`.
 */
export function changedConfigPaths(before: unknown, after: unknown, prefix = ""): string[] {
	if (
		before !== null &&
		after !== null &&
		typeof before === "object" &&
		typeof after === "object" &&
		!Array.isArray(before) &&
		!Array.isArray(after)
	) {
		const beforeRecord = before as Record<string, unknown>;
		const afterRecord = after as Record<string, unknown>;
		const keys = new Set([...Object.keys(beforeRecord), ...Object.keys(afterRecord)]);
		const changed: string[] = [];
		for (const key of [...keys].sort()) {
			changed.push(...changedConfigPaths(beforeRecord[key], afterRecord[key], prefix ? `${prefix}.${key}` : key));
		}
		return changed;
	}
	if (Array.isArray(before) && Array.isArray(after)) {
		return canonicalize(before) === canonicalize(after) ? [] : [prefix];
	}
	return canonicalize(before) === canonicalize(after) ? [] : [prefix];
}

/* ------------------------------------------------------------------------- */
/* Strict validation                                                          */
/* ------------------------------------------------------------------------- */

const TOP_LEVEL_KEYS = ["gate", "dns", "traces", "purity", "egress", "providers", "tuning"] as const;
const GATE_KEYS = ["port", "defaultMode"] as const;
const DNS_KEYS = ["servers", "candidates", "protocol", "timeoutMs", "cacheTtlSec", "leak"] as const;
const DNS_LEAK_KEYS = ["url", "forbidCountries", "requireCountries", "requireAnyResolver"] as const;
const TRACES_KEYS = ["hosts", "requireLoc", "requireWarpOff", "requireGatewayOff", "requireApiOpenai"] as const;
const PURITY_KEYS = [
	"sources",
	"requireSources",
	"hardFlags",
	"blockSuspicious",
	"maxRisk",
	"minTrustScore",
	"classification",
	"country",
	"asn",
	"isp",
	"signals",
] as const;
const CLASSIFICATION_KEYS = ["denyRegex", "hosting"] as const;
const COUNTRY_KEYS = ["mustMatchTrace", "forbid"] as const;
const LIST_KEYS = ["allow", "deny"] as const;
const SIGNALS_KEYS = ["deny"] as const;
const EGRESS_KEYS = ["probeUrls", "allowed", "intervalMs", "freshnessMs", "failClosed"] as const;
const PROVIDERS_KEYS = ["gated", "hosts"] as const;
const TUNING_KEYS = ["allowedPaths", "maxIterations", "minImprovement"] as const;

const HOSTING_POLICIES = ["allow", "warn", "block"] as const;
const DNS_PROTOCOLS = ["udp", "tcp"] as const;
const COUNTRY_CODE_PATTERN = /^[A-Z]{2}$/;

function joinPath(prefix: string, key: string | number): string {
	return prefix ? `${prefix}.${key}` : String(key);
}

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isHttpUrl(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === "http:" || url.protocol === "https:";
	} catch {
		return false;
	}
}

/** IP address or CIDR block, v4 or v6. */
export function isIpOrCidr(value: string): boolean {
	const slash = value.indexOf("/");
	if (slash === -1) {
		return net.isIP(value) !== 0;
	}
	const address = value.slice(0, slash);
	const prefixText = value.slice(slash + 1);
	const family = net.isIP(address);
	if (family === 0 || !/^\d{1,3}$/.test(prefixText)) {
		return false;
	}
	const prefix = Number(prefixText);
	return prefix >= 0 && prefix <= (family === 4 ? 32 : 128);
}

interface Range {
	min?: number;
	max?: number;
}

class Validator {
	readonly issues: ConfigValidationIssue[] = [];

	fail(pathname: string, message: string): void {
		this.issues.push({ path: pathname, message });
	}

	object(value: unknown, pathname: string): Record<string, unknown> | null {
		if (!isObject(value)) {
			this.fail(pathname, "expected an object");
			return null;
		}
		return value;
	}

	keys(value: Record<string, unknown>, pathname: string, allowed: readonly string[]): void {
		for (const key of Object.keys(value)) {
			if (!allowed.includes(key)) {
				this.fail(joinPath(pathname, key), `unknown property "${key}"`);
			}
		}
	}

	string(value: unknown, pathname: string, options: { allowEmpty?: boolean } = {}): string | null {
		if (typeof value !== "string") {
			this.fail(pathname, "expected a string");
			return null;
		}
		if (!options.allowEmpty && value.trim().length === 0) {
			this.fail(pathname, "must not be empty");
			return null;
		}
		return value;
	}

	boolean(value: unknown, pathname: string): boolean | null {
		if (typeof value !== "boolean") {
			this.fail(pathname, "expected a boolean");
			return null;
		}
		return value;
	}

	number(value: unknown, pathname: string, range: Range = {}): number | null {
		if (typeof value !== "number" || !Number.isFinite(value)) {
			this.fail(pathname, "expected a number");
			return null;
		}
		if (range.min !== undefined && value < range.min) {
			this.fail(pathname, `must be >= ${range.min}`);
			return null;
		}
		if (range.max !== undefined && value > range.max) {
			this.fail(pathname, `must be <= ${range.max}`);
			return null;
		}
		return value;
	}

	integer(value: unknown, pathname: string, range: Range = {}): number | null {
		if (typeof value !== "number" || !Number.isInteger(value)) {
			this.fail(pathname, "expected an integer");
			return null;
		}
		return this.number(value, pathname, range);
	}

	enumValue<T extends string>(value: unknown, pathname: string, allowed: readonly T[]): T | null {
		if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
			this.fail(pathname, `expected one of ${allowed.join(", ")}`);
			return null;
		}
		return value as T;
	}

	stringArray(
		value: unknown,
		pathname: string,
		itemCheck?: (item: string, itemPath: string) => void,
	): string[] | null {
		if (!Array.isArray(value)) {
			this.fail(pathname, "expected an array of strings");
			return null;
		}
		const result: string[] = [];
		for (let index = 0; index < value.length; index++) {
			const item = value[index];
			if (typeof item !== "string") {
				this.fail(`${pathname}.${index}`, "expected a string");
				continue;
			}
			itemCheck?.(item, `${pathname}.${index}`);
			result.push(item);
		}
		return result;
	}

	enumArray<T extends string>(value: unknown, pathname: string, allowed: readonly T[]): T[] | null {
		const seen = new Set<string>();
		const result = this.stringArray(value, pathname, (item, itemPath) => {
			if (!(allowed as readonly string[]).includes(item)) {
				this.fail(itemPath, `expected one of ${allowed.join(", ")}`);
			} else if (seen.has(item)) {
				this.fail(itemPath, `duplicate value "${item}"`);
			} else {
				seen.add(item);
			}
		});
		return result as T[] | null;
	}

	stringRecord(value: unknown, pathname: string, itemCheck?: (item: string, itemPath: string) => void): void {
		const record = this.object(value, pathname);
		if (!record) {
			return;
		}
		for (const [key, item] of Object.entries(record)) {
			const itemPath = joinPath(pathname, key);
			if (key.trim().length === 0) {
				this.fail(itemPath, "key must not be empty");
			}
			if (typeof item !== "string" || item.trim().length === 0) {
				this.fail(itemPath, "expected a non-empty string");
				continue;
			}
			itemCheck?.(item, itemPath);
		}
	}
}

function checkCountryCode(validator: Validator, value: string, pathname: string): void {
	if (!COUNTRY_CODE_PATTERN.test(value)) {
		validator.fail(pathname, "expected an ISO 3166-1 alpha-2 country code (e.g. SG)");
	}
}

function validateGateSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "gate", GATE_KEYS);
	validator.integer(value.port, "gate.port", { min: 1, max: 65535 });
	validator.enumValue(value.defaultMode, "gate.defaultMode", GATE_MODES);
}

function validateDnsCandidates(validator: Validator, value: unknown): void {
	if (!Array.isArray(value)) {
		validator.fail("dns.candidates", "expected an array of DNS server lists");
		return;
	}
	for (let index = 0; index < value.length; index++) {
		const groupPath = `dns.candidates.${index}`;
		const group = value[index];
		const servers = validator.stringArray(group, groupPath, (item, itemPath) => {
			if (net.isIP(item) === 0) {
				validator.fail(itemPath, "expected an IP address");
			}
		});
		if (servers && servers.length === 0) {
			validator.fail(groupPath, "candidate list must not be empty");
		}
	}
}

function validateDnsSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "dns", DNS_KEYS);
	validator.stringArray(value.servers, "dns.servers", (item, itemPath) => {
		if (net.isIP(item) === 0) {
			validator.fail(itemPath, "expected an IP address");
		}
	});
	validateDnsCandidates(validator, value.candidates);
	validator.enumValue(value.protocol, "dns.protocol", DNS_PROTOCOLS);
	validator.integer(value.timeoutMs, "dns.timeoutMs", { min: 1 });
	validator.integer(value.cacheTtlSec, "dns.cacheTtlSec", { min: 0 });

	const leak = validator.object(value.leak, "dns.leak");
	if (!leak) {
		return;
	}
	validator.keys(leak, "dns.leak", DNS_LEAK_KEYS);
	const leakUrl = validator.string(leak.url, "dns.leak.url");
	if (leakUrl && !isHttpUrl(leakUrl)) {
		validator.fail("dns.leak.url", "expected an http(s) URL");
	}
	validator.stringArray(leak.forbidCountries, "dns.leak.forbidCountries", (item, itemPath) =>
		checkCountryCode(validator, item, itemPath),
	);
	validator.stringArray(leak.requireCountries, "dns.leak.requireCountries", (item, itemPath) =>
		checkCountryCode(validator, item, itemPath),
	);
	validator.boolean(leak.requireAnyResolver, "dns.leak.requireAnyResolver");
}

function validateTracesSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "traces", TRACES_KEYS);
	validator.stringRecord(value.hosts, "traces.hosts");
	const requireLoc = validator.string(value.requireLoc, "traces.requireLoc", { allowEmpty: true });
	if (requireLoc) {
		checkCountryCode(validator, requireLoc, "traces.requireLoc");
	}
	validator.boolean(value.requireWarpOff, "traces.requireWarpOff");
	validator.boolean(value.requireGatewayOff, "traces.requireGatewayOff");
	validator.boolean(value.requireApiOpenai, "traces.requireApiOpenai");
}

function validatePuritySources(validator: Validator, value: unknown): void {
	const sources = validator.object(value, "purity.sources");
	if (!sources) {
		return;
	}
	validator.keys(sources, "purity.sources", PURITY_BENCHMARK_NAMES);
	for (const name of PURITY_BENCHMARK_NAMES) {
		const sourcePath = `purity.sources.${name}`;
		const source = validator.object(sources[name], sourcePath);
		if (!source) {
			continue;
		}
		validator.keys(source, sourcePath, ["url", "timeoutMs"]);
		const url = validator.string(source.url, `${sourcePath}.url`);
		if (url && !isHttpUrl(url)) {
			validator.fail(`${sourcePath}.url`, "expected an http(s) URL");
		}
		validator.integer(source.timeoutMs, `${sourcePath}.timeoutMs`, { min: 1 });
	}
}

function validatePuritySection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "purity", PURITY_KEYS);
	validatePuritySources(validator, value.sources);
	validator.enumArray(value.requireSources, "purity.requireSources", PURITY_BENCHMARK_NAMES);
	validator.enumArray(value.hardFlags, "purity.hardFlags", PURITY_FLAG_NAMES);
	validator.boolean(value.blockSuspicious, "purity.blockSuspicious");
	validator.number(value.maxRisk, "purity.maxRisk", { min: 0, max: 100 });
	validator.number(value.minTrustScore, "purity.minTrustScore", { min: 0, max: 100 });

	const classification = validator.object(value.classification, "purity.classification");
	if (classification) {
		validator.keys(classification, "purity.classification", CLASSIFICATION_KEYS);
		validator.stringArray(classification.denyRegex, "purity.classification.denyRegex", (item, itemPath) => {
			try {
				new RegExp(item);
			} catch {
				validator.fail(itemPath, "expected a valid regular expression");
			}
		});
		validator.enumValue(classification.hosting, "purity.classification.hosting", HOSTING_POLICIES);
	}

	const country = validator.object(value.country, "purity.country");
	if (country) {
		validator.keys(country, "purity.country", COUNTRY_KEYS);
		validator.boolean(country.mustMatchTrace, "purity.country.mustMatchTrace");
		validator.stringArray(country.forbid, "purity.country.forbid", (item, itemPath) =>
			checkCountryCode(validator, item, itemPath),
		);
	}

	for (const key of ["asn", "isp"] as const) {
		const list = validator.object(value[key], `purity.${key}`);
		if (!list) {
			continue;
		}
		validator.keys(list, `purity.${key}`, LIST_KEYS);
		validator.stringArray(list.allow, `purity.${key}.allow`);
		validator.stringArray(list.deny, `purity.${key}.deny`);
	}

	const signals = validator.object(value.signals, "purity.signals");
	if (signals) {
		validator.keys(signals, "purity.signals", SIGNALS_KEYS);
		validator.stringArray(signals.deny, "purity.signals.deny");
	}
}

function validateEgressSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "egress", EGRESS_KEYS);
	validator.stringArray(value.probeUrls, "egress.probeUrls", (item, itemPath) => {
		if (!isHttpUrl(item)) {
			validator.fail(itemPath, "expected an http(s) URL");
		}
	});
	validator.stringArray(value.allowed, "egress.allowed", (item, itemPath) => {
		if (!isIpOrCidr(item)) {
			validator.fail(itemPath, "expected an IP address or CIDR block");
		}
	});
	validator.integer(value.intervalMs, "egress.intervalMs", { min: 1 });
	validator.integer(value.freshnessMs, "egress.freshnessMs", { min: 1 });
	validator.boolean(value.failClosed, "egress.failClosed");
}

function validateProvidersSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "providers", PROVIDERS_KEYS);
	validator.stringArray(value.gated, "providers.gated");
	const hosts = validator.object(value.hosts, "providers.hosts");
	if (!hosts) {
		return;
	}
	for (const [provider, list] of Object.entries(hosts)) {
		validator.stringArray(list, joinPath("providers.hosts", provider));
	}
}

function validateTuningSection(validator: Validator, value: Record<string, unknown>): void {
	validator.keys(value, "tuning", TUNING_KEYS);
	validator.stringArray(value.allowedPaths, "tuning.allowedPaths");
	validator.integer(value.maxIterations, "tuning.maxIterations", { min: 1 });
	validator.number(value.minImprovement, "tuning.minImprovement", { min: 0 });
}

function validateTunablePaths(validator: Validator, config: GateConfig): void {
	const seen = new Set<string>();
	const allowedPaths = config.tuning.allowedPaths;
	for (let index = 0; index < allowedPaths.length; index++) {
		const tunable = allowedPaths[index];
		const itemPath = `tuning.allowedPaths.${index}`;
		if (isGuardrailPath(tunable)) {
			validator.fail(itemPath, `guardrail path "${tunable}" cannot be tunable`);
		} else if (seen.has(tunable)) {
			validator.fail(itemPath, `duplicate path "${tunable}"`);
		} else if (readPath(config, tunable) === undefined) {
			validator.fail(itemPath, `unknown config path "${tunable}"`);
		} else if (!isTunablePath(tunable)) {
			// The live config is not allowed to widen its own tunable surface
			// (e.g. adding `purity.blockSuspicious` by hand).
			validator.fail(itemPath, `path "${tunable}" is not a built-in tunable`);
		}
		seen.add(tunable);
	}
}

/** Strict validation of an arbitrary JSON value against the gate schema. */
export function validateGateConfig(candidate: unknown): ConfigValidationResult {
	const validator = new Validator();
	const root = validator.object(candidate, "");
	if (root) {
		validator.keys(root, "", TOP_LEVEL_KEYS);

		const gate = validator.object(root.gate, "gate");
		if (gate) {
			validateGateSection(validator, gate);
		}
		const dns = validator.object(root.dns, "dns");
		if (dns) {
			validateDnsSection(validator, dns);
		}
		const traces = validator.object(root.traces, "traces");
		if (traces) {
			validateTracesSection(validator, traces);
		}
		const purity = validator.object(root.purity, "purity");
		if (purity) {
			validatePuritySection(validator, purity);
		}
		const egress = validator.object(root.egress, "egress");
		if (egress) {
			validateEgressSection(validator, egress);
		}
		const providers = validator.object(root.providers, "providers");
		if (providers) {
			validateProvidersSection(validator, providers);
		}
		const tuning = validator.object(root.tuning, "tuning");
		if (tuning) {
			validateTuningSection(validator, tuning);
		}
	}

	if (validator.issues.length > 0) {
		return { ok: false, issues: validator.issues, config: null, hash: null, guardrailHash: null };
	}

	const config = candidate as GateConfig;
	validateTunablePaths(validator, config);
	if (validator.issues.length > 0) {
		return { ok: false, issues: validator.issues, config: null, hash: null, guardrailHash: null };
	}
	return {
		ok: true,
		issues: [],
		config,
		hash: hashGateConfig(config),
		guardrailHash: hashGuardrails(config),
	};
}

export function formatGateConfig(config: GateConfig): string {
	return `${JSON.stringify(config, null, 2)}\n`;
}

/** Parse and strictly validate a config document; throws GateConfigError with issues. */
export function parseGateConfigDocument(raw: string, origin: string): GateConfig {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch (error) {
		throw new GateConfigError("invalid", `invalid JSON in ${origin}: ${errorMessage(error)}`, {
			path: origin,
			issues: [{ path: "", message: `invalid JSON: ${errorMessage(error)}` }],
			cause: error,
		});
	}
	const result = validateGateConfig(parsed);
	if (!result.ok || !result.config) {
		throw new GateConfigError(
			"invalid",
			`invalid gate config in ${origin}: ${result.issues[0]?.message ?? "unknown"}`,
			{
				path: origin,
				issues: result.issues,
			},
		);
	}
	return result.config;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isEnoent(error: unknown): boolean {
	return typeof error === "object" && error !== null && (error as NodeJS.ErrnoException).code === "ENOENT";
}

/* ------------------------------------------------------------------------- */
/* Filesystem helpers                                                         */
/* ------------------------------------------------------------------------- */

/** Write `data` through a sibling temp file and rename, then fsync the directory. */
export async function atomicWriteFile(filePath: string, data: string, mode = CONFIG_MODE): Promise<void> {
	const directory = path.dirname(filePath);
	await fs.mkdir(directory, { recursive: true, mode: 0o700 });
	const temporary = path.join(
		directory,
		`.${path.basename(filePath)}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`,
	);
	const handle = await fs.open(temporary, "w", mode);
	try {
		await handle.writeFile(data, "utf8");
		await handle.sync();
	} finally {
		await handle.close();
	}
	try {
		await fs.rename(temporary, filePath);
	} catch (error) {
		await fs.rm(temporary, { force: true }).catch(() => {});
		throw error;
	}
	// Directory fsync makes the rename durable; unsupported on some filesystems.
	try {
		const directoryHandle = await fs.open(directory, "r");
		try {
			await directoryHandle.sync();
		} finally {
			await directoryHandle.close();
		}
	} catch {
		// Best effort only.
	}
}

async function readFileIfExists(filePath: string): Promise<string | null> {
	try {
		return await fs.readFile(filePath, "utf8");
	} catch (error) {
		if (isEnoent(error)) {
			return null;
		}
		throw new GateConfigError("io", `failed to read ${filePath}: ${errorMessage(error)}`, {
			path: filePath,
			cause: error,
		});
	}
}

/* ------------------------------------------------------------------------- */
/* Integrity marker                                                           */
/* ------------------------------------------------------------------------- */

export interface GateConfigIntegrity {
	version: 1;
	algorithm: "sha256";
	hash: string;
	guardrailHash: string;
	writtenAt: string;
	writer: string;
}

export interface ConfigIntegrityStatus {
	ok: boolean;
	signed: boolean;
	expectedHash: string | null;
	actualHash: string | null;
	guardrailsMatch: boolean | null;
	reasons: string[];
}

/** Optional integrity sidecar, `config.json.sig`. Not a security boundary (same UID). */
export function integrityPathFor(configPath: string): string {
	return `${configPath}.sig`;
}

export async function readIntegrityMarker(configPath: string): Promise<GateConfigIntegrity | null> {
	const raw = await readFileIfExists(integrityPathFor(configPath));
	if (raw === null) {
		return null;
	}
	try {
		const parsed = JSON.parse(raw) as Partial<GateConfigIntegrity>;
		if (
			parsed.version !== 1 ||
			parsed.algorithm !== "sha256" ||
			typeof parsed.hash !== "string" ||
			typeof parsed.guardrailHash !== "string"
		) {
			return null;
		}
		return parsed as GateConfigIntegrity;
	} catch {
		return null;
	}
}

/* ------------------------------------------------------------------------- */
/* Tuning sessions                                                            */
/* ------------------------------------------------------------------------- */

interface StoredTuningSession extends TuningSession {
	status:
		| typeof SESSION_STATUS_ACTIVE
		| typeof SESSION_STATUS_APPLIED
		| typeof SESSION_STATUS_EXPIRED
		| typeof SESSION_STATUS_FINISHED;
	appliedAt: string | null;
}

function isStoredSession(value: unknown): value is StoredTuningSession {
	if (!isObject(value)) {
		return false;
	}
	return (
		typeof value.id === "string" &&
		typeof value.token === "string" &&
		typeof value.draftPath === "string" &&
		typeof value.createdAt === "string" &&
		typeof value.expiresAt === "string" &&
		typeof value.guardrailHash === "string" &&
		typeof value.status === "string" &&
		(value.finishMode === undefined || value.finishMode === "on" || value.finishMode === "dry-run") &&
		(value.status === SESSION_STATUS_ACTIVE ||
			value.status === SESSION_STATUS_APPLIED ||
			value.status === SESSION_STATUS_EXPIRED ||
			value.status === SESSION_STATUS_FINISHED)
	);
}

function tokensEqual(left: string, right: string): boolean {
	const a = Buffer.from(left, "utf8");
	const b = Buffer.from(right, "utf8");
	return a.length === b.length && timingSafeEqual(a, b);
}

/* ------------------------------------------------------------------------- */
/* FileConfigStore                                                            */
/* ------------------------------------------------------------------------- */

export interface FileConfigStoreOptions extends ConfigStoreOptions {
	/** Write and verify the `config.json.sig` integrity marker. Default true. */
	integrity?: boolean;
}

interface SessionLookup {
	session: StoredTuningSession;
	file: string;
}

type SessionLookupResult =
	| { status: "ok"; lookup: SessionLookup }
	| { status: "missing" }
	| { status: "used"; lookup: SessionLookup }
	| { status: "expired"; lookup: SessionLookup }
	| { status: "finished"; lookup: SessionLookup };

export class FileConfigStore implements ConfigStore {
	readonly paths: ConfigStoreOptions["paths"];
	private readonly clock: Clock;
	private readonly sessionTtlMs: number;
	private readonly integrityEnabled: boolean;
	private readonly sessionsDir: string;
	private readonly backupsDir: string;

	constructor(options: FileConfigStoreOptions) {
		this.paths = options.paths;
		this.clock = options.clock ?? SYSTEM_CLOCK;
		this.sessionTtlMs = options.sessionTtlMs ?? DEFAULT_TUNING_SESSION_TTL_MS;
		this.integrityEnabled = options.integrity !== false;
		this.sessionsDir = path.join(options.paths.stateDir, "sessions");
		this.backupsDir = path.join(options.paths.stateDir, "backups");
	}

	hash(config: GateConfig): string {
		return hashGateConfig(config);
	}

	guardrailHash(config: GateConfig): string {
		return hashGuardrails(config);
	}

	validate(candidate: unknown): ConfigValidationResult {
		return validateGateConfig(candidate);
	}

	async load(): Promise<LoadedGateConfig> {
		const raw = await readFileIfExists(this.paths.configPath);
		if (raw === null) {
			throw new GateConfigError("missing", `gate config not found at ${this.paths.configPath}`, {
				path: this.paths.configPath,
				issues: [{ path: "", message: `config file not found: ${this.paths.configPath}` }],
			});
		}
		return this.loadRaw(raw);
	}

	async ensure(): Promise<LoadedGateConfig> {
		const raw = await readFileIfExists(this.paths.configPath);
		if (raw !== null) {
			return this.loadRaw(raw);
		}
		const config = createDefaultGateConfig();
		const formatted = formatGateConfig(config);
		await atomicWriteFile(this.paths.configPath, formatted, CONFIG_MODE);
		if (this.integrityEnabled) {
			await this.writeIntegrityMarker(config);
		}
		return this.loaded(config, formatted);
	}

	async readDraft(draftPath?: string): Promise<GateConfig> {
		const target = draftPath ?? this.paths.draftPath;
		const raw = await readFileIfExists(target);
		if (raw === null) {
			throw new GateConfigError("missing", `draft config not found at ${target}`, {
				path: target,
				issues: [{ path: "", message: `draft file not found: ${target}` }],
			});
		}
		return parseGateConfigDocument(raw, target);
	}

	async createDraft(options: CreateDraftOptions = {}): Promise<GateDraft> {
		let base: GateConfig;
		if (options.base) {
			const validation = validateGateConfig(options.base);
			if (!validation.ok || !validation.config) {
				throw new GateConfigError("invalid", "draft base is not a valid gate config", {
					issues: validation.issues,
				});
			}
			base = validation.config;
		} else {
			base = await this.loadOrDefaults();
		}

		const ttlMs = options.ttlMs ?? this.sessionTtlMs;
		const now = this.clock.now();
		const session: StoredTuningSession = {
			id: `tune-${randomBytes(8).toString("hex")}`,
			token: randomBytes(32).toString("base64url"),
			draftPath: this.paths.draftPath,
			createdAt: this.clock.isoNow(),
			expiresAt: new Date(now + ttlMs).toISOString(),
			guardrailHash: hashGuardrails(base),
			finishMode: options.finishMode ?? "on",
			status: SESSION_STATUS_ACTIVE,
			appliedAt: null,
		};

		await atomicWriteFile(this.paths.draftPath, formatGateConfig(base), CONFIG_MODE);
		await this.writeSession(session);
		return { session, path: this.paths.draftPath, config: base };
	}

	async apply(request: ApplyConfigRequest): Promise<ApplyConfigResult> {
		const live = await this.ensure();
		const liveGuardrailHash = hashGuardrails(live.config);
		const empty = (issues: ConfigValidationIssue[]): ApplyConfigResult => ({
			applied: false,
			configPath: this.paths.configPath,
			backupPath: null,
			hash: live.hash,
			changedPaths: [],
			issues,
		});

		if (request.mode !== undefined) {
			// Design §2: config is read-only outside dry-run. The CLI passes the
			// live mode it observed; the store refuses even if a caller forgets.
			const modeIssues = configWriteIssues(request.mode);
			if (modeIssues.length > 0) {
				return empty(modeIssues);
			}
		}

		const lookup = await this.findSession(request.sessionToken);
		if (lookup.status === "missing") {
			return empty([{ path: "session", message: "tuning session not found; run `omp gate update` first" }]);
		}
		if (lookup.status === "used") {
			return empty([{ path: "session", message: `tuning session ${lookup.lookup.session.id} was already applied` }]);
		}
		if (lookup.status === "finished") {
			return empty([
				{ path: "session", message: `tuning session ${lookup.lookup.session.id} was already finished` },
			]);
		}
		if (lookup.status === "expired") {
			return empty([{ path: "session", message: `tuning session ${lookup.lookup.session.id} expired` }]);
		}
		if (lookup.lookup.session.guardrailHash !== liveGuardrailHash) {
			return empty([
				{
					path: "session",
					message: "guardrails changed since the tuning session opened; start a new tuning session",
				},
			]);
		}

		let candidate: unknown;
		try {
			if (request.draft) {
				candidate = request.draft;
			} else {
				const draftPath = request.draftPath ?? lookup.lookup.session.draftPath;
				const raw = await readFileIfExists(draftPath);
				if (raw === null) {
					return empty([{ path: "draft", message: `draft file not found: ${draftPath}` }]);
				}
				candidate = parseGateConfigDocument(raw, draftPath);
			}
		} catch (error) {
			if (error instanceof GateConfigError) {
				return empty(error.issues.length > 0 ? error.issues : [{ path: "draft", message: error.message }]);
			}
			throw error;
		}

		const validation = validateGateConfig(candidate);
		if (!validation.ok || !validation.config) {
			return {
				applied: false,
				configPath: this.paths.configPath,
				backupPath: null,
				hash: live.hash,
				changedPaths: [],
				issues: validation.issues,
			};
		}
		const draft = validation.config;
		const draftHash = validation.hash ?? hashGateConfig(draft);
		const changedPaths = changedConfigPaths(live.config, draft);

		const guardrailChanges = changedPaths.filter(isGuardrailPath);
		if (guardrailChanges.length > 0 || hashGuardrails(draft) !== liveGuardrailHash) {
			const paths = guardrailChanges.length > 0 ? guardrailChanges : [...GUARDRAIL_PATHS];
			return {
				applied: false,
				configPath: this.paths.configPath,
				backupPath: null,
				hash: live.hash,
				changedPaths,
				issues: paths.map(pathname => ({
					path: pathname,
					message: "guardrail cannot change during tuning",
				})),
			};
		}

		// Two independent bounds: the built-in tunable surface (static, so a live
		// config cannot widen itself) and this config's own `tuning.allowedPaths`.
		const allowedPaths = live.config.tuning.allowedPaths;
		const staticViolations = changedPaths.filter(pathname => !isTunablePath(pathname));
		const sessionViolations = changedPaths.filter(
			pathname =>
				isTunablePath(pathname) &&
				!allowedPaths.some(allowed => pathname === allowed || pathname.startsWith(`${allowed}.`)),
		);
		if (staticViolations.length > 0 || sessionViolations.length > 0) {
			return {
				applied: false,
				configPath: this.paths.configPath,
				backupPath: null,
				hash: live.hash,
				changedPaths,
				issues: [
					...staticViolations.map(pathname => ({
						path: pathname,
						message: "path is not a built-in tunable",
					})),
					...sessionViolations.map(pathname => ({
						path: pathname,
						message: "path is not listed in tuning.allowedPaths",
					})),
				],
			};
		}

		const appliedSession: StoredTuningSession = {
			...lookup.lookup.session,
			status: SESSION_STATUS_APPLIED,
			appliedAt: this.clock.isoNow(),
		};
		if (changedPaths.length === 0) {
			// Idempotent apply: nothing to write, but the session is consumed.
			await this.writeSession(appliedSession);
			return {
				applied: true,
				configPath: this.paths.configPath,
				backupPath: null,
				hash: live.hash,
				changedPaths: [],
				issues: [],
			};
		}

		const backupPath = await this.writeBackup(live.raw);
		const formatted = formatGateConfig(draft);
		await atomicWriteFile(this.paths.configPath, formatted, CONFIG_MODE);
		const written = await readFileIfExists(this.paths.configPath);
		const writtenHash =
			written === null ? null : hashGateConfig(parseGateConfigDocument(written, this.paths.configPath));
		if (writtenHash !== draftHash) {
			throw new GateConfigError("io", `config verification failed after writing ${this.paths.configPath}`, {
				path: this.paths.configPath,
				issues: [{ path: "", message: "written config hash does not match the validated draft" }],
			});
		}
		if (this.integrityEnabled) {
			await this.writeIntegrityMarker(draft);
		}
		await this.writeSession(appliedSession);

		return {
			applied: true,
			configPath: this.paths.configPath,
			backupPath,
			hash: draftHash,
			changedPaths,
			issues: [],
		};
	}

	async consumeUpdateSession(token: string): Promise<UpdateSessionInfo | null> {
		const lookup = await this.findSession(token);
		if (lookup.status === "missing" || lookup.status === "expired" || lookup.status === "finished") {
			return null;
		}
		const session = lookup.lookup.session;
		const expiresAt = Date.parse(session.expiresAt);
		if (!Number.isFinite(expiresAt) || expiresAt <= this.clock.now()) {
			return null;
		}
		const applied = session.status === SESSION_STATUS_APPLIED;
		await this.writeSession({ ...session, status: SESSION_STATUS_FINISHED });
		return { session, applied };
	}

	async restore(backupPath: string): Promise<LoadedGateConfig> {
		const raw = await readFileIfExists(backupPath);
		if (raw === null) {
			throw new GateConfigError("missing", `backup config not found at ${backupPath}`, {
				path: backupPath,
				issues: [{ path: "", message: `backup file not found: ${backupPath}` }],
			});
		}
		const config = parseGateConfigDocument(raw, backupPath);
		const formatted = formatGateConfig(config);
		await atomicWriteFile(this.paths.configPath, formatted, CONFIG_MODE);
		if (this.integrityEnabled) {
			await this.writeIntegrityMarker(config);
		}
		return this.loaded(config, formatted);
	}

	/** Check that the live config still matches its `config.json.sig` marker. */
	async verifyIntegrity(): Promise<ConfigIntegrityStatus> {
		const reasons: string[] = [];
		let actualHash: string | null = null;
		let guardrailsMatch: boolean | null = null;
		let config: GateConfig | null = null;
		try {
			config = (await this.load()).config;
			actualHash = hashGateConfig(config);
		} catch (error) {
			return {
				ok: false,
				signed: false,
				expectedHash: null,
				actualHash,
				guardrailsMatch: null,
				reasons: [errorMessage(error)],
			};
		}
		const marker = await readIntegrityMarker(this.paths.configPath);
		if (!marker) {
			reasons.push("config has no integrity marker");
			return { ok: false, signed: false, expectedHash: null, actualHash, guardrailsMatch: null, reasons };
		}
		if (marker.hash !== actualHash) {
			reasons.push("config hash does not match the integrity marker");
		}
		guardrailsMatch = marker.guardrailHash === hashGuardrails(config);
		if (!guardrailsMatch) {
			reasons.push("guardrail hash does not match the integrity marker");
		}
		return {
			ok: reasons.length === 0,
			signed: true,
			expectedHash: marker.hash,
			actualHash,
			guardrailsMatch,
			reasons,
		};
	}

	private loaded(config: GateConfig, raw: string): LoadedGateConfig {
		return {
			config,
			path: this.paths.configPath,
			hash: hashGateConfig(config),
			guardrailHash: hashGuardrails(config),
			raw,
		};
	}

	private loadRaw(raw: string): LoadedGateConfig {
		const config = parseGateConfigDocument(raw, this.paths.configPath);
		return this.loaded(config, raw);
	}

	private async loadOrDefaults(): Promise<GateConfig> {
		const raw = await readFileIfExists(this.paths.configPath);
		if (raw === null) {
			return createDefaultGateConfig();
		}
		return parseGateConfigDocument(raw, this.paths.configPath);
	}

	private async writeIntegrityMarker(config: GateConfig): Promise<void> {
		const marker: GateConfigIntegrity = {
			version: 1,
			algorithm: "sha256",
			hash: hashGateConfig(config),
			guardrailHash: hashGuardrails(config),
			writtenAt: this.clock.isoNow(),
			writer: "omp-gate config store",
		};
		await atomicWriteFile(
			integrityPathFor(this.paths.configPath),
			`${JSON.stringify(marker, null, 2)}\n`,
			CONFIG_MODE,
		);
	}

	private async writeBackup(raw: string): Promise<string> {
		const stamp = this.clock.isoNow().replace(/[:.]/g, "-");
		const name = `config-${stamp}-${randomBytes(3).toString("hex")}.json`;
		const target = path.join(this.backupsDir, name);
		await atomicWriteFile(target, raw, CONFIG_MODE);
		return target;
	}

	private sessionFile(id: string): string {
		return path.join(this.sessionsDir, `${id}.json`);
	}

	private async writeSession(session: StoredTuningSession): Promise<void> {
		await atomicWriteFile(this.sessionFile(session.id), `${JSON.stringify(session, null, 2)}\n`, CONFIG_MODE);
	}

	private async findSession(token: string): Promise<SessionLookupResult> {
		if (token.trim().length === 0) {
			return { status: "missing" };
		}
		let names: string[];
		try {
			names = await fs.readdir(this.sessionsDir);
		} catch (error) {
			if (isEnoent(error)) {
				return { status: "missing" };
			}
			throw new GateConfigError("io", `failed to read tuning sessions: ${errorMessage(error)}`, {
				path: this.sessionsDir,
				cause: error,
			});
		}
		for (const name of names.sort()) {
			if (!name.endsWith(".json")) {
				continue;
			}
			const file = path.join(this.sessionsDir, name);
			const raw = await readFileIfExists(file);
			if (raw === null) {
				continue;
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(raw);
			} catch {
				continue;
			}
			if (!isStoredSession(parsed) || !tokensEqual(parsed.token, token)) {
				continue;
			}
			const lookup: SessionLookup = { session: parsed, file };
			if (parsed.status === SESSION_STATUS_FINISHED) {
				return { status: "finished", lookup };
			}
			if (parsed.status === SESSION_STATUS_APPLIED) {
				return { status: "used", lookup };
			}
			const expiresAt = Date.parse(parsed.expiresAt);
			if (!Number.isFinite(expiresAt) || expiresAt <= this.clock.now() || parsed.status === SESSION_STATUS_EXPIRED) {
				if (parsed.status !== SESSION_STATUS_EXPIRED) {
					await this.writeSession({ ...parsed, status: SESSION_STATUS_EXPIRED });
				}
				return { status: "expired", lookup };
			}
			return { status: "ok", lookup };
		}
		return { status: "missing" };
	}
}

export function createFileConfigStore(options: FileConfigStoreOptions): FileConfigStore {
	return new FileConfigStore(options);
}
