/**
 * Config policy for the OMP gate.
 *
 * One module owns the config.json rules so the host config store, the
 * container mode machine, and the `/ip-gate` commands cannot disagree:
 *
 * - schema validation (`validateGateConfig`) for hand-edited and applied files;
 * - canonical hashes for the whole config and for the immutable guardrails;
 * - the tunables allow-list (DNS paths) and diff-based apply validation;
 * - mode guards for `on` / `dry-run` / `off` transitions.
 */

import { createHash } from "node:crypto";
import { stableStringifyJson } from "@oh-my-pi/pi-utils";
import type { ConfigValidationIssue, ConfigValidationResult } from "./interfaces";
import { isValidEgressEntry, parseAsn, parseIp } from "./net";
import {
	DEFAULT_TUNABLE_PATHS,
	GATE_MODES,
	GUARDRAIL_PATHS,
	PURITY_BENCHMARK_NAMES,
	PURITY_FLAG_NAMES,
	type GateConfig,
	type GateMode,
	isGuardrailPath,
} from "./types";

const TOP_LEVEL_KEYS = ["gate", "dns", "traces", "purity", "egress", "providers", "tuning"] as const;

/** Paths the tuning skill may ever edit. Guardrails are never in this set. */
export const TUNABLE_PATHS: readonly string[] = [...DEFAULT_TUNABLE_PATHS];

export function isTunablePath(path: string): boolean {
	return TUNABLE_PATHS.includes(path);
}

function hashValue(value: unknown): string {
	return `sha256:${createHash("sha256").update(stableStringifyJson(value)).digest("hex")}`;
}

/** Canonical hash of the entire config (what gate state records). */
export function hashGateConfig(config: GateConfig): string {
	return hashValue(config);
}

export function getConfigValueAtPath(value: unknown, path: string): unknown {
	let current = value;
	for (const segment of path.split(".")) {
		if (current === null || typeof current !== "object" || Array.isArray(current)) return undefined;
		current = (current as Record<string, unknown>)[segment];
	}
	return current;
}

/** Values covered by `GUARDRAIL_PATHS`; missing keys hash as null. */
export function guardrailSnapshot(config: GateConfig): Record<string, unknown> {
	const snapshot: Record<string, unknown> = {};
	for (const path of GUARDRAIL_PATHS) {
		const value = getConfigValueAtPath(config, path);
		snapshot[path] = value === undefined ? null : value;
	}
	return snapshot;
}

/** Canonical hash of the guardrails only; `config apply` requires it to match. */
export function guardrailHash(config: GateConfig): string {
	return hashValue(guardrailSnapshot(config));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Dot paths whose leaf values differ. Objects are compared key by key; arrays
 * and primitives are compared as whole values. `[""]` means the documents
 * themselves differ at the root (defensive; validated configs never hit it).
 */
export function diffConfigPaths(left: unknown, right: unknown, base = ""): string[] {
	if (left === undefined || right === undefined) return left === right ? [] : [base];
	if (isPlainObject(left) && isPlainObject(right)) {
		const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
		const changed: string[] = [];
		for (const key of keys) {
			changed.push(...diffConfigPaths(left[key], right[key], base ? `${base}.${key}` : key));
		}
		return changed;
	}
	if (stableStringifyJson(left) === stableStringifyJson(right)) return [];
	return [base];
}

function uniqueSorted(values: Iterable<string>): string[] {
	return [...new Set(values)].sort();
}

/* ------------------------------------------------------------------------- */
/* Schema validation                                                          */
/* ------------------------------------------------------------------------- */

type Issues = ConfigValidationIssue[];

function add(issues: Issues, path: string, message: string): void {
	issues.push({ path, message });
}

function recordOf(issues: Issues, value: unknown, path: string): Record<string, unknown> | null {
	if (!isPlainObject(value)) {
		add(issues, path, "expected an object");
		return null;
	}
	return value;
}

function checkKeys(issues: Issues, record: Record<string, unknown>, path: string, allowed: readonly string[]): void {
	for (const key of Object.keys(record)) {
		if (!allowed.includes(key)) add(issues, path ? `${path}.${key}` : key, "unknown field");
	}
}

function booleanOf(issues: Issues, value: unknown, path: string): boolean {
	if (typeof value !== "boolean") {
		add(issues, path, "expected a boolean");
		return false;
	}
	return value;
}

function numberOf(issues: Issues, value: unknown, path: string, min: number, max: number): number {
	if (typeof value !== "number" || !Number.isFinite(value)) {
		add(issues, path, "expected a finite number");
		return min;
	}
	if (value < min || value > max) {
		add(issues, path, `expected a number in [${min}, ${max}]`);
		return min;
	}
	return value;
}

function integerOf(issues: Issues, value: unknown, path: string, min: number, max: number): number {
	if (typeof value !== "number" || !Number.isInteger(value)) {
		add(issues, path, "expected an integer");
		return min;
	}
	if (value < min || value > max) {
		add(issues, path, `expected an integer in [${min}, ${max}]`);
		return min;
	}
	return value;
}

function stringOf(issues: Issues, value: unknown, path: string, options: { allowEmpty?: boolean } = {}): string {
	const allowEmpty = options.allowEmpty ?? false;
	if (typeof value !== "string") {
		add(issues, path, "expected a string");
		return "";
	}
	if (!allowEmpty && value.trim().length === 0) add(issues, path, "expected a non-empty string");
	return value;
}

function urlOf(issues: Issues, value: unknown, path: string): string {
	const text = stringOf(issues, value, path);
	if (text.length === 0) return text;
	try {
		const url = new URL(text);
		if (url.protocol !== "http:" && url.protocol !== "https:") add(issues, path, "expected an http(s) URL");
	} catch {
		add(issues, path, "expected a valid URL");
	}
	return text;
}

function hostnameOf(issues: Issues, value: unknown, path: string): string {
	const text = stringOf(issues, value, path);
	if (text.length === 0) return text;
	if (/[\s/:?#@]/.test(text)) add(issues, path, "expected a bare hostname or IP");
	return text;
}

const COUNTRY_RE = /^[A-Z]{2}$/;

function countryListOf(issues: Issues, value: unknown, path: string): string[] {
	if (!Array.isArray(value)) {
		add(issues, path, "expected an array of ISO 3166-1 alpha-2 codes");
		return [];
	}
	for (const [index, entry] of value.entries()) {
		if (typeof entry !== "string" || !COUNTRY_RE.test(entry)) {
			add(issues, `${path}[${index}]`, "expected an uppercase two-letter country code");
		}
	}
	return value.filter((entry): entry is string => typeof entry === "string");
}

function stringListOf(
	issues: Issues,
	value: unknown,
	path: string,
	options: { nonEmptyItems?: boolean } = {},
): string[] {
	if (!Array.isArray(value)) {
		add(issues, path, "expected an array of strings");
		return [];
	}
	const nonEmptyItems = options.nonEmptyItems ?? true;
	for (const [index, entry] of value.entries()) {
		if (typeof entry !== "string") add(issues, `${path}[${index}]`, "expected a string");
		else if (nonEmptyItems && entry.trim().length === 0)
			add(issues, `${path}[${index}]`, "expected a non-empty string");
	}
	return value.filter((entry): entry is string => typeof entry === "string");
}

function enumOf<T extends string>(issues: Issues, value: unknown, path: string, allowed: readonly T[]): T {
	if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
		add(issues, path, `expected one of: ${allowed.join(", ")}`);
		return allowed[0]!;
	}
	return value as T;
}

function validateDnsSection(issues: Issues, value: unknown): void {
	const dns = recordOf(issues, value, "dns");
	if (!dns) return;
	checkKeys(issues, dns, "dns", ["servers", "candidates", "protocol", "timeoutMs", "cacheTtlSec", "leak"]);
	const servers = stringListOf(issues, dns.servers, "dns.servers");
	for (const [index, server] of servers.entries()) {
		if (parseIp(server) === null) add(issues, `dns.servers[${index}]`, "expected an IP address");
	}
	if (!Array.isArray(dns.candidates)) {
		add(issues, "dns.candidates", "expected an array of resolver sets");
	} else {
		for (const [index, candidate] of dns.candidates.entries()) {
			const list = stringListOf(issues, candidate, `dns.candidates[${index}]`);
			if (list.length === 0) add(issues, `dns.candidates[${index}]`, "expected at least one resolver");
			for (const [item, server] of list.entries()) {
				if (parseIp(server) === null) add(issues, `dns.candidates[${index}][${item}]`, "expected an IP address");
			}
		}
	}
	enumOf(issues, dns.protocol, "dns.protocol", ["udp", "tcp"]);
	integerOf(issues, dns.timeoutMs, "dns.timeoutMs", 1, 120_000);
	integerOf(issues, dns.cacheTtlSec, "dns.cacheTtlSec", 0, 86_400);
	const leak = recordOf(issues, dns.leak, "dns.leak");
	if (leak) {
		checkKeys(issues, leak, "dns.leak", ["url", "forbidCountries", "requireCountries", "requireAnyResolver"]);
		urlOf(issues, leak.url, "dns.leak.url");
		countryListOf(issues, leak.forbidCountries, "dns.leak.forbidCountries");
		countryListOf(issues, leak.requireCountries, "dns.leak.requireCountries");
		booleanOf(issues, leak.requireAnyResolver, "dns.leak.requireAnyResolver");
	}
}

function validateTracesSection(issues: Issues, value: unknown): void {
	const traces = recordOf(issues, value, "traces");
	if (!traces) return;
	checkKeys(issues, traces, "traces", [
		"hosts",
		"requireLoc",
		"requireWarpOff",
		"requireGatewayOff",
		"requireApiOpenai",
	]);
	const hosts = recordOf(issues, traces.hosts, "traces.hosts");
	if (hosts) {
		for (const [key, hostname] of Object.entries(hosts)) {
			if (key.trim().length === 0) add(issues, "traces.hosts", "expected a non-empty trace host key");
			hostnameOf(issues, hostname, `traces.hosts.${key}`);
		}
	}
	const loc = stringOf(issues, traces.requireLoc, "traces.requireLoc", { allowEmpty: true });
	if (loc.length > 0 && !COUNTRY_RE.test(loc))
		add(issues, "traces.requireLoc", "expected an uppercase two-letter country code, or empty to disable");
	booleanOf(issues, traces.requireWarpOff, "traces.requireWarpOff");
	booleanOf(issues, traces.requireGatewayOff, "traces.requireGatewayOff");
	booleanOf(issues, traces.requireApiOpenai, "traces.requireApiOpenai");
}

function validatePuritySources(issues: Issues, value: unknown): void {
	const sources = recordOf(issues, value, "purity.sources");
	if (!sources) return;
	const names = ["cdnping", "ip125", "risk"] as const;
	checkKeys(issues, sources, "purity.sources", names);
	for (const name of names) {
		const path = `purity.sources.${name}`;
		const source = recordOf(issues, sources[name], path);
		if (!source) continue;
		checkKeys(issues, source, path, ["url", "timeoutMs"]);
		urlOf(issues, source.url, `${path}.url`);
		integerOf(issues, source.timeoutMs, `${path}.timeoutMs`, 1, 120_000);
	}
}

function validatePuritySection(issues: Issues, value: unknown): void {
	const purity = recordOf(issues, value, "purity");
	if (!purity) return;
	checkKeys(issues, purity, "purity", [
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
	]);
	validatePuritySources(issues, purity.sources);
	const requireSources = stringListOf(issues, purity.requireSources, "purity.requireSources");
	for (const [index, name] of requireSources.entries()) {
		if (!(PURITY_BENCHMARK_NAMES as readonly string[]).includes(name)) {
			add(issues, `purity.requireSources[${index}]`, `expected one of: ${PURITY_BENCHMARK_NAMES.join(", ")}`);
		}
	}
	const hardFlags = stringListOf(issues, purity.hardFlags, "purity.hardFlags");
	for (const [index, flag] of hardFlags.entries()) {
		if (!(PURITY_FLAG_NAMES as readonly string[]).includes(flag)) {
			add(issues, `purity.hardFlags[${index}]`, `expected one of: ${PURITY_FLAG_NAMES.join(", ")}`);
		}
	}
	booleanOf(issues, purity.blockSuspicious, "purity.blockSuspicious");
	integerOf(issues, purity.maxRisk, "purity.maxRisk", 0, 100);
	integerOf(issues, purity.minTrustScore, "purity.minTrustScore", 0, 100);
	const classification = recordOf(issues, purity.classification, "purity.classification");
	if (classification) {
		checkKeys(issues, classification, "purity.classification", ["denyRegex", "hosting"]);
		const patterns = stringListOf(issues, classification.denyRegex, "purity.classification.denyRegex");
		for (const [index, pattern] of patterns.entries()) {
			try {
				new RegExp(pattern);
			} catch {
				add(issues, `purity.classification.denyRegex[${index}]`, "expected a valid regular expression");
			}
		}
		enumOf(issues, classification.hosting, "purity.classification.hosting", ["allow", "warn", "block"]);
	}
	const country = recordOf(issues, purity.country, "purity.country");
	if (country) {
		checkKeys(issues, country, "purity.country", ["mustMatchTrace", "forbid"]);
		booleanOf(issues, country.mustMatchTrace, "purity.country.mustMatchTrace");
		countryListOf(issues, country.forbid, "purity.country.forbid");
	}
	const asn = recordOf(issues, purity.asn, "purity.asn");
	if (asn) {
		checkKeys(issues, asn, "purity.asn", ["allow", "deny"]);
		for (const list of ["allow", "deny"] as const) {
			for (const [index, entry] of stringListOf(issues, asn[list], `purity.asn.${list}`).entries()) {
				if (parseAsn(entry) === null) add(issues, `purity.asn.${list}[${index}]`, "expected an ASN like AS64500");
			}
		}
	}
	const isp = recordOf(issues, purity.isp, "purity.isp");
	if (isp) {
		checkKeys(issues, isp, "purity.isp", ["allow", "deny"]);
		stringListOf(issues, isp.allow, "purity.isp.allow");
		stringListOf(issues, isp.deny, "purity.isp.deny");
	}
	const signals = recordOf(issues, purity.signals, "purity.signals");
	if (signals) {
		checkKeys(issues, signals, "purity.signals", ["deny"]);
		stringListOf(issues, signals.deny, "purity.signals.deny");
	}
}

function validateEgressSection(issues: Issues, value: unknown): void {
	const egress = recordOf(issues, value, "egress");
	if (!egress) return;
	checkKeys(issues, egress, "egress", ["probeUrls", "allowed", "intervalMs", "freshnessMs", "failClosed"]);
	const urls = stringListOf(issues, egress.probeUrls, "egress.probeUrls");
	for (const [index, url] of urls.entries()) urlOf(issues, url, `egress.probeUrls[${index}]`);
	const allowed = stringListOf(issues, egress.allowed, "egress.allowed");
	for (const [index, entry] of allowed.entries()) {
		if (!isValidEgressEntry(entry)) add(issues, `egress.allowed[${index}]`, "expected an IP, CIDR, or ASN");
	}
	integerOf(issues, egress.intervalMs, "egress.intervalMs", 1, 3_600_000);
	integerOf(issues, egress.freshnessMs, "egress.freshnessMs", 0, 3_600_000);
	booleanOf(issues, egress.failClosed, "egress.failClosed");
}

function validateProvidersSection(issues: Issues, value: unknown): void {
	const providers = recordOf(issues, value, "providers");
	if (!providers) return;
	checkKeys(issues, providers, "providers", ["gated", "hosts"]);
	stringListOf(issues, providers.gated, "providers.gated");
	const hosts = recordOf(issues, providers.hosts, "providers.hosts");
	if (hosts) {
		for (const [provider, traceHosts] of Object.entries(hosts)) {
			if (provider.trim().length === 0) add(issues, "providers.hosts", "expected a non-empty provider name");
			stringListOf(issues, traceHosts, `providers.hosts.${provider}`);
		}
	}
}

function validateTuningSection(issues: Issues, value: unknown): void {
	const tuning = recordOf(issues, value, "tuning");
	if (!tuning) return;
	checkKeys(issues, tuning, "tuning", ["allowedPaths", "maxIterations", "minImprovement"]);
	const paths = stringListOf(issues, tuning.allowedPaths, "tuning.allowedPaths");
	for (const [index, path] of paths.entries()) {
		if (isGuardrailPath(path)) {
			add(issues, `tuning.allowedPaths[${index}]`, "guardrail paths are immutable and cannot be tunable");
		} else if (!isTunablePath(path)) {
			add(issues, `tuning.allowedPaths[${index}]`, `expected one of: ${TUNABLE_PATHS.join(", ")}`);
		}
	}
	integerOf(issues, tuning.maxIterations, "tuning.maxIterations", 0, 1_000);
	numberOf(issues, tuning.minImprovement, "tuning.minImprovement", 0, 1_000_000_000);
}

/**
 * Validate an unknown JSON value as `GateConfig`. Unknown fields are errors so
 * a typo cannot silently leave a guardrail at its default.
 */
export function validateGateConfig(input: unknown): ConfigValidationResult {
	const issues: Issues = [];
	const root = recordOf(issues, input, "");
	if (!root) return { ok: false, issues, config: null, hash: null, guardrailHash: null };
	checkKeys(issues, root, "", TOP_LEVEL_KEYS);
	for (const key of TOP_LEVEL_KEYS) {
		if (!(key in root)) add(issues, key, "missing required section");
	}
	if ("gate" in root) {
		const gate = recordOf(issues, root.gate, "gate");
		if (gate) {
			checkKeys(issues, gate, "gate", ["port", "defaultMode"]);
			integerOf(issues, gate.port, "gate.port", 1, 65_535);
			enumOf(issues, gate.defaultMode, "gate.defaultMode", GATE_MODES);
		}
	}
	if ("dns" in root) validateDnsSection(issues, root.dns);
	if ("traces" in root) validateTracesSection(issues, root.traces);
	if ("purity" in root) validatePuritySection(issues, root.purity);
	if ("egress" in root) validateEgressSection(issues, root.egress);
	if ("providers" in root) validateProvidersSection(issues, root.providers);
	if ("tuning" in root) validateTuningSection(issues, root.tuning);
	if (issues.length > 0) return { ok: false, issues, config: null, hash: null, guardrailHash: null };
	const config = input as GateConfig;
	return { ok: true, issues, config, hash: hashGateConfig(config), guardrailHash: guardrailHash(config) };
}

/** Throws with the joined validation issues when the config is invalid. */
export function assertValidGateConfig(input: unknown): GateConfig {
	const result = validateGateConfig(input);
	if (!result.ok || !result.config) {
		throw new Error(
			`invalid gate config: ${result.issues.map(issue => `${issue.path}: ${issue.message}`).join("; ")}`,
		);
	}
	return result.config;
}

/* ------------------------------------------------------------------------- */
/* Apply validation and mode guards                                           */
/* ------------------------------------------------------------------------- */

export interface ConfigApplyCheckOptions {
	/** Live, validated config. */
	live: GateConfig;
	/** Candidate config (validated here unless `skipSchemaValidation`). */
	draft: GateConfig;
	/** Tunable paths; defaults to `live.tuning.allowedPaths`. */
	allowedPaths?: readonly string[];
	/** Guardrail hash captured when the tuning session opened. */
	expectedGuardrailHash?: string | null;
	skipSchemaValidation?: boolean;
}

export interface ConfigApplyCheck {
	ok: boolean;
	issues: ConfigValidationIssue[];
	/** Every leaf path whose value differs between live and draft. */
	changedPaths: string[];
	/** Changed paths that fall under a guardrail (always a refusal). */
	guardrailChanges: string[];
	/** Changed paths outside `tuning.allowedPaths` (always a refusal). */
	disallowedChanges: string[];
	configHash: string | null;
	guardrailHash: string | null;
	liveGuardrailHash: string;
}

function pathCoveredBy(path: string, allowed: string): boolean {
	return path === allowed || path.startsWith(`${allowed}.`);
}

/**
 * Validate a candidate config against the live one: schema, immutable
 * guardrails, the tunables allow-list, and the tuning-session guardrail hash.
 * This is the single check `config apply` must pass.
 */
export function validateConfigApply(options: ConfigApplyCheckOptions): ConfigApplyCheck {
	const issues: Issues = [];
	const liveGuardrail = guardrailHash(options.live);
	if (!options.skipSchemaValidation) {
		const validation = validateGateConfig(options.draft);
		if (!validation.ok) issues.push(...validation.issues);
	}
	if (options.expectedGuardrailHash && options.expectedGuardrailHash !== liveGuardrail) {
		add(issues, "guardrails", "guardrail hash changed since the tuning session started");
	}
	const changedPaths = uniqueSorted(diffConfigPaths(options.live, options.draft));
	const guardrailChanges = changedPaths.filter(isGuardrailPath);
	for (const path of guardrailChanges) add(issues, path, "guardrail paths cannot be changed by config apply");
	const allowedPaths = options.allowedPaths ?? options.live.tuning.allowedPaths;
	const disallowedChanges = changedPaths.filter(
		path => !isGuardrailPath(path) && !allowedPaths.some(allowed => pathCoveredBy(path, allowed)),
	);
	for (const path of disallowedChanges) add(issues, path, "path is not in tuning.allowedPaths");
	return {
		ok: issues.length === 0,
		issues,
		changedPaths,
		guardrailChanges,
		disallowedChanges,
		configHash: issues.length === 0 ? hashGateConfig(options.draft) : null,
		guardrailHash: guardrailHash(options.draft),
		liveGuardrailHash: liveGuardrail,
	};
}

export interface ModePolicy {
	/** `on` and `dry-run` run checks; `off` is pure forwarding. */
	checks: boolean;
	/** Only `on` refuses traffic. */
	refuses: boolean;
	/** Only `dry-run` may write config. */
	configWritable: boolean;
	/** How `/ip-gate update` treats the current mode. */
	tuning: "allowed" | "requires-dry-run" | "refused";
	/** Benchmarks are meaningful only while checks run. */
	metrics: boolean;
}

export function modePolicy(mode: GateMode): ModePolicy {
	return {
		checks: mode !== "off",
		refuses: mode === "on",
		configWritable: mode === "dry-run",
		tuning: mode === "dry-run" ? "allowed" : mode === "off" ? "requires-dry-run" : "refused",
		metrics: mode !== "off",
	};
}

export function configWriteIssues(mode: GateMode): ConfigValidationIssue[] {
	return modePolicy(mode).configWritable
		? []
		: [{ path: "mode", message: `config is read-only in ${mode} mode; switch to dry-run` }];
}

export interface TuningEntryDecision {
	ok: boolean;
	requiresDryRun: boolean;
	message: string;
}

/** `update` may start from dry-run; from off/on it automatically switches to dry-run. */
export function tuningEntry(mode: GateMode): TuningEntryDecision {
	if (mode === "dry-run") return { ok: true, requiresDryRun: false, message: "mode is dry-run" };
	if (mode === "off") {
		return { ok: true, requiresDryRun: true, message: "mode is off; switch to dry-run before tuning" };
	}
	return {
		ok: true,
		requiresDryRun: true,
		message: "mode is on; switch to dry-run before tuning",
	};
}

export interface OnEntryValidation {
	configValid: boolean;
	configHash: string | null;
	guardrailHash: string | null;
	/** Hash recorded when `config apply` wrote the live config. */
	expectedConfigHash?: string | null;
	/** Guardrail hash recorded when `config apply` wrote the live config. */
	expectedGuardrailHash?: string | null;
}

/**
 * `on` accepts only a config that validates and matches the hashes written by
 * `config apply`; a hand-edited config is refused. User confirmation is a UI
 * concern and is not modelled here.
 */
export function validateOnEntry(input: OnEntryValidation): ConfigValidationIssue[] {
	const issues: Issues = [];
	if (!input.configValid || !input.configHash) add(issues, "config", "config is invalid");
	if (input.expectedConfigHash && input.configHash !== input.expectedConfigHash) {
		add(issues, "config", "config hash does not match the applied config");
	}
	if (input.expectedGuardrailHash && input.guardrailHash !== input.expectedGuardrailHash) {
		add(issues, "guardrails", "guardrail hash does not match the applied config");
	}
	return issues;
}
