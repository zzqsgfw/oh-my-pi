/**
 * Harness-layer privacy for model-visible context.
 *
 * The network layer (egress route, provider account, transport metadata) is out of scope here.
 * This module only rewrites values the harness derives from the host before they enter prompts,
 * context resources, or other model-visible text: cwd and context paths, host environment facts,
 * and the calendar date. Everything is opt-in; the disabled path returns the previous bytes
 * unchanged.
 */
import * as os from "node:os";
import * as path from "node:path";
import { formatLocalCalendarDate } from "./local-date";
import { normalizePromptPath } from "./prompt-path";

/** User-facing default neutral zone, aligned with the deployment's Singapore egress. */
export const DEFAULT_HARNESS_PRIVACY_TIMEZONE = "Asia/Singapore";

/** Explicit opt-in harness privacy configuration. */
export interface HarnessPrivacy {
	readonly enabled: boolean;
	/** IANA timezone used for the model-visible date while enabled. */
	readonly timeZone: string;
}

/** Disabled configuration: the historical prompt/context bytes. */
export const HARNESS_PRIVACY_OFF: HarnessPrivacy = Object.freeze({
	enabled: false,
	timeZone: DEFAULT_HARNESS_PRIVACY_TIMEZONE,
});

export function harnessPrivacy(enabled: boolean, timeZone: string = DEFAULT_HARNESS_PRIVACY_TIMEZONE): HarnessPrivacy {
	return { enabled, timeZone };
}

/** True when `timeZone` is an IANA zone this runtime accepts. */
export function isSupportedTimeZone(timeZone: string): boolean {
	try {
		new Intl.DateTimeFormat("en-US", { timeZone }).format(0);
		return true;
	} catch {
		return false;
	}
}

const dateFormatters = new Map<string, Intl.DateTimeFormat>();

function dateFormatter(timeZone: string): Intl.DateTimeFormat {
	const key = timeZone || "UTC";
	let formatter = dateFormatters.get(key);
	if (!formatter) {
		formatter = new Intl.DateTimeFormat("en-US", {
			timeZone: key,
			year: "numeric",
			month: "2-digit",
			day: "2-digit",
		});
		dateFormatters.set(key, formatter);
	}
	return formatter;
}

/**
 * ISO (YYYY-MM-DD) calendar date in `timeZone`. An invalid zone falls back to UTC rather than
 * throwing, so a bad setting cannot crash a turn or silently fall back to the host zone.
 */
export function formatDateInTimeZone(date: Date, timeZone: string): string {
	let year = "";
	let month = "";
	let day = "";
	try {
		for (const part of dateFormatter(timeZone).formatToParts(date)) {
			if (part.type === "year") year = part.value;
			else if (part.type === "month") month = part.value;
			else if (part.type === "day") day = part.value;
		}
	} catch {
		for (const part of dateFormatter("UTC").formatToParts(date)) {
			if (part.type === "year") year = part.value;
			else if (part.type === "month") month = part.value;
			else if (part.type === "day") day = part.value;
		}
	}
	return `${year}-${month}-${day}`;
}

/**
 * Model-visible calendar date. Disabled keeps the historical host-local date; enabled pins the
 * date to the configured neutral zone so the day never reveals the workstation's timezone.
 */
export function formatHarnessDate(date: Date, privacy: HarnessPrivacy): string {
	return privacy.enabled ? formatDateInTimeZone(date, privacy.timeZone) : formatLocalCalendarDate(date);
}

export interface ModelPathOptions {
	/** Path shown as the workspace root; matching paths become relative to it. */
	cwd?: string;
	/** Home directory replaced by `~`. Defaults to the process home directory. */
	home?: string;
}

/** `target` relative to `root`, or null when it escapes `root` (or crosses a Windows drive). */
function relativeWithin(root: string, target: string): string | null {
	const relative = path.relative(root, target);
	if (relative === "") return "";
	if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return null;
	return relative;
}

/**
 * Render a host path for model-visible context. A path inside `cwd` stays cwd-relative;
 * otherwise a home path becomes `~/…`; anything else becomes relative to `cwd` when that is a
 * usable path, and a bare basename as the last resort. Internal URLs and relative values pass
 * through untouched. Disabled returns the normalized original.
 */
export function displayHarnessPath(value: string, privacy: HarnessPrivacy, options: ModelPathOptions = {}): string {
	const normalized = normalizePromptPath(value);
	if (!privacy.enabled || !path.isAbsolute(value)) return normalized;
	const target = path.resolve(value);
	const cwd = options.cwd ? path.resolve(options.cwd) : undefined;
	if (cwd) {
		const withinCwd = relativeWithin(cwd, target);
		if (withinCwd !== null) return withinCwd === "" ? "." : normalizePromptPath(withinCwd);
	}
	const home = path.resolve(options.home ?? os.homedir());
	const withinHome = relativeWithin(home, target);
	if (withinHome !== null) return withinHome === "" ? "~" : `~/${normalizePromptPath(withinHome)}`;
	if (cwd) {
		const relative = path.relative(cwd, target);
		if (relative !== "" && !path.isAbsolute(relative)) return normalizePromptPath(relative);
	}
	return normalizePromptPath(path.basename(target) || target);
}

/**
 * Render the session working directory. It is already the base every tool resolves relative
 * paths against, so home-relative is enough: outside the home directory the neutral form is `.`.
 */
export function displayHarnessCwd(value: string, privacy: HarnessPrivacy, home: string = os.homedir()): string {
	const normalized = normalizePromptPath(value);
	if (!privacy.enabled) return normalized;
	const target = path.resolve(value);
	const withinHome = relativeWithin(path.resolve(home), target);
	if (withinHome !== null) return withinHome === "" ? "~" : `~/${normalizePromptPath(withinHome)}`;
	return ".";
}
