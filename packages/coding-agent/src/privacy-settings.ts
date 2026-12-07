/**
 * Harness privacy settings (see `utils/harness-privacy.ts`).
 *
 * Opt-in: the default keeps the existing model-visible context bytes. Network egress controls
 * (`extensions/ip-gate`) are a separate layer and are not configured here.
 */
import { register } from "./config/registry";
import type { Settings } from "./config/settings";
import {
	DEFAULT_HARNESS_PRIVACY_TIMEZONE,
	type HarnessPrivacy,
	HARNESS_PRIVACY_OFF,
	isSupportedTimeZone,
} from "./utils/harness-privacy";

export const cfgHarnessPrivacy = register({
	id: "privacy.harness",
	type: "boolean",
	default: false,
	env: "PI_HARNESS_PRIVACY",
	ui: {
		tab: "providers",
		group: "Privacy",
		label: "Redact Host Context",
		description:
			"Make model-visible context paths cwd/home-relative, omit the OS kernel release, hide git author identity, and use the neutral date timezone below",
	},
});

export const cfgHarnessPrivacyTimezone = register({
	id: "privacy.timezone",
	type: "string",
	default: DEFAULT_HARNESS_PRIVACY_TIMEZONE,
	env: "PI_HARNESS_PRIVACY_TIMEZONE",
	normalize: value => (typeof value === "string" ? value.trim() : value),
	validate: value => {
		if (value === undefined || value === null) return;
		if (typeof value !== "string" || value.length === 0) {
			throw new Error("privacy.timezone must be a non-empty IANA timezone");
		}
		if (!isSupportedTimeZone(value)) {
			throw new Error(`privacy.timezone is not an IANA timezone this runtime supports: ${value}`);
		}
	},
	ui: {
		tab: "providers",
		group: "Privacy",
		label: "Neutral Timezone",
		description:
			"IANA timezone for the model-visible date when Redact Host Context is on (default Asia/Singapore, matching the expected egress region)",
	},
});

/** Effective harness privacy configuration of a settings scope. */
export function harnessPrivacySettings(settings: Settings | undefined): HarnessPrivacy {
	if (!settings) return HARNESS_PRIVACY_OFF;
	return {
		enabled: cfgHarnessPrivacy.get(settings),
		timeZone: cfgHarnessPrivacyTimezone.get(settings),
	};
}
