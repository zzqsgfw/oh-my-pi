/**
 * Safety net for a deliberate interrupt (Esc, parent kill) that leaves a
 * fire-and-forget promise rejected with its label: the label is threaded
 * through `abort()` and can surface as an unhandled rejection far from the
 * turn that owned it.
 */
import { logger, postmortem } from "@oh-my-pi/pi-utils";
import { AGENT_KILL_LABEL, USER_INTERRUPT_LABEL } from "./messages";

/** True only for the abort reasons that mark a deliberate interrupt. */
export function isDeliberateInterruptReason(reason: unknown): boolean {
	return reason === USER_INTERRUPT_LABEL || reason === AGENT_KILL_LABEL;
}

let activeUninstall: (() => void) | undefined;

/**
 * Consume unhandled rejections whose reason is a deliberate interrupt label,
 * downgrading them to a warning. Every other reason keeps the global fatal
 * policy. Returns the uninstall function; a repeated install shares the one
 * registration and its uninstall.
 */
export function installDeliberateInterruptRejectionInterceptor(): () => void {
	if (activeUninstall) return activeUninstall;
	const remove = postmortem.interceptUnhandledRejections(reason => {
		if (!isDeliberateInterruptReason(reason)) return false;
		logger.warn("Ignoring unhandled rejection from a deliberate interrupt", { reason });
		return true;
	});
	activeUninstall = () => {
		remove();
		activeUninstall = undefined;
	};
	return activeUninstall;
}
