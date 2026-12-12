/**
 * Log-safe rendering of provider errors.
 *
 * Upstream failures often carry the provider's whole response body in their
 * message — a 429 JSON envelope, an HTML gateway page, a trace — and the auth
 * gateway logs every failed turn. Only enough text to identify the failure is
 * useful there. Rendering the message alone (never the error object's other
 * fields) also keeps request headers and credentials out of the log.
 */
import { truncate } from "@oh-my-pi/pi-utils";

/** Longest error text written to one gateway log line. */
export const MAX_LOGGED_ERROR_LENGTH = 512;

/**
 * The message of `error` (or its string form when it is not an `Error`),
 * truncated to {@link MAX_LOGGED_ERROR_LENGTH} with a trailing ellipsis.
 */
export function loggedErrorMessage(error: unknown, maxLength = MAX_LOGGED_ERROR_LENGTH): string {
	return truncate(error instanceof Error ? error.message : String(error), maxLength);
}
