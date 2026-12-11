/**
 * Display sanitizer for strings that may come from the relay (server name and
 * version in `hello_ack`, broker error messages) or from local policy fields
 * (allowlist entries, paths). Terminal escape sequences and other C0/C1
 * control characters are stripped and the result is length-capped, so a
 * hostile or buggy peer cannot move the cursor, recolor the status output or
 * inject newlines into logs.
 */

/** C0, DEL, C1 and the Unicode bidi override pairs. */
function isControl(code: number): boolean {
	return (
		code <= 0x1f ||
		(code >= 0x7f && code <= 0x9f) ||
		(code >= 0x202a && code <= 0x202e) ||
		(code >= 0x2066 && code <= 0x2069)
	);
}

/** Strip C0/C1 controls plus bidi overrides and cap the text length. */
export function sanitizeRelayText(value: unknown, maxLength = 200): string {
	const text = typeof value === "string" ? value : value === undefined ? "" : String(value);
	let cleaned = "";
	for (const character of text) {
		const code = character.codePointAt(0) ?? 0;
		if (!isControl(code)) cleaned += character;
		if (cleaned.length >= maxLength) break;
	}
	return cleaned;
}
