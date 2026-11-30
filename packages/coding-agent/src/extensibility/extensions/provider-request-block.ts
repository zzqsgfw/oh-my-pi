/**
 * Refusal marker for `before_provider_request` handlers.
 *
 * A handler that must keep a request off the wire (an egress guard, a policy
 * check) returns {@link blockProviderRequest}. The runner throws before the
 * payload reaches the transport, so no bytes leave, and the throw is not
 * swallowed the way a thrown handler error is (handler failures are reported
 * and the previous payload is kept).
 *
 * The marker is keyed by `Symbol.for`, so extension modules resolve the same
 * symbol even when they import the host through a compatibility rewrite.
 */

/** Global symbol keyed marker returned by a blocking `before_provider_request` handler. */
export const PROVIDER_REQUEST_BLOCK = Symbol.for("omp.extensions.provider_request_block");

/** Returned by a `before_provider_request` handler to refuse the request. */
export interface ProviderRequestBlock {
	readonly [PROVIDER_REQUEST_BLOCK]: true;
	readonly reason: string;
}

/** Build a refusal result for `before_provider_request`. */
export function blockProviderRequest(reason: string): ProviderRequestBlock {
	return { [PROVIDER_REQUEST_BLOCK]: true, reason };
}

/** True for a {@link blockProviderRequest} result. */
export function isProviderRequestBlock(value: unknown): value is ProviderRequestBlock {
	return (
		typeof value === "object" &&
		value !== null &&
		(value as { [PROVIDER_REQUEST_BLOCK]?: unknown })[PROVIDER_REQUEST_BLOCK] === true &&
		typeof (value as { reason?: unknown }).reason === "string"
	);
}

/** Thrown by the runner when a handler refuses a provider request. */
export class ProviderRequestBlockedError extends Error {
	constructor(readonly reason: string) {
		super(`Provider request blocked: ${reason}`);
		this.name = "ProviderRequestBlockedError";
	}
}
