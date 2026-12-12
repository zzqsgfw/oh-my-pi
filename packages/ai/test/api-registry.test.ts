import { afterEach, describe, expect, test } from "bun:test";
import {
	type CustomStreamSimpleFn,
	clearCustomApis,
	getCustomApi,
	registerCustomApi,
	unregisterCustomApi,
	unregisterCustomApis,
} from "@oh-my-pi/pi-ai/api-registry";
import type { AssistantMessageEventStream } from "@oh-my-pi/pi-ai/types";

afterEach(() => {
	clearCustomApis();
});

describe("custom API registry", () => {
	const streamSimple: CustomStreamSimpleFn = () => ({}) as unknown as AssistantMessageEventStream;

	test("rejects registrations that collide with built-in API names", () => {
		expect(() => registerCustomApi("openai-responses", streamSimple)).toThrow(
			'Cannot register custom API "openai-responses": built-in API names are reserved.',
		);
	});

	test("unregisters one API only for its owning source", () => {
		registerCustomApi("shared-api", streamSimple, "ext-a");
		// Another source re-registered the same api id; the old owner must not drop it.
		registerCustomApi("shared-api", streamSimple, "ext-b");
		unregisterCustomApi("shared-api", "ext-a");
		expect(getCustomApi("shared-api")?.sourceId).toBe("ext-b");
		unregisterCustomApi("shared-api", "ext-b");
		expect(getCustomApi("shared-api")).toBeUndefined();
	});

	test("unregisterCustomApi is a no-op when the api is already gone", () => {
		expect(() => unregisterCustomApi("missing-api", "ext-a")).not.toThrow();
	});

	test("unregisters one source without losing the other, then clears all custom registrations", () => {
		registerCustomApi("custom-a", streamSimple, "ext-a");
		registerCustomApi("custom-b", streamSimple, "ext-b");
		unregisterCustomApis("ext-a");
		expect(getCustomApi("custom-a")).toBeUndefined();
		expect(getCustomApi("custom-b")).toMatchObject({ streamSimple });
		registerCustomApi("custom-a", streamSimple, "ext-a");
		clearCustomApis();
		expect(getCustomApi("custom-a")).toBeUndefined();
		expect(getCustomApi("custom-b")).toBeUndefined();
	});
});
