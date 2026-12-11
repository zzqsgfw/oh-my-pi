import { describe, expect, it, vi } from "bun:test";
import ipGateExtension from "../../../extensions/ip-gate/index";

type Handler = (event: unknown, ctx: unknown) => unknown;

function fakeExtensionHost() {
	const handlers = new Map<string, Handler[]>();
	const registerCommand = vi.fn();
	const sendMessage = vi.fn();
	const setLabel = vi.fn();
	const pi = {
		setLabel,
		registerCommand,
		sendMessage,
		on: vi.fn((event: string, handler: Handler) => {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
		}),
	};
	return { pi, handlers, registerCommand, sendMessage, setLabel };
}

describe("retired extensions/ip-gate shim", () => {
	it("registers no command and no provider hook", () => {
		const host = fakeExtensionHost();
		ipGateExtension(host.pi as never);

		expect(host.registerCommand).not.toHaveBeenCalled();
		expect(host.handlers.has("before_provider_request")).toBe(false);
		expect(host.handlers.has("session_start")).toBe(true);
	});

	it("announces the migration once per session load without starting a turn", async () => {
		const host = fakeExtensionHost();
		ipGateExtension(host.pi as never);
		const handler = host.handlers.get("session_start")?.[0];
		expect(handler).toBeDefined();
		await handler?.({}, {});

		expect(host.sendMessage).toHaveBeenCalledTimes(1);
		const [message, options] = host.sendMessage.mock.calls[0] as [
			{ customType: string; attribution: string; content: string },
			{ triggerTurn: boolean },
		];
		expect(message.customType).toBe("ip-gate");
		expect(message.attribution).toBe("agent");
		expect(message.content).toContain("built-in /ip-gate");
		expect(options).toEqual({ triggerTurn: false });
	});
});
