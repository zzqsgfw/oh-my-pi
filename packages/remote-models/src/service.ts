/**
 * Relay service lifecycle contract.
 *
 * The edge server and the tool broker each implement this interface; the
 * `omp-relay` entry point starts and closes them through the same
 * `start`/`health`/`close` sequence. Implementations own their own
 * configuration and business logic — this module only defines the shared
 * lifecycle surface.
 */

/** Coarse health snapshot. `detail` is a short human-readable reason. */
export interface RelayServiceHealth {
	ok: boolean;
	detail?: string;
}

/** A long-running relay component (edge server or tool broker). */
export interface RelayService {
	readonly name: string;
	start(): Promise<void>;
	health(): RelayServiceHealth;
	close(): Promise<void>;
}

/**
 * Start `service` and require its health snapshot to report ready.
 * Throws when the service started but does not consider itself healthy.
 */
export async function startRelayService(service: RelayService): Promise<void> {
	await service.start();
	const health = service.health();
	if (!health.ok) {
		const suffix = health.detail === undefined ? "" : `: ${health.detail}`;
		// Never leave a half-open listener behind a failed startup check.
		await service.close().catch(() => undefined);
		throw new Error(`${service.name} failed to start${suffix}`);
	}
}

/** Minimal listener surface for shutdown signals; tests inject a fake. */
export interface RelaySignalSource {
	once(signal: "SIGTERM" | "SIGINT", listener: () => void): unknown;
}

const PROCESS_SIGNALS: RelaySignalSource = {
	once: (signal, listener) => process.once(signal, listener),
};

export interface RunServiceOptions {
	/** Called once before close when SIGTERM/SIGINT arrives. */
	onSignal?: (signal: "SIGTERM" | "SIGINT") => void;
	/** Exit hook; defaults to `process.exit`. Tests inject a fake. */
	exit?: (code: number) => void;
	/** Signal source; defaults to `process`. Tests inject a fake. */
	signals?: RelaySignalSource;
}

/**
 * Start one service, then keep the process resident until SIGTERM/SIGINT.
 * The first signal closes the service and exits 0 (1 if close rejects);
 * a start failure rejects without installing signal handlers.
 */
export async function runServiceUntilSignal(
	service: RelayService,
	options: RunServiceOptions = {},
): Promise<never> {
	await startRelayService(service);
	const exit = options.exit ?? ((code: number) => process.exit(code));
	let stopping = false;
	const shutdown = (signal: "SIGTERM" | "SIGINT"): void => {
		if (stopping) return;
		stopping = true;
		options.onSignal?.(signal);
		service.close().then(
			() => exit(0),
			() => exit(1),
		);
	};
	const signals = options.signals ?? PROCESS_SIGNALS;
	signals.once("SIGTERM", () => shutdown("SIGTERM"));
	signals.once("SIGINT", () => shutdown("SIGINT"));
	return await new Promise<never>(() => {});
}
