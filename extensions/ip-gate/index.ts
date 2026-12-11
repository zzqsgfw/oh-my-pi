/**
 * Migration shim for the retired lock-based IP gate.
 *
 * The gate now lives in `packages/gate` as the `omp-gate-container` CONNECT
 * proxy and the built-in `/ip-gate` command (docs/custom/omp-gate.md §10).
 * This extension no longer registers an `ip-gate` command, locks state, or
 * probes `before_provider_request`:
 *
 * - a same-named extension command would shadow/compete with the builtin and
 *   could be reached through `session.prompt("/ip-gate ...")` paths that skip
 *   the builtin dispatcher;
 * - a per-request probe would double-check every provider call and disagree
 *   with the gate container, which is the single enforcement point now.
 *
 * The file stays loadable so existing installs that reference
 * `extensions/ip-gate` keep working; it only announces the migration once per
 * session. The old `~/.omp/agent/ip-gate` state is left untouched (stats still
 * reads it) but is no longer enforced.
 */
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

const MIGRATION_NOTICE = [
	"The lock-based extensions/ip-gate is retired.",
	"Use the built-in /ip-gate command (status, update, dry-run, off, on); provider traffic is guarded by omp-gate-container.",
	"Old lock state in ~/.omp/agent/ip-gate is no longer read or enforced.",
].join("\n");

export default function ipGateExtension(pi: ExtensionAPI): void {
	pi.setLabel("IP Gate (retired)");
	pi.on("session_start", async () => {
		pi.sendMessage(
			{ customType: "ip-gate", content: MIGRATION_NOTICE, display: true, attribution: "agent" },
			{ triggerTurn: false },
		);
	});
}
