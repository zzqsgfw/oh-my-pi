/**
 * Benchmark and tune the local OMP egress gate.
 *
 * Thin wrapper over `@oh-my-pi/omp-gate/host/cli`; the gate package owns the
 * semantics (dry-run-only apply, guardrail whitelist, shadow bench, live
 * reload). Registered as a top-level command so `omp gate bench --json` is
 * never mistaken for a prompt.
 */

import { Args, Command, Flags } from "@oh-my-pi/pi-utils/cli";
import { gateHelp as commandHelp } from "../cli/command-help";

export default class Gate extends Command {
	static description = commandHelp.description;
	static args = {
		action: Args.string({
			description: "bench | config | update",
			required: false,
		}),
		verb: Args.string({
			description: "config: apply | init; update: finish",
			required: false,
		}),
	};

	static flags = {
		json: Flags.boolean({ description: "Output the result as JSON" }),
		shadow: Flags.boolean({ description: "Run the candidate config on an isolated shadow gate" }),
		config: Flags.string({ description: "Candidate config file for `bench --shadow`" }),
		draft: Flags.string({ description: "Draft config file for `config apply`" }),
		"session-token": Flags.string({
			description: "Tuning session token for `config apply` or `update finish`",
		}),
		"gate-url": Flags.string({ description: "Gate base URL (default: OMP_GATE_URL or config.gate.port)" }),
	};

	async run(): Promise<void> {
		const { args, flags } = await this.parse(Gate);
		const { runGateCli } = await import("@oh-my-pi/omp-gate/host/cli");
		const result = await runGateCli({
			action: args.action ?? "",
			verb: args.verb,
			json: flags.json,
			shadow: flags.shadow,
			configFile: flags.config,
			draftPath: flags.draft,
			sessionToken: flags["session-token"],
			gateUrl: flags["gate-url"],
		});
		const payload = flags.json && result.json !== undefined ? `${JSON.stringify(result.json, null, 2)}\n` : "";
		if (result.code === 0) {
			process.stdout.write(payload || `${result.text}\n`);
		} else {
			if (payload) process.stdout.write(payload);
			process.stderr.write(`${result.text}\n`);
		}
		if (result.code !== 0) process.exitCode = result.code;
	}
}
