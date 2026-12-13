/**
 * remote-models — OMP client extension for the remote-models gateway.
 *
 * Per-remote inventory drives everything: one `remotes/<id>.json` file per
 * relay under the remote home (`OMP_REMOTE_HOME`, or `~/.omp/remote-models`).
 * Each remote registers one pi-native provider (catalog from `/v1/pi/models`,
 * streaming through `/v1/pi/stream`), gets a loopback TLS proxy when
 * CA/client-certificate files are configured, and an independent default-on
 * tool bridge. There is no single-file config fallback and no separate
 * Gemini provider: Gemini models arrive as normal pi-native catalog models.
 *
 * The process-level `RemoteRuntime` owns the live state: a file watcher
 * re-applies inventory, token and certificate changes automatically (no reload
 * command), the bridge auto-connects on session start, and every session
 * (subagents included) shares the same proxies, bridges and watcher.
 *
 * Commands:
 *   /remote-models                     multi-remote status summary
 *   /remote-models status [remote]     one remote in detail (or the summary)
 *   /remote-models discovery [remote]  forced model discovery probe
 *   /remote-models connect <target> [--provider <name>]
 *                                      install/upgrade a relay over ssh or
 *                                      attach to an existing https relay, then
 *                                      apply the written inventory entry
 *   /remote-models login [remote] [provider] [--remote-login <path>]
 *                                      run the relay's login command
 *                                      (`install.login.command <provider>` from
 *                                      the inventory manifest) over ssh, then
 *                                      refresh its model roster; credentials
 *                                      stay on the relay (no local OAuth)
 *   /remote-models remove <remote>     delete the remote file and unregister
 *   /remote-models bridge pause|resume|status [remote]
 *
 * Every mutation applies immediately: connect/remove reload the inventory
 * themselves, and manual file/certificate/token edits are picked up by the
 * watcher. There is deliberately no reload command. Command failures are
 * reported (UI notification + local transcript, stderr when headless) and
 * never abort the session.
 *
 * `OMP_REMOTE_STATUS=1` prints a compact multi-remote summary at extension
 * load (stderr + OMP log) for headless `omp -p` checks. Chat history, tool
 * output and credentials stay local; no token or certificate value is ever
 * printed.
 */
import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import * as path from "node:path";
import type { ExtensionAPI, ExtensionCommandContext } from "@oh-my-pi/pi-coding-agent";
import { getOAuthProviders, isLoginListed } from "@oh-my-pi/pi-ai";
import {
	ConnectError,
	connectRemote,
	type ConnectCallbacks,
	type ConnectCertFiles,
	type ConnectOptions,
	type ConnectProgress,
	type ConnectResult,
	type TransferProgress,
} from "./src/connect";
import { sanitizeRelayText } from "./src/bridge/sanitize";
import { remoteHome, type RemoteEntry } from "./src/inventory";
import {
	LoginError,
	buildLoginInvocation,
	loginRemote,
	type LoginCallbacks,
	type LoginIdentity,
	type LoginPresentation,
	type LoginRemoteOptions,
	type LoginResult,
} from "./src/login";
import { RemoteRuntime, type RuntimeLogger } from "./src/runtime";
import { formatRuntimeStatus, formatStartupStatus } from "./src/status";

/** Seam types so tests (and embedders) can replace the onboarding modules. */
export type ConnectRemoteFn = (options: ConnectOptions, callbacks?: ConnectCallbacks) => Promise<ConnectResult>;
export type LoginRemoteFn = (options: LoginRemoteOptions, callbacks?: LoginCallbacks) => Promise<LoginResult>;

export interface RemoteModelsExtensionOptions {
	/** Replaces `connectRemote` (tests never touch real ssh/rsync/network). */
	connect?: ConnectRemoteFn;
	/** Replaces `loginRemote` (tests never touch real ssh). */
	login?: LoginRemoteFn;
}

const USAGE =
	"Usage: /remote-models [status [remote] | discovery [remote] | connect <ssh-alias|user@host|https://host> [--provider <name>] [--public-host <host>] | login [remote] [provider] [--remote-login <path>] | remove <remote> | bridge [status|pause|resume] [remote]]";
const CONNECT_USAGE =
	"Usage: /remote-models connect <ssh-alias|user@host|https://host> [--provider <name>] [--public-host <host>] [--bridge on|off] [--egress pin|monitor] [--dry-run]\n" +
	"  attach over https also needs: --token-file <path> --ca <path> --cert <path> --key <path>\n" +
	"  install uploads precompiled omp-relay/omp-auth and the pi_natives addon (no remote build); options: [--service-user <user>] [--keep-legacy-omp] [--force-provider]\n" +
	"  --bridge off skips omp-relay-tools, tools.json/tools.env and the edge tools section; default is on\n" +
	"  --keep-legacy-omp keeps the /opt/omp-uk tree and its unit files (stopped/disabled) instead of deleting them\n" +
	"  --egress pin generates an enforce/failClosed egress gate from the relay's observed public IP (falls back to monitor with a warning); default is monitor\n" +
	"  --dry-run runs the SSH/443/config preflight and reports the plan without uploading, installing, or writing local state";
const LOGIN_USAGE =
	"Usage: /remote-models login [remote] [provider] [--remote-login <path>]\n" +
	"  provider defaults to the remote's provider namespace; pass the relay's auth-broker provider id when they differ\n" +
	"  --remote-login overrides the installed login command with `<path> login` (escape hatch)";

type ReportType = "info" | "warning" | "error";

/**
 * Structural view of the shared sign-in sheet (`ctx.ui.oauthLogin`). Kept
 * local and optional so this extension still loads on a host whose extension
 * UI predates the sheet: login then falls back to plain input dialogs.
 */
interface LoginSheetController {
	auth(info: { url: string; launchUrl?: string; instructions?: string }): void;
	progress(message: string): void;
	prompt(prompt: {
		message: string;
		placeholder?: string;
		secret?: boolean;
		riskAcknowledgement?: boolean;
	}): Promise<string>;
	manualCode?(signal?: AbortSignal): Promise<string>;
}

interface LoginSheetUi {
	oauthLogin?(
		provider: { id: string; name: string },
		run: (presentation: LoginSheetController, signal: AbortSignal) => Promise<void>,
		options?: { openBrowser?: boolean },
	): Promise<boolean>;
}

/** `ctx.ui.oauthLogin` when this host provides the shared sign-in sheet. */
function loginSheetFor(ctx: ExtensionCommandContext): LoginSheetUi["oauthLogin"] {
	if (!ctx.hasUI) return undefined;
	const ui = ctx.ui as typeof ctx.ui & LoginSheetUi;
	return typeof ui.oauthLogin === "function" ? ui.oauthLogin.bind(ui) : undefined;
}

/** One-line account description for the final report; tokens are never here. */
function formatLoginIdentity(identity: LoginIdentity | undefined): string | undefined {
	if (identity === undefined) return undefined;
	const parts = [identity.email, identity.accountId, identity.orgName, identity.orgId].filter(
		(part): part is string => typeof part === "string" && part.length > 0,
	);
	return parts.length === 0 ? undefined : parts.join(" / ");
}

function loginProviderName(provider: string): string {
	return getOAuthProviders().find(candidate => candidate.id === provider)?.name ?? provider;
}

function isLoginCancellation(error: unknown): boolean {
	return error instanceof LoginError && error.name === "LoginCancelledError";
}

/**
 * One runtime per remote home. Sessions and subagents inherit the same
 * environment and therefore share one runtime, its watcher, proxies and
 * bridges.
 */
const runtimes = new Map<string, RemoteRuntime>();

function runtimeKey(env: Record<string, string | undefined>): string {
	let home: string;
	try {
		home = remoteHome(env);
	} catch {
		home = env.OMP_REMOTE_HOME?.trim() ?? "<invalid-remote-home>";
	}
	return home;
}

function sharedRuntime(env: Record<string, string | undefined>, logger: RuntimeLogger): RemoteRuntime {
	const key = runtimeKey(env);
	let runtime = runtimes.get(key);
	if (runtime === undefined) {
		runtime = new RemoteRuntime({ env, logger });
		runtimes.set(key, runtime);
	}
	return runtime;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

// ---------------------------------------------------------------------------
// connect argument parsing
// ---------------------------------------------------------------------------

interface ParsedConnectArgs {
	target?: string;
	provider?: string;
	forceProvider: boolean;
	tokenFile?: string;
	certFiles: ConnectCertFiles;
	serviceUser?: string;
	keepLegacyOmp: boolean;
	publicHost?: string;
	bridge?: "on" | "off";
	egress?: "pin" | "monitor";
	dryRun: boolean;
	error?: string;
}

/** Parse `connect <target> [--provider <name>] [attach/install flags]`. */
function parseConnectArgs(tokens: readonly string[]): ParsedConnectArgs {
	const parsed: ParsedConnectArgs = { forceProvider: false, certFiles: {}, dryRun: false, keepLegacyOmp: false };
	const certFiles: ConnectCertFiles = {};
	for (let index = 0; index < tokens.length; index++) {
		const token = tokens[index]!;
		if (token === "--force-provider") {
			parsed.forceProvider = true;
			continue;
		}
		if (token === "--dry-run") {
			parsed.dryRun = true;
			continue;
		}
		if (token === "--keep-legacy-omp") {
			parsed.keepLegacyOmp = true;
			continue;
		}
		if (!token.startsWith("--") || token === "--") {
			if (parsed.target !== undefined) {
				parsed.error = `unexpected argument ${JSON.stringify(token)}`;
				return parsed;
			}
			parsed.target = token;
			continue;
		}
		const equals = token.indexOf("=");
		const flag = equals === -1 ? token : token.slice(0, equals);
		let value = equals === -1 ? undefined : token.slice(equals + 1);
		if (value === undefined) {
			const next = tokens[index + 1];
			if (next === undefined || next.startsWith("--")) {
				parsed.error = `${flag} needs a value`;
				return parsed;
			}
			value = next;
			index++;
		}
		if (value.length === 0) {
			parsed.error = `${flag} needs a value`;
			return parsed;
		}
		switch (flag) {
			case "--provider":
				parsed.provider = value;
				break;
			case "--token-file":
				parsed.tokenFile = value;
				break;
			case "--ca":
			case "--ca-file":
				certFiles.caFile = value;
				break;
			case "--cert":
			case "--cert-file":
				certFiles.certFile = value;
				break;
			case "--key":
			case "--key-file":
				certFiles.keyFile = value;
				break;
			case "--service-user":
				parsed.serviceUser = value;
				break;
			case "--public-host":
				parsed.publicHost = value;
				break;
			case "--bridge":
				if (value !== "on" && value !== "off") {
					parsed.error = "--bridge must be on or off";
					return parsed;
				}
				parsed.bridge = value;
				break;
			case "--egress":
				if (value !== "pin" && value !== "monitor") {
					parsed.error = "--egress must be pin or monitor";
					return parsed;
				}
				parsed.egress = value;
				break;
			case "--dry-run":
				parsed.error = "--dry-run does not take a value";
				return parsed;
			default:
				parsed.error = `unknown option ${flag}`;
				return parsed;
		}
	}
	if (certFiles.caFile !== undefined || certFiles.certFile !== undefined || certFiles.keyFile !== undefined) {
		parsed.certFiles = certFiles;
	}
	return parsed;
}

/** Canonical connect stage order for the final task tree. */
const STAGE_ORDER: readonly ConnectProgress["stage"][] = [
	"ssh",
	"upload",
	"certs",
	"install",
	"health",
	"local",
];
/**
 * `build` only runs when the local artifacts are stale/missing; keep it out of
 * the tree until it emits an event so attach/normal connects are unchanged.
 */
const STAGE_ORDER_WITH_BUILD: readonly ConnectProgress["stage"][] = ["build", ...STAGE_ORDER];

function stageOrder(stages: readonly ConnectProgress[]): readonly ConnectProgress["stage"][] {
	return stages.some(event => event.stage === "build") ? STAGE_ORDER_WITH_BUILD : STAGE_ORDER;
}

const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ANSI = {
	reset: "\x1b[0m",
	dim: "\x1b[2m",
	bold: "\x1b[1m",
	red: "\x1b[31m",
	green: "\x1b[32m",
	yellow: "\x1b[33m",
	cyan: "\x1b[36m",
};

function compactStageMessage(message: string, limit = 96): string {
	return sanitizeRelayText(message.replace(/\s+/g, " ").trim(), limit);
}

function formatTransferBytes(bytes: number): string {
	return `${(bytes / 1_000_000).toFixed(1)} MB`;
}

/** Artifact labels seen in upload-stage events, in first-seen order. */
const UPLOAD_SIZE = String.raw`\d+(?:\.\d+)? (?:MB|kB|B)`;
function uploadArtifacts(stages: readonly ConnectProgress[]): string[] {
	const labels = new Set<string>();
	for (const event of stages) {
		if (event.stage !== "upload") continue;
		const uploading = new RegExp(`^uploading (.+?) \\(${UPLOAD_SIZE}\\)$`).exec(event.message);
		if (uploading?.[1] !== undefined) labels.add(uploading[1].trim());
		const verified = /^(.+?): (?:verified|upload finished in|installed copy already matches)/.exec(event.message);
		if (verified?.[1] !== undefined) labels.add(verified[1].trim());
	}
	return [...labels];
}

/** Source sizes advertised by `uploading <label> (<size>)` events. */
function uploadSizes(stages: readonly ConnectProgress[]): Map<string, string> {
	const sizes = new Map<string, string>();
	const pattern = new RegExp(`^uploading (.+?) \\((${UPLOAD_SIZE})\\)$`);
	for (const event of stages) {
		if (event.stage !== "upload") continue;
		const match = pattern.exec(event.message);
		if (match?.[1] !== undefined && match[2] !== undefined) sizes.set(match[1].trim(), match[2]);
	}
	return sizes;
}

type TaskState = "done" | "active" | "error" | "pending";
interface TaskChild {
	message: string;
	state: TaskState;
}

const ACTIVE_FALLBACK: Record<ConnectProgress["stage"], string> = {
	build: "verify/build local artifacts",
	ssh: "connect to relay",
	upload: "upload artifacts",
	certs: "prepare certificates",
	install: "install relay units",
	health: "verify relay health",
	local: "write local state",
};

function paint(text: string, color: string, live: boolean): string {
	return live ? `${color}${text}${ANSI.reset}` : text;
}

function taskMark(state: TaskState, live: boolean, frame: number): string {
	if (state === "done") return paint("✓", ANSI.green, live);
	if (state === "error") return paint("✗", ANSI.red, live);
	if (state === "pending") return paint("·", ANSI.dim, live);
	return paint(live ? SPINNER_FRAMES[frame % SPINNER_FRAMES.length]! : "…", ANSI.yellow, live);
}

const STAGE_TOTAL: Record<ConnectProgress["stage"], number> = {
	build: 2,
	ssh: 4,
	upload: 0,
	certs: 6,
	install: 6,
	health: 3,
	local: 4,
};

function uploadProgress(stages: readonly ConnectProgress[]): { done: number; total: number } {
	const artifacts = uploadArtifacts(stages);
	const done = artifacts.filter(label =>
		stages.some(
			event =>
				event.stage === "upload" &&
				event.message.startsWith(`${label}:`) &&
				/(?:verif|already match)/i.test(event.message),
		),
	).length;
	return { done, total: artifacts.length };
}

/** Completed/active step count. Upload keeps a byte bar only while transferring. */
function stageProgressLabel(
	stage: ConnectProgress["stage"],
	stages: readonly ConnectProgress[],
	state: TaskState,
	live: boolean,
	transfers?: ReadonlyMap<string, TransferProgress>,
): string {
	if (state === "pending") return "";
	const events = stages.filter(event => event.stage === stage);
	const activeTransfers = stage === "upload" && state === "active" ? [...(transfers?.values() ?? [])] : [];
	const transferred = activeTransfers.reduce((sum, item) => sum + item.transferred, 0);
	const transferTotal = activeTransfers.reduce((sum, item) => sum + item.total, 0);
	if (transferTotal > 0) {
		const width = 8;
		const filled = Math.round((transferred / transferTotal) * width);
		const bar = `${"█".repeat(filled)}${"░".repeat(width - filled)}`;
		return `${paint(bar, ANSI.yellow, live)} ${paint(
			`${formatTransferBytes(transferred)}/${formatTransferBytes(transferTotal)}`,
			ANSI.dim,
			live,
		)}`;
	}
	const total = stage === "upload" ? uploadProgress(stages).total : STAGE_TOTAL[stage];
	if (total <= 0) return "";
	let done: number;
	if (state === "done") done = total;
	else if (stage === "upload") done = uploadProgress(stages).done;
	else done = Math.min(total, Math.max(0, events.length - (state === "active" ? 1 : 0)));
	const color = state === "done" ? ANSI.green : state === "error" ? ANSI.red : ANSI.yellow;
	return paint(`${done}/${total}`, color, live);
}

function stageChildren(stages: readonly ConnectProgress[], stage: ConnectProgress["stage"]): TaskChild[] {
	const events = stages.filter(event => event.stage === stage);
	if (stage === "upload") {
		const sizes = uploadSizes(stages);
		return uploadArtifacts(stages).map(label => {
			const verified = events.some(
				event => event.message.startsWith(`${label}:`) && /(?:verif|already match)/i.test(event.message),
			);
			const size = sizes.get(label);
			return { message: size === undefined ? label : `${label} · ${size}`, state: verified ? "done" : "active" };
		});
	}
	// Prior events are completed checkpoints; the latest event supplies the
	// stage line's current detail.
	const seen = new Set<string>();
	const children: TaskChild[] = [];
	for (const event of events.slice(0, -1)) {
		const message = compactStageMessage(event.label ?? event.message, 64);
		if (message.length === 0 || seen.has(message)) continue;
		seen.add(message);
		children.push({ message, state: event.status === "error" ? "error" : "done" });
	}
	return children;
}

function formatTaskTree(
	stages: readonly ConnectProgress[],
	options: { live?: boolean; includePending?: boolean; frame?: number } = {},
): string[] {
	const live = options.live === true;
	const frame = options.frame ?? 0;
	const latest = new Map<ConnectProgress["stage"], ConnectProgress>();
	for (const event of stages) latest.set(event.stage, event);
	const order = stageOrder(stages);
	const present = options.includePending ? order : order.filter(stage => latest.has(stage));
	const artifacts = uploadArtifacts(stages);
	const lines: string[] = [];
	for (const [index, stage] of present.entries()) {
		const event = latest.get(stage);
		const lastStage = index === present.length - 1;
		const branch = lastStage ? "└─" : "├─";
		const state: TaskState =
			event === undefined ? "pending" : event.status === "start" ? "active" : event.status;
		const detail =
			event === undefined
				? ""
				: stage === "upload" && artifacts.length > 0 && state !== "error"
					? `${artifacts.length} artifact${artifacts.length === 1 ? "" : "s"}`
					: compactStageMessage(event.message);
		const name = paint(stage.padEnd(7), live ? ANSI.cyan : "", live);
		const progress = stageProgressLabel(stage, stages, state, live);
		lines.push(
			`  ${branch} ${name} ${taskMark(state, live, frame)}${progress.length === 0 ? "" : ` ${progress}`}${detail.length === 0 ? "" : ` ${paint(detail, ANSI.dim, live)}`}`,
		);
		if (event === undefined) continue;
		const children = stageChildren(stages, stage);
		const prefix = lastStage ? "   " : "│  ";
		for (const [childIndex, child] of children.entries()) {
			const childBranch = childIndex === children.length - 1 ? "└─" : "├─";
			lines.push(
				`  ${prefix}${childBranch} ${taskMark(child.state, live, frame)} ${paint(compactStageMessage(child.message), ANSI.dim, live)}`,
			);
		}
	}
	return lines;
}

/**
 * Live viewport: complete stages collapse to one row, the active stage shows
 * only its most recent checkpoints. This keeps the widget bounded (no host
 * truncation) while acting as an auto-scrolling log tail.
 */
function formatLiveTaskTree(
	stages: readonly ConnectProgress[],
	elapsedSeconds: number,
	frame: number,
	transfers?: ReadonlyMap<string, TransferProgress>,
): string[] {
	const latest = new Map<ConnectProgress["stage"], ConnectProgress>();
	for (const event of stages) latest.set(event.stage, event);
	const current = stages.at(-1)?.stage ?? "ssh";
	const artifacts = uploadArtifacts(stages);
	const header = `${ANSI.bold}${ANSI.cyan}${SPINNER_FRAMES[frame % SPINNER_FRAMES.length]} connect${ANSI.reset} ${ANSI.dim}${current} · ${elapsedSeconds}s${ANSI.reset}`;
	const lines = [header];
	const order = stageOrder(stages);
	for (const [index, stage] of order.entries()) {
		const event = latest.get(stage);
		const lastStage = index === order.length - 1;
		const branch = lastStage ? "└─" : "├─";
		const state: TaskState =
			event === undefined ? "pending" : event.status === "start" ? "active" : event.status;
		const detail =
			event === undefined
				? ""
				: stage === "upload" && state !== "active" && artifacts.length > 0 && state !== "error"
					? `${artifacts.length} artifact${artifacts.length === 1 ? "" : "s"}`
					: compactStageMessage(event.message, 56);
		const name = paint(stage.padEnd(7), ANSI.cyan, true);
		const progress = stageProgressLabel(stage, stages, state, true, transfers);
		lines.push(
			`  ${branch} ${name} ${taskMark(state, true, frame)}${progress.length === 0 ? "" : ` ${progress}`}${detail.length === 0 ? "" : ` ${paint(detail, ANSI.dim, true)}`}`,
		);
		// Only the current stage expands its checkpoints; other active stages
		// (parallel upload/certs) keep a spinner in their stage row so the
		// widget stays within the host's row cap.
		if (event === undefined || (state !== "active" && state !== "error") || stage !== current) continue;
		const completed = stageChildren(stages, stage);
		const activeChild: TaskChild | undefined =
			state === "active" && stage !== "upload"
				? { message: event.label ?? ACTIVE_FALLBACK[stage], state: "active" }
				: undefined;
		// The host caps widgets at ~10 rows. Reserve one row for the stage
		// header, six for the stage tree and at most three for the active
		// stage's recent operations; older operations collapse into a count.
		const MAX_CHILD_ROWS = 3;
		const reserved = activeChild === undefined ? 0 : 1;
		let shownCount = Math.min(completed.length, MAX_CHILD_ROWS - reserved);
		let hidden = completed.length - shownCount;
		if (hidden > 0) {
			shownCount = Math.max(0, MAX_CHILD_ROWS - reserved - 1);
			hidden = completed.length - shownCount;
		}
		const shown = completed.slice(-shownCount);
		const prefix = lastStage ? "   " : "│  ";
		if (hidden > 0) {
			lines.push(`  ${prefix}├─ ${paint(`… ${hidden} earlier`, ANSI.dim, true)}`);
		}
		const children = activeChild === undefined ? shown : [...shown, activeChild];
		for (const [childIndex, child] of children.entries()) {
			const childBranch = childIndex === children.length - 1 ? "└─" : "├─";
			lines.push(
				`  ${prefix}${childBranch} ${taskMark(child.state, true, frame)} ${paint(compactStageMessage(child.message, 64), ANSI.dim, true)}`,
			);
		}
	}
	return lines;
}

/** Append the final task tree after a connect result, if any stage ran. */
function appendStageTree(lines: string[], stages: readonly ConnectProgress[]): void {
	const tree = formatTaskTree(stages);
	if (tree.length === 0) return;
	lines.push("  tasks:");
	lines.push(...tree);
}

// ---------------------------------------------------------------------------
// Extension
// ---------------------------------------------------------------------------

export default async function remoteModelsExtension(
	pi: ExtensionAPI,
	options: RemoteModelsExtensionOptions = {},
): Promise<void> {
	const connect = options.connect ?? connectRemote;
	const login = options.login ?? loginRemote;
	const runtime = sharedRuntime(process.env, {
		info: message => pi.logger.info(message),
		error: message => pi.logger.error(message),
	});
	await runtime.ensureLoaded();

	// Register the current provider specs into this session's model registry;
	// the runtime pushes later adds/removes/changes through the same binding.
	const binding = runtime.bind({
		register: (name, config) => pi.registerProvider(name, config),
		unregister: name => {
			try {
				pi.unregisterProvider(name);
			} catch {
				// A host without unregisterProvider (tests/fakes) keeps the old entry.
			}
		},
	});

	const report = (ctx: ExtensionCommandContext, text: string, type: ReportType = "info"): void => {
		if (ctx.hasUI) {
			try {
				ctx.ui.notify(text, type);
			} catch {
				// A restricted UI host may reject notifications.
			}
		} else if (type !== "info") {
			// Print/RPC mode has no notification surface; stderr keeps command
			// failures visible without entering the model context.
			process.stderr.write(`[remote-models] ${text}\n`);
		}
		try {
			pi.sendMessage(
				{
					customType: "remote-models-status",
					content: text,
					display: true,
					attribution: "user",
					// Local UI/transcript only: status text may include absolute
					// paths, so it must never enter the model context.
					excludeFromContext: true,
				},
				{ triggerTurn: false },
			);
		} catch {
			// A headless host may not expose the message queue.
		}
	};

	/** Live progress without spamming the transcript: footer status, stderr when headless. */
	const progress = (ctx: ExtensionCommandContext, label: string, text: string): void => {
		if (ctx.hasUI) {
			try {
				ctx.ui.setStatus("remote-models", `${label}: ${text}`);
			} catch {
				// Status bar not available.
			}
		} else {
			process.stderr.write(`[remote-models ${label}] ${text}\n`);
		}
	};
	const CONNECT_WIDGET_KEY = "remote-models-connect";
	const clearProgress = (ctx: ExtensionCommandContext): void => {
		if (!ctx.hasUI) return;
		try {
			ctx.ui.setStatus("remote-models", undefined);
		} catch {
			// Status bar not available.
		}
		if (typeof ctx.ui.setWidget === "function") {
			try {
				ctx.ui.setWidget(CONNECT_WIDGET_KEY, undefined);
			} catch {
				// Widget surface not available.
			}
		}
	};
	/** Live colored task tree above the editor; final tree stays in the command result. */
	const updateConnectWidget = (
		ctx: ExtensionCommandContext,
		stages: readonly ConnectProgress[],
		elapsedSeconds: number,
		frame: number,
		transfers?: ReadonlyMap<string, TransferProgress>,
	): void => {
		if (!ctx.hasUI || typeof ctx.ui.setWidget !== "function") return;
		try {
			ctx.ui.setWidget(CONNECT_WIDGET_KEY, formatLiveTaskTree(stages, elapsedSeconds, frame, transfers), {
				placement: "aboveEditor",
			});
		} catch {
			// Widget surface not available.
		}
	};

	/**
	 * After a live connect/login changes an extension provider's TLS/identity,
	 * OMP's model registry must re-run runtime discovery. The extension's own
	 * ModelDiscovery cache is not the registry the `/switch` picker reads.
	 */
	const refreshOmpModelCatalog = async (ctx: ExtensionCommandContext, provider?: string): Promise<void> => {
		const registry = ctx.modelRegistry;
		if (registry === undefined) return;
		try {
			// A login/connect changes one remote's credentials; refresh that provider
			// directly so the picker sees the new roster even when other runtime
			// providers have fresh caches.
			if (provider !== undefined && typeof registry.refreshProvider === "function") {
				await registry.refreshProvider(provider, "online");
			} else if (typeof registry.refreshRuntimeProviders === "function") {
				await registry.refreshRuntimeProviders("online");
			}
		} catch (error) {
			pi.logger.error(`[remote-models] model registry refresh failed: ${errorMessage(error)}`);
		}
	};

	const reportStatus = async (ctx: ExtensionCommandContext, filter: string | undefined, force: boolean) => {
		await runtime.ensureLoaded();
		// Status refreshes the model rosters (cache-respecting); `discovery`
		// forces a probe. Neither prints token or certificate material.
		await runtime.refreshModels(filter, { force });
		// Every status/discovery read must reach OMP's own registry too: `/switch`
		// and `/model` never call /remote-models themselves. Refresh the selected
		// remote(s) provider-specifically so a changed relay roster becomes visible
		// without a second manual command.
		const remotes = runtime.statusView().remotes;
		const selected = filter === undefined ? remotes : remotes.filter(remote => remote.id === filter);
		if (selected.length === 0) await refreshOmpModelCatalog(ctx);
		else for (const remote of selected) await refreshOmpModelCatalog(ctx, remote.provider);
		const result = formatRuntimeStatus(runtime.statusView(), {
			...(filter === undefined ? {} : { remote: filter }),
			detail: force || filter !== undefined,
		});
		report(ctx, result.lines.join("\n"), result.ok ? "info" : "warning");
	};

	// -----------------------------------------------------------------------
	// connect
	// -----------------------------------------------------------------------

	const handleConnect = async (tokens: readonly string[], ctx: ExtensionCommandContext): Promise<void> => {
		const parsed = parseConnectArgs(tokens);
		if (parsed.error !== undefined) {
			report(ctx, `remote-models connect: ${parsed.error}\n${CONNECT_USAGE}`, "warning");
			return;
		}
		if (parsed.target === undefined) {
			report(ctx, CONNECT_USAGE, "warning");
			return;
		}
		await runtime.ensureLoaded();

		const stages: ConnectProgress[] = [];
		const transfers = new Map<string, TransferProgress>();
		const startedAt = Date.now();
		const elapsedSeconds = (): number => Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
		const animationFrame = (): number => Math.floor(Date.now() / 100);
		const renderWidget = (): void => updateConnectWidget(ctx, stages, elapsedSeconds(), animationFrame(), transfers);
		renderWidget();
		const onProgress = (event: ConnectProgress): void => {
			stages.push(event);
			renderWidget();
			if (!ctx.hasUI) {
				const detail = event.message.length > 0 ? ` — ${event.message}` : "";
				progress(ctx, "connect", `${event.stage}: ${event.status}${detail}`);
			}
		};
		const spinnerTimer = ctx.hasUI
			? setInterval(() => {
					renderWidget();
				}, 100)
			: undefined;

		const controller = new AbortController();
		const unsubscribeInput =
			ctx.hasUI && typeof ctx.ui.onTerminalInput === "function"
				? ctx.ui.onTerminalInput(data => {
						if (data.includes("\x03") || data === "\x1b") {
							controller.abort();
							return { consume: true };
						}
						return undefined;
					})
				: undefined;
		const connectOptions: ConnectOptions = {
			target: parsed.target,
			env: process.env,
			signal: controller.signal,
			...(parsed.provider === undefined ? {} : { provider: parsed.provider }),
			...(parsed.forceProvider ? { forceProvider: true } : {}),
			...(parsed.tokenFile === undefined ? {} : { tokenFile: parsed.tokenFile }),
			...(Object.keys(parsed.certFiles).length === 0 ? {} : { certFiles: parsed.certFiles }),
			...(parsed.serviceUser === undefined ? {} : { serviceUser: parsed.serviceUser }),
			...(parsed.keepLegacyOmp ? { keepLegacyOmp: true } : {}),
			...(parsed.publicHost === undefined ? {} : { publicHost: parsed.publicHost }),
			...(parsed.bridge === undefined ? {} : { installTools: parsed.bridge === "on" }),
			...(parsed.egress === undefined ? {} : { egress: parsed.egress }),
			...(parsed.dryRun ? { dryRun: true } : {}),
		};

		let result: ConnectResult;
		try {
			// No requestPassword callback: OMP input is never used to collect a
			// password. The connect module then fails with an ssh-copy-id hint,
			// or the user's own ssh client handles the prompt outside OMP.
			result = await connect(connectOptions, {
				onProgress,
				onTransfer: progress => {
					transfers.set(progress.label, progress);
					renderWidget();
				},
			});
		} catch (error) {
			const message = errorMessage(error);
			const cancelled = controller.signal.aborted || (error instanceof ConnectError && error.code === "cancelled");
			pi.logger.error(`[remote-models] connect ${cancelled ? "cancelled" : "failed"}: ${message}`);
			report(ctx, `remote-models connect: ${cancelled ? "CANCELLED" : "FAILED"}\n  ${message}`, cancelled ? "warning" : "error");
			return;
		} finally {
			if (spinnerTimer !== undefined) clearInterval(spinnerTimer);
			clearProgress(ctx);
			unsubscribeInput?.();
		}
		// The module returns the authoritative history even when the callback
		// was never invoked for the failing stage.
		const history = result.stages.length > 0 ? result.stages : stages;

		if (!result.ok) {
			const cancelled = controller.signal.aborted || result.errorCode === "cancelled";
			const lines = [
				`remote-models connect: ${cancelled ? "CANCELLED" : "FAILED"}${result.errorCode === undefined ? "" : ` (${result.errorCode})`}`,
				`  ${result.error ?? "unknown error"}`,
			];
			if (result.rolledBack === true) lines.push("  rolled back: previous local/remote state restored");
			if (result.rolledBack === false) {
				lines.push("  WARNING: rollback incomplete; relay/local state may have been partially modified");
			}
			appendStageTree(lines, history);
			for (const warning of result.warnings) lines.push(`  warning: ${warning}`);
			pi.logger.error(`[remote-models] connect failed: ${result.error ?? "unknown error"}`);
			report(ctx, lines.join("\n"), "error");
			return;
		}

		if (result.dryRun === true) {
			const lines = [`remote-models connect: DRY RUN (${result.mode}) - no changes made`];
			lines.push(`  remote: ${result.remoteId} (provider ${result.provider})`);
			if (result.baseUrl.length > 0) lines.push(`  endpoint: ${result.baseUrl}`);
			for (const item of result.plan ?? []) lines.push(`  ${item}`);
			appendStageTree(lines, history);
			for (const warning of result.warnings) lines.push(`  warning: ${warning}`);
			// No inventory was written and nothing is applied in a dry run.
			report(ctx, lines.join("\n"), result.warnings.length === 0 ? "info" : "warning");
			return;
		}

		// connectRemote wrote remotes/<id>.json only after health passed; apply
		// it now instead of waiting for the watcher's debounce.
		const warnings = [...result.warnings];
		let applied = true;
		try {
			const outcome = await runtime.reload("connect");
			if (!outcome.ok) {
				applied = false;
				warnings.push(
					`inventory applied with issues: ${outcome.rejected ?? outcome.issues[0]?.error ?? "see /remote-models status"}`,
				);
			}
		} catch (error) {
			applied = false;
			warnings.push(`inventory reload failed: ${errorMessage(error)}`);
		}
		await runtime.refreshModels(result.remoteId, { force: true }).catch(() => {});
		await refreshOmpModelCatalog(ctx, result.provider);

		const view = runtime.statusView().remotes.find(remote => remote.id === result.remoteId);
		for (const failure of [view?.providerError, view?.proxyError, view?.staleError]) {
			if (failure !== undefined) {
				applied = false;
				warnings.push(failure);
			}
		}
		const models = view === undefined ? 0 : view.models.cached + view.models.static;
		const lines = [`remote-models connect: ${applied ? "OK" : "APPLIED WITH WARNINGS"} (${result.mode})`];
		lines.push(`  remote: ${result.remoteId} (provider ${result.provider})`);
		lines.push(`  endpoint: ${result.baseUrl}`);
		if (result.remoteFile !== undefined) lines.push(`  file: remotes/${path.basename(result.remoteFile)}`);
		if (result.health !== undefined) {
			lines.push(
				`  health: healthz ok; ${result.health.ready ? "upstreams ready" : "upstreams not ready"}; ${result.health.models} model(s) reported`,
			);
		}
		appendStageTree(lines, history);
		lines.push(`  models: ${models} available`);
		for (const warning of warnings) lines.push(`  warning: ${warning}`);
		report(ctx, lines.join("\n"), applied && warnings.length === 0 ? "info" : "warning");
	};

	// -----------------------------------------------------------------------
	// login
	// -----------------------------------------------------------------------

	const resolveLoginTarget = (
		tokens: readonly string[],
	): { entry?: RemoteEntry; provider?: string; error?: string } => {
		if (tokens.length > 2) return { error: LOGIN_USAGE };
		const entries = runtime.remoteEntries();
		const ids = entries.map(entry => entry.id).join(", ");
		const [first, second] = tokens;
		if (first !== undefined && second !== undefined) {
			const entry = runtime.remoteEntry(first);
			if (entry === undefined) {
				return { error: `remote "${first}" does not exist${ids.length === 0 ? "" : ` (remotes: ${ids})`}` };
			}
			return { entry, provider: second };
		}
		if (first !== undefined) {
			const entry = runtime.remoteEntry(first);
			// `/remote-models login <remote>` -> the caller opens the provider picker.
			if (entry !== undefined) return { entry };
			if (entries.length === 0) return { error: "no remotes configured; run /remote-models connect first" };
			if (entries.length === 1) return { entry: entries[0], provider: first };
			return {
				error: `remote "${first}" does not exist (remotes: ${ids}); pass <remote> <provider> explicitly`,
			};
		}
		return { error: LOGIN_USAGE };
	};

	/** Interactive picker over local OAuth provider metadata, labelled per remote. */
	const pickLoginProvider = async (
		ctx: ExtensionCommandContext,
		remoteHint: string | undefined,
	): Promise<{ entry: RemoteEntry; provider: string } | undefined> => {
		const entries = runtime.remoteEntries();
		const ids = entries.map(entry => entry.id).join(", ");
		if (entries.length === 0) {
			report(ctx, "no remotes configured; run /remote-models connect first", "warning");
			return undefined;
		}
		const remotes = remoteHint === undefined ? entries : entries.filter(entry => entry.id === remoteHint);
		if (remotes.length === 0) {
			report(ctx, `remote "${remoteHint}" does not exist (remotes: ${ids})`, "warning");
			return undefined;
		}
		if (!ctx.hasUI) {
			if (remoteHint !== undefined) {
				report(ctx, `provider is required: /remote-models login ${remoteHint} <provider>`, "warning");
			} else if (entries.length > 1) {
				report(
					ctx,
					`multiple remotes configured (${ids}); specify one: /remote-models login <remote> <provider>`,
					"warning",
				);
			} else {
				report(ctx, `provider is required: /remote-models login ${entries[0]!.id} <provider>`, "warning");
			}
			return undefined;
		}
		const providers = getOAuthProviders().filter(provider => provider.available && isLoginListed(provider));
		if (providers.length === 0) {
			report(ctx, "no OAuth providers available to log in", "warning");
			return undefined;
		}
		const options = remotes.flatMap(entry =>
			providers.map(provider => ({
				label: `${entry.id}/${provider.name}`,
				description: provider.id,
				entry,
				provider: provider.id,
			})),
		);
		// Labels are unique for the common case; disambiguate collisions.
		const seen = new Set<string>();
		for (const option of options) {
			while (seen.has(option.label)) option.label = `${option.label} [${option.provider}]`;
			seen.add(option.label);
		}
		const title = remoteHint === undefined ? "Select provider to login" : `Select provider to login on ${remoteHint}`;
		const chosen = await ctx.ui.select(
			title,
			options.map(option => ({ label: option.label, description: option.description })),
		);
		if (chosen === undefined) {
			report(ctx, "login cancelled", "warning");
			return undefined;
		}
		const picked = options.find(option => option.label === chosen);
		if (picked === undefined) {
			report(ctx, `unknown provider selection ${JSON.stringify(chosen)}`, "warning");
			return undefined;
		}
		return { entry: picked.entry, provider: picked.provider };
	};

	/**
	 * Split `login [remote] [provider] [--remote-login <path>]` without
	 * feeding the flag to the remote/provider target resolution. The flag is a
	 * v7 escape hatch: it wins over `install.login.command` from the inventory.
	 */
	const parseLoginArgs = (
		tokens: readonly string[],
	): { tokens: string[]; remoteLoginCommand?: string[]; error?: string } => {
		const rest: string[] = [];
		let loginPath: string | undefined;
		for (let index = 0; index < tokens.length; index++) {
			const token = tokens[index]!;
			if (token === "--remote-login") {
				const value = tokens[index + 1];
				if (value === undefined || value.length === 0) {
					return { tokens: rest, error: "--remote-login requires a path" };
				}
				loginPath = value;
				index++;
				continue;
			}
			if (token.startsWith("--remote-login=")) {
				const value = token.slice("--remote-login=".length);
				if (value.length === 0) return { tokens: rest, error: "--remote-login requires a path" };
				loginPath = value;
				continue;
			}
			rest.push(token);
		}
		return loginPath === undefined
			? { tokens: rest }
			: { tokens: rest, remoteLoginCommand: [loginPath, "login"] };
	};

	const handleLogin = async (tokens: readonly string[], ctx: ExtensionCommandContext): Promise<void> => {
		await runtime.ensureLoaded();
		const parsed = parseLoginArgs(tokens);
		if (parsed.error !== undefined) {
			report(ctx, `${parsed.error}\n${LOGIN_USAGE}`, "warning");
			return;
		}
		const first = parsed.tokens[0];
		const pickerNeeded =
			parsed.tokens.length === 0 ||
			(parsed.tokens.length === 1 && first !== undefined && runtime.remoteEntry(first) !== undefined);
		let entry: RemoteEntry;
		let provider: string;
		if (pickerNeeded) {
			const picked = await pickLoginProvider(ctx, parsed.tokens.length === 1 ? first : undefined);
			if (picked === undefined) return;
			entry = picked.entry;
			provider = picked.provider;
		} else {
			const target = resolveLoginTarget(parsed.tokens);
			if (target.error !== undefined || target.entry === undefined || target.provider === undefined) {
				report(ctx, target.error ?? LOGIN_USAGE, "warning");
				return;
			}
			entry = target.entry;
			provider = target.provider;
		}
		const loginOptions = {
			remote: entry,
			provider,
			// Control answers are JSON lines on stdin; the TUI sheet owns the
			// prompts, so the child never shares the terminal with OMP.
			stdin: "pipe" as const,
			...(parsed.remoteLoginCommand === undefined ? {} : { remoteLoginCommand: parsed.remoteLoginCommand }),
		};

		let displayCommand: string;
		try {
			displayCommand = buildLoginInvocation(loginOptions).displayCommand;
		} catch (error) {
			report(ctx, `remote-models login: ${errorMessage(error)}`, "error");
			return;
		}

		const oauthLogin = loginSheetFor(ctx);
		if (oauthLogin === undefined && !ctx.hasUI) {
			report(
				ctx,
				"remote-models login needs the interactive TUI sign-in sheet; run it from the TUI (the relay's browser login cannot be driven headless)",
				"error",
			);
			return;
		}

		report(ctx, `remote-models login: running ${displayCommand}`);
		let result: LoginResult | undefined;
		let failure: unknown;
		/** Runs inside the shared sheet (or the plain fallback) with its live presentation. */
		const runLogin = async (presentation: LoginPresentation, signal: AbortSignal): Promise<void> => {
			try {
				result = await login({ ...loginOptions, signal }, { presentation });
			} catch (error) {
				failure = error;
				throw error;
			}
		};

		if (oauthLogin !== undefined) {
			// The sheet renders URL/progress/prompts; the browser stays on the
			// relay (host-uk), so never open the authorization URL locally.
			try {
				const finished = await oauthLogin(
					{ id: provider, name: loginProviderName(provider) },
					(presentation, signal) => runLogin(presentation, signal),
					{ openBrowser: false },
				);
				if (!finished && failure === undefined && result === undefined) {
					report(ctx, `remote-models login: CANCELLED (remote "${entry.id}")`, "warning");
					return;
				}
			} catch (error) {
				// A host bug; keep the failure for the report below.
				failure ??= error;
			}
		} else {
			// No shared sheet on this host: plain local dialogs, never a fake
			// local OAuth login and never a status-bar prompt.
			report(
				ctx,
				"shared login sheet unavailable in this host; using plain local dialogs (sign-in and credentials still stay on the relay)",
				"warning",
			);
			const controller = new AbortController();
			const presentation: LoginPresentation = {
				auth: info => {
					const lines = [`remote-models login: open this URL in the relay host's browser: ${info.url}`];
					if (info.instructions !== undefined) {
						lines.push(`  ${sanitizeRelayText(info.instructions, 400)}`);
					}
					try {
						ctx.ui.notify(lines.join("\n"), "info");
					} catch {
						// A restricted UI host may reject notifications.
					}
				},
				progress: message => progress(ctx, "login", sanitizeRelayText(message, 160)),
				prompt: prompt =>
					ctx.ui.input(
						sanitizeRelayText(prompt.message, 400),
						prompt.placeholder === undefined ? undefined : sanitizeRelayText(prompt.placeholder, 200),
						prompt.secret === true ? { secret: true } : undefined,
					),
				manualCode: async () =>
					ctx.ui.input("Paste the authorization code or redirect URL", "Paste the value", { secret: true }),
			};
			const unsubscribeInput =
				typeof ctx.ui.onTerminalInput === "function"
					? ctx.ui.onTerminalInput(data => {
							if (data.includes("\x03") || data === "\x1b") {
								controller.abort();
								return { consume: true };
							}
							return undefined;
						})
					: undefined;
			try {
				await runLogin(presentation, controller.signal);
			} catch (error) {
				failure ??= error;
			} finally {
				unsubscribeInput?.();
			}
		}

		if (failure !== undefined) {
			clearProgress(ctx);
			const message = errorMessage(failure);
			const cancelled = isLoginCancellation(failure);
			pi.logger.error(`[remote-models] login failed for "${entry.id}": ${message}`);
			report(
				ctx,
				`remote-models login: ${cancelled ? "CANCELLED" : "FAILED"} (remote "${entry.id}")\n  ${message}`,
				cancelled ? "warning" : "error",
			);
			return;
		}
		if (result === undefined) {
			clearProgress(ctx);
			report(ctx, `remote-models login: CANCELLED (remote "${entry.id}")`, "warning");
			return;
		}

		// A successful relay login changes the remote's provider roster; refresh
		// both the extension cache and OMP's registry before reporting success.
		await runtime.refreshModels(entry.id, { force: true }).catch(error => {
			pi.logger.error(`[remote-models] login discovery failed for "${entry.id}": ${errorMessage(error)}`);
		});
		await refreshOmpModelCatalog(ctx, entry.provider);
		clearProgress(ctx);

		const view = runtime.statusView().remotes.find(remote => remote.id === entry.id);
		const models = view === undefined ? 0 : view.models.cached + view.models.static;
		const lines = [`remote-models login: OK (remote "${entry.id}", provider "${result.provider}")`];
		lines.push(`  command: ${result.invocation.displayCommand}`);
		const identity = formatLoginIdentity(result.identity);
		if (identity !== undefined) lines.push(`  identity: ${identity}`);
		lines.push(`  models: ${models} available`);
		report(ctx, lines.join("\n"));
	};

	// -----------------------------------------------------------------------
	// bridge / remove / status
	// -----------------------------------------------------------------------

	const handleBridgeCommand = async (
		action: string,
		remoteId: string | undefined,
		ctx: ExtensionCommandContext,
	): Promise<void> => {
		await runtime.ensureLoaded();
		let lines: string[];
		switch (action) {
			case "status":
				lines = runtime.bridgeStatus(remoteId);
				break;
			case "pause":
			case "stop":
			case "disconnect":
				lines = runtime.pauseBridge(remoteId);
				break;
			case "resume":
			case "start":
			case "connect":
				lines = runtime.resumeBridge(remoteId);
				break;
			default:
				report(ctx, "Usage: /remote-models bridge [status|pause|resume] [remote]", "warning");
				return;
		}
		report(ctx, `remote-models bridge\n${lines.map(line => `  ${line}`).join("\n")}`);
	};

	const handleRemove = async (remoteId: string | undefined, ctx: ExtensionCommandContext): Promise<void> => {
		if (remoteId === undefined) {
			report(ctx, "Usage: /remote-models remove <remote>", "warning");
			return;
		}
		await runtime.ensureLoaded();
		const result = await runtime.remove(remoteId);
		if (result.ok) {
			await refreshOmpModelCatalog(ctx);
			report(ctx, `remote-models: removed "${remoteId}" and unregistered its providers`);
			return;
		}
		report(ctx, `remote-models remove: ${result.error}`, "warning");
	};

	/**
	 * Slash-command argument completion. Without this hook OMP falls back to
	 * filesystem completion after the command word, which is why `/remote-models c`
	 * showed unrelated file names instead of subcommands.
	 */
	/**
	 * SSH host aliases from ~/.ssh/config. The completion hook is synchronous,
	 * so this is a small cached reader; OMP's native ssh-config capability uses
	 * the same file but exposes an async loader.
	 */
	let sshHostCache: { mtimeMs: number; hosts: Array<{ value: string; label: string; description: string }> } | undefined;
	const sshHostCompletions = (prefix: string) => {
		const configPath = path.join(homedir(), ".ssh", "config");
		try {
			const mtimeMs = statSync(configPath).mtimeMs;
			if (sshHostCache?.mtimeMs !== mtimeMs) {
				const hosts: Array<{ value: string; label: string; description: string }> = [];
				let blockHosts: string[] = [];
				let hostName: string | undefined;
				let user: string | undefined;
				let port: string | undefined;
				const flush = (): void => {
					for (const name of blockHosts) {
						const target = [user, hostName].filter(Boolean).join("@");
						hosts.push({
							value: name,
							label: name,
							description: target.length > 0 ? `${target}${port === undefined ? "" : `:${port}`}` : "SSH config host",
						});
					}
					blockHosts = [];
					hostName = undefined;
					user = undefined;
					port = undefined;
				};
				for (const line of readFileSync(configPath, "utf8").split(/\r?\n/)) {
					const match = /^\s*([A-Za-z]+)\s*=?\s*(.*)$/.exec(line);
					if (!match) continue;
					const key = match[1]!.toLowerCase();
					const value = match[2]!.trim();
					if (key === "host") {
						flush();
						blockHosts = value.split(/\s+/).filter(name => name.length > 0 && !name.startsWith("!") && !/[*?[]/.test(name));
					} else if (blockHosts.length > 0 && key === "hostname") hostName = value;
					else if (blockHosts.length > 0 && key === "user") user = value;
					else if (blockHosts.length > 0 && key === "port") port = value;
				}
				flush();
				const seen = new Set<string>();
				sshHostCache = { mtimeMs, hosts: hosts.filter(host => (seen.has(host.value) ? false : (seen.add(host.value), true))) };
			}
		} catch {
			return [];
		}
		const head = prefix.toLowerCase();
		return (sshHostCache?.hosts ?? []).filter(host => host.value.toLowerCase().startsWith(head));
	};

	const remoteModelsCompletions = (prefix: string) => {
		const tokens = prefix.trim().split(/\s+/).filter(Boolean);
		const first = (tokens[0] ?? "").toLowerCase();
		const endsWithSpace = /\s$/.test(prefix);
		const subcommands = [
			{ value: "status ", label: "status", description: "Show remote connection, models, bridge and warnings" },
			{ value: "discovery ", label: "discovery", description: "Force a model catalog refresh" },
			{ value: "connect ", label: "connect", description: "Attach or install a relay: ssh-alias, user@host, or https://host" },
			{ value: "login ", label: "login", description: "Run auth-broker login on the selected relay" },
			{ value: "remove ", label: "remove", description: "Remove a locally configured remote" },
			{ value: "bridge ", label: "bridge", description: "Inspect or pause/resume the tool bridge" },
		];
		// The TUI applies an argument completion by replacing the whole argument
		// prefix, not just the token under the cursor. Values must therefore
		// include the subcommand (`connect host-uk `), otherwise accepting a host
		// turns `/remote-models connect ` into `/remote-models host-uk`.
		if (tokens.length <= 1 && !endsWithSpace) {
			return subcommands.filter(item => item.label.startsWith(first));
		}
		if (first === "connect" && !tokens.slice(1).some(token => token.startsWith("--"))) {
			const targetPrefix = tokens.length === 1 ? "" : (tokens[1] ?? "");
			if (tokens.length > 2 || (tokens.length === 2 && endsWithSpace)) return null;
			return sshHostCompletions(targetPrefix).map(host => ({
				value: `connect ${host.value} `,
				label: host.label,
				description: host.description,
			}));
		}
		if (first === "bridge" && tokens.length <= 2) {
			const head = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			return [
				{ value: "bridge status ", label: "status", description: "Bridge state, policy and pause status" },
				{ value: "bridge pause ", label: "pause", description: "Stop bridge execution until resumed" },
				{ value: "bridge resume ", label: "resume", description: "Resume a paused bridge" },
			].filter(item => item.label.startsWith(head));
		}
		if ((first === "status" || first === "discovery" || first === "remove") && tokens.length <= 2) {
			const head = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			try {
				return runtime
					.statusView()
					.remotes.filter(remote => remote.id.toLowerCase().startsWith(head))
					.map(remote => ({ value: `${first} ${remote.id} `, label: remote.id, description: remote.provider }));
			} catch {
				return [];
			}
		}
		if (first === "login" && tokens.length <= 3) {
			// login [remote] [provider]. The credential target is an auth-broker
			// provider, not a model id. With a single relay the handler also
			// accepts the provider-first form, so surface providers directly at
			// the first argument too.
			let remotes: Array<{ id: string; provider: string }> = [];
			try {
				remotes = runtime.statusView().remotes.map(remote => ({ id: remote.id, provider: remote.provider }));
			} catch {
				remotes = [];
			}
			const providers = (() => {
				try {
					return getOAuthProviders()
						.filter(provider => provider.available)
						.map(provider => ({ id: provider.id, name: provider.name }));
				} catch {
					return [];
				}
			})();
			const providerItems = (head: string, remoteId?: string) =>
				providers
					.filter(provider => provider.id.toLowerCase().startsWith(head) || provider.name.toLowerCase().startsWith(head))
					.map(provider => ({
						value: remoteId === undefined ? `login ${provider.id} ` : `login ${remoteId} ${provider.id} `,
						label: provider.id,
						description: provider.name,
					}));
			const remoteHead = endsWithSpace ? "" : (tokens[1] ?? "").toLowerCase();
			if (tokens.length === 1) {
				const remoteItems = remotes
					.filter(remote => remote.id.toLowerCase().startsWith(remoteHead))
					.map(remote => ({ value: `login ${remote.id} `, label: remote.id, description: `relay (provider ${remote.provider})` }));
				// Provider-first is unambiguous only with one relay.
				if (remotes.length !== 1) return remoteItems;
				const remote = remotes[0]!;
				return [
					...remoteItems,
					...providerItems(remoteHead).map(item => ({
						...item,
						description: `${item.description} via ${remote.id}`,
					})),
				];
			}
			if (tokens.length === 2 && !endsWithSpace) {
				const remoteItems = remotes
					.filter(remote => remote.id.toLowerCase().startsWith(remoteHead))
					.map(remote => ({ value: `login ${remote.id} `, label: remote.id, description: `relay (provider ${remote.provider})` }));
				if (remotes.length !== 1) return remoteItems;
				const remote = remotes[0]!;
				return [
					...remoteItems,
					...providerItems(remoteHead).map(item => ({
						...item,
						description: `${item.description} via ${remote.id}`,
					})),
				];
			}
			const remoteId = tokens[1];
			if (remoteId === undefined) return null;
			const providerHead = tokens.length === 3 && !endsWithSpace ? (tokens[2] ?? "").toLowerCase() : "";
			return providerItems(providerHead, remoteId);
		}
		return null;
	};

	pi.registerCommand("remote-models", {
		description:
			"remote-models gateway: connect, login, multi-remote status, discovery, remove, tool bridge pause/resume",
		getArgumentCompletions: remoteModelsCompletions,
		handler: async (args, ctx) => {
			const parts = args.trim().split(/\s+/).filter(Boolean);
			const sub = parts[0]?.toLowerCase() || "status";
			try {
				switch (sub) {
					case "status":
						await reportStatus(ctx, parts[1], false);
						return;
					case "discovery":
						await reportStatus(ctx, parts[1], true);
						return;
					case "connect":
						await handleConnect(parts.slice(1), ctx);
						return;
					case "login":
						await handleLogin(parts.slice(1), ctx);
						return;
					case "remove":
						await handleRemove(parts[1], ctx);
						return;
					case "bridge":
						await handleBridgeCommand(parts[1]?.toLowerCase() || "status", parts[2], ctx);
						return;
					default:
						report(ctx, USAGE, "warning");
						return;
				}
			} catch (error) {
				// A failed command must never take the session down.
				clearProgress(ctx);
				const message = errorMessage(error);
				pi.logger.error(`[remote-models] ${sub} failed: ${message}`);
				report(ctx, `remote-models ${sub}: FAILED\n  ${message}`, "error");
			}
		},
	});

	pi.on("session_start", async () => {
		// First session starts the watcher and the default-on bridges; later
		// sessions join the same process-level runtime.
		await runtime.sessionStart();
	});

	pi.on("session_shutdown", async () => {
		binding.dispose();
		await runtime.sessionShutdown();
	});

	if (process.env.OMP_REMOTE_STATUS === "1" && runtime.claimStartupReport()) {
		// Explicit opt-in so a normal session never pays for a startup probe;
		// subagent sessions reuse the process-wide result instead of re-probing.
		try {
			const result = formatStartupStatus(runtime.statusView());
			const text = result.lines.join("\n");
			process.stderr.write(`${text}\n`);
			pi.logger.info(`[remote-models] startup status ${result.ok ? "ok" : "degraded"}\n${text}`);
		} catch (error) {
			const message = errorMessage(error);
			process.stderr.write(`remote-models status: FAILED\n  ${message}\n`);
			pi.logger.error(`[remote-models] startup status failed: ${message}`);
		}
	}
}
