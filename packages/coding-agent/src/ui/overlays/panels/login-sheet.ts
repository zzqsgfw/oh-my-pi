/**
 * The sign-in sheet shared by local `/login` and `ExtensionUIContext.oauthLogin`: mounts the
 * {@link LoginDialogState}/{@link LoginDialog} view in the composer's place and hands a flow the
 * presentation it drives (sign-in URL, progress, questions, a pasted manual code). Esc cancels
 * through the state's own abort signal, so the flow's pending prompt rejects and its caller can
 * settle; whoever opened the sheet closes it when the flow ends.
 */
import type { OAuthAuthInfo, OAuthPrompt } from "@oh-my-pi/pi-ai/oauth/types";
import type { JSXNode } from "@oh-my-pi/pi-tui";
import type { ExtensionOAuthLoginPresentation } from "../../../extensibility/extensions/types";
import { openPath } from "../../../utils/open";
import { formatKeyHint } from "../../keys/hints";
import { LoginDialog, LoginDialogState } from "./login-dialog";

/** A mounted sheet; `OverlayHandle` satisfies it. */
export interface LoginSheetHandle {
	close(): void;
}

export interface OpenLoginSheetOptions {
	/** Provider id the flow signs in to. */
	providerId: string;
	/** Name for a provider the OAuth catalog does not know (a remote provider). */
	providerName?: string;
	/**
	 * Open sign-in URLs in this machine's browser (default true). Remote logins pass false: their
	 * browser runs where the flow's callback lands.
	 */
	openBrowser?: boolean;
	/** Opens a URL on this machine; defaults to {@link openPath}. */
	openUrl?: (url: string) => void;
	/** Also expose `presentation.manualCode` (paste-code providers and remote flows). */
	manualCode?: boolean;
	/** Status to show when the user cancels (the sheet has already closed by then). */
	onCancel?: (message: string) => void;
}

/** A mounted sign-in sheet and the flow-facing view of it. */
export interface LoginSheet {
	/** The sheet's own state (its abort signal, prompts and cancel). */
	readonly state: LoginDialogState;
	readonly signal: AbortSignal;
	readonly presentation: ExtensionOAuthLoginPresentation;
	/** Close the sheet (idempotent). */
	close(): void;
}

/** The manual-code prompt, shared by every caller so remote and local logins read alike. */
function manualCodePrompt(): string {
	return `If sign-in didn’t finish, paste the address from your browser (or the code it shows), then press ${formatKeyHint("enter")}:`;
}

/**
 * Mount the sign-in sheet through `showDialog` (the composer's editor area) and return what the
 * flow drives. The `onCancel` status fires on Esc; the caller closes the sheet when its flow ends.
 */
export function openLoginSheet(
	showDialog: (view: () => JSXNode) => LoginSheetHandle,
	options: OpenLoginSheetOptions,
): LoginSheet {
	const openUrl = options.openBrowser === false ? () => {} : (options.openUrl ?? openPath);
	// Held before the dialog mounts: its Esc can fire while `showDialog` is still returning.
	const mounted: { handle?: LoginSheetHandle } = {};
	const state = new LoginDialogState(
		options.providerId,
		(_success, message) => {
			mounted.handle?.close();
			if (message) options.onCancel?.(message);
		},
		openUrl,
		options.providerName,
		// `openBrowser: false` means the browser runs elsewhere (a remote login): no local
		// open affordance at all, not merely no automatic launch.
		options.openBrowser !== false,
	);
	const presentation: ExtensionOAuthLoginPresentation = {
		auth: (info: OAuthAuthInfo) => state.showAuth(info.url, info.instructions, info.launchUrl),
		progress: (message: string) => state.showProgress(message),
		prompt: (prompt: OAuthPrompt) => state.showPrompt(prompt),
		...(options.manualCode
			? { manualCode: (signal?: AbortSignal) => state.showManualInput(manualCodePrompt(), signal) }
			: {}),
	};
	mounted.handle = showDialog(() => LoginDialog({ state }));
	return {
		state,
		signal: state.signal,
		presentation,
		close: () => mounted.handle?.close(),
	};
}
