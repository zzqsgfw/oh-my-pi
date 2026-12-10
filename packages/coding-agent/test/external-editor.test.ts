import { expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { PtySession } from "@oh-my-pi/pi-natives";
import { openInEditor } from "../src/utils/external-editor";
import { EditorInputFilter, EditorOutputFilter } from "../src/utils/external-editor-pty";

test.skipIf(process.platform === "win32")("external editor content is not rewritten", async () => {
	const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-editor-test-"));
	const capture = path.join(root, "capture.md");
	const editedPath = path.join(root, "edited-path");
	const fakeEditor = path.join(root, "fake-editor.sh");
	await Bun.write(fakeEditor, `#!/bin/sh\ncp "$1" "${capture}"\nprintf '%s' "$1" > "${editedPath}"\n`);
	await fs.chmod(fakeEditor, 0o755);
	// Reply-looking prose is ordinary user content, not terminal noise.
	const content = "say /2a2a\n>65;6800;1c\nrgb:ffff/ffff/ffff\n";
	try {
		const result = await openInEditor(fakeEditor, content, {
			extension: ".md",
			trimTrailingNewline: false,
		});
		expect(await Bun.file(capture).text()).toBe(content);
		expect(result).toBe(content);
		// The caller gets the temp file back deleted, even after the proxy ran.
		expect(await Bun.file(await Bun.file(editedPath).text()).exists()).toBe(false);
	} finally {
		await fs.rm(root, { recursive: true, force: true });
	}
});

test.skipIf(process.platform === "win32")("external editor emits no full-screen or scrollback clear", async () => {
	const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-editor-clear-"));
	const capture = path.join(root, "capture.md");
	const fakeEditor = path.join(root, "fake-editor.sh");
	await Bun.write(fakeEditor, `#!/bin/sh\ncp "$1" "${capture}"\n`);
	await fs.chmod(fakeEditor, 0o755);
	const content = "say /2a2a\n";
	const fixture = path.join(import.meta.dir, "fixtures", "editor-pty-child.ts");

	const session = new PtySession();
	let output = "";
	const run = session.startArgv(
		{
			application: process.execPath,
			args: [fixture],
			cols: 100,
			rows: 30,
			env: {
				OMP_EDITOR_PTY_EDITOR: fakeEditor,
				OMP_EDITOR_PTY_CONTENT: content,
			},
		},
		(_error, chunk) => {
			if (chunk) output += chunk;
		},
	);
	try {
		const result = await Promise.race([
			run,
			Bun.sleep(20_000).then(() => {
				session.kill();
				throw new Error("editor content fixture timed out");
			}),
		]);
		expect(result.exitCode).toBe(0);
		expect(await Bun.file(capture).text()).toBe(content);
		expect(output).toContain(`EDITOR-RESULT:${JSON.stringify(content)}`);
		expect(output).toContain("RAW-AFTER:false");
		// The editor handoff must not erase the pane or its scrollback.
		expect(output).not.toContain("\x1b[3J");
		expect(output).not.toContain("\x1b[2J");
	} finally {
		await fs.rm(root, { recursive: true, force: true });
	}
});

test("editor input filter consumes terminal replies and keeps user text", () => {
	const filter = new EditorInputFilter();
	const replies =
		"\x1b]11;rgb:3838/0c0c/2a2a\x07" + // OSC background reply
		"\x1b]10;rgb:ffff/ffff/ffff\x1b\\" + // OSC foreground reply with ST
		"\x1b[>65;6800;1c" + // secondary DA
		"\x1b[?62;22c" + // primary DA
		"\x1b[6n" + // DSR cursor position request reply pair
		"\x1b[1;1R" + // CPR
		"\x1b[?2026;1$y" + // DECRPM mode report
		"\x1b[?1u"; // Kitty keyboard flag report
	expect(filter.feed(`${replies}hello\n`)).toBe("hello\n");
	expect(filter.hasPending).toBe(false);
});

test("editor input filter keeps a split color reply and its BEL out", () => {
	const filter = new EditorInputFilter();
	// The VTE reply can straddle pane reads; its `/2a2a` tail and BEL must not
	// surface as editor input.
	expect(filter.feed("\x1b]11;rgb:3838/0c0c")).toBe("");
	expect(filter.feed("/2a2a")).toBe("");
	expect(filter.feed("\x07")).toBe("");
	expect(filter.feed("hello")).toBe("hello");
});

test("editor input filter never rewrites plain typed text", () => {
	const filter = new EditorInputFilter();
	// Reply-looking literals are ordinary editor input unless they arrive as
	// an actual ESC-prefixed (or in-flight) terminal sequence.
	expect(filter.feed("/2a2a")).toBe("/2a2a");
	expect(filter.feed(">65;6800;1c")).toBe(">65;6800;1c");
	expect(filter.feed("rgb:ffff/ffff/ffff")).toBe("rgb:ffff/ffff/ffff");
	// A real BEL keypress (Ctrl+G) is user input, not a reply terminator.
	expect(filter.feed("\x07")).toBe("\x07");
});

test("editor input filter forwards key escapes, paste and mouse input", () => {
	const filter = new EditorInputFilter();
	const keys = "\x1b[A\x1bOP\x1b[200~pasted text\x1b[201~\x1b[<0;10;5M";
	expect(filter.feed(keys)).toBe(keys);
});

test("editor output filter keeps terminal probes away from the pane", () => {
	const filter = new EditorOutputFilter();
	const output =
		"before" +
		"\x1b]11;?\x07" + // OSC background query
		"\x1b[6n" + // cursor position query
		"\x1b[c" + // primary DA query
		"\x1b[>0q" + // XTVERSION query
		"\x1b[?2026$p" + // DECRQM query
		"\x1b[?u" + // Kitty keyboard query
		"\x1b[31mred\x1b[0m" + // styling must survive
		"after";
	expect(filter.feed(output)).toBe("before\x1b[31mred\x1b[0mafter");
	// A reply-shaped sequence is ordinary output here, not a query to suppress.
	expect(filter.feed("\x1b[1;1R")).toBe("\x1b[1;1R");
});

test("editor input filter releases a lone ESC as user input", () => {
	const filter = new EditorInputFilter();
	expect(filter.feed("\x1b")).toBe("");
	expect(filter.hasPending).toBe(true);
	expect(filter.flush()).toBe("\x1b");
	expect(filter.hasPending).toBe(false);
});

test.skipIf(process.platform === "win32")(
	"external editor runs on an isolated tty and only sees user input",
	async () => {
		const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-editor-pty-"));
		const capture = path.join(root, "capture");
		const editorTty = path.join(root, "editor-tty");
		const editorSize = path.join(root, "editor-size");
		const editorReply = path.join(root, "editor-reply");
		const fakeEditor = path.join(root, "fake-editor.sh");
		// Typed text that looks exactly like the leaked reply pieces must reach
		// the editor verbatim; only the ESC-prefixed reply around it is consumed.
		const expected = "say /2a2a >65;6800;1c ok";
		await Bun.write(
			fakeEditor,
			`#!/bin/sh
if [ ! -t 0 ]; then printf 'NOTTY' >"${capture}"; exit 66; fi
tty >"${editorTty}"
stty raw -echo || { printf 'NOSTTY' >"${capture}"; exit 67; }
printf 'EDITOR-READY\\n'
# The editor's own terminal probe must be answered by the proxy, not lost to
# OMP's pane: the reply is the 6-byte cursor position report.
printf '\\033[6n'
dd bs=1 count=6 of="${editorReply}" 2>/dev/null
dd bs=1 count=${expected.length} of="${capture}" 2>/dev/null
stty size >"${editorSize}"
printf 'EDITOR-DONE\\n'
exit 7
`,
		);
		await fs.chmod(fakeEditor, 0o755);
		const target = path.join(root, "target.md");
		await Bun.write(target, "original\n");
		const fixture = path.join(import.meta.dir, "fixtures", "editor-pty-child.ts");

		const session = new PtySession();
		let output = "";
		let fed = false;
		let feedTimer: ReturnType<typeof setTimeout> | undefined;
		const run = session.startArgv(
			{
				application: process.execPath,
				args: [fixture],
				cols: 100,
				rows: 30,
				env: {
					OMP_EDITOR_PTY_EDITOR: fakeEditor,
					OMP_EDITOR_PTY_TARGET: target,
				},
			},
			(_error, chunk) => {
				if (!chunk) return;
				output += chunk;
				if (fed || !output.includes("EDITOR-READY")) return;
				fed = true;
				// Exercise SIGWINCH plumbing: the editor must be resized before it
				// reports `stty size`.
				session.resize(120, 40);
				feedTimer = setTimeout(() => {
					// A real pane still delivers replies to OMP's pre-handoff probes.
					session.write("\x1b]11;rgb:3838/0c0c");
					session.write("/2a2a\x07\x1b[>65;6800;1c\x1b[?1;2c\x1b[6n\x1b[1;1R\x1b[?2026;1$y");
					session.write(expected);
				}, 100);
			},
		);
		try {
			const result = await Promise.race([
				run,
				Bun.sleep(20_000).then(() => {
					session.kill();
					throw new Error("editor pty fixture timed out");
				}),
			]);
			expect(result.exitCode).toBe(7);
			expect(await Bun.file(capture).text()).toBe(expected);
			expect((await Bun.file(editorTty).text()).trim()).toStartWith("/dev/pts/");
			expect((await Bun.file(editorSize).text()).trim()).toBe("40 120");
			expect(await Bun.file(editorReply).text()).toBe("\x1b[1;1R");
			expect(output).toContain("EDITOR-READY");
			expect(output).toContain("EDITOR-DONE");
			expect(output).toContain("EDITOR-EXIT:7");
			expect(output).toContain("RAW-AFTER:false");
			// The pane carries neither the reply's color payload nor its BEL.
			expect(output).not.toContain("rgb:");
			expect(output).not.toContain("\x07");
			// The editor's probe is answered by the proxy, not forwarded to a VTE.
			expect(output).not.toContain("\x1b[6n");
		} finally {
			if (feedTimer !== undefined) clearTimeout(feedTimer);
			await fs.rm(root, { recursive: true, force: true });
		}
	},
);
