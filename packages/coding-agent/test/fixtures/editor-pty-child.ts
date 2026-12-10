/**
 * Runs the external editor path with the harness PTY as stdin/stdout. The
 * harness feeds terminal replies plus user text; the fake editor records what
 * actually reached its own PTY, and this process reports the exit code and
 * whether the pane's input mode was restored.
 */
import { openEditorOnPath, openInEditor } from "../../src/utils/external-editor";

const editor = process.env.OMP_EDITOR_PTY_EDITOR;
if (!editor) throw new Error("editor-pty fixture needs OMP_EDITOR_PTY_EDITOR");

const content = process.env.OMP_EDITOR_PTY_CONTENT;
if (content !== undefined) {
	const result = await openInEditor(editor, content, { trimTrailingNewline: false });
	await Bun.write(Bun.stdout, `EDITOR-RESULT:${JSON.stringify(result)}\nRAW-AFTER:${process.stdin.isRaw === true}\n`);
	process.exit(0);
}

const target = process.env.OMP_EDITOR_PTY_TARGET;
if (!target) throw new Error("editor-pty fixture needs OMP_EDITOR_PTY_TARGET");
const code = await openEditorOnPath(editor, target);
await Bun.write(Bun.stdout, `EDITOR-EXIT:${code}\nRAW-AFTER:${process.stdin.isRaw === true}\n`);
process.exit(code);
