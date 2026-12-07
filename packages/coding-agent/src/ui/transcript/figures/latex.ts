/**
 * Real TeX rendering for `latex` fences.
 *
 * The TUI's Unicode typesetter is only a fallback. When the host has TeX Live
 * (`latex` and `dvisvgm`), a display-math fence is compiled to a standalone
 * SVG and then drawn by the existing figure pipeline — the same path SVG
 * fences use. The SVG source stays in the figure, never in the transcript.
 *
 * Failures (no TeX, unsupported macro, timeout) return undefined; the caller
 * leaves the fence to the Unicode renderer.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const MAX_SOURCE_BYTES = 16 * 1024;
const MAX_CACHE = 64;
const cache = new Map<string, string | undefined>();
let available: boolean | undefined;

function hasTex(): boolean {
	if (available !== undefined) return available;
	const probe = (command: string): boolean => {
		const result = spawnSync(command, ["--version"], { stdio: "ignore", timeout: 3000 });
		return result.status === 0;
	};
	available = probe("latex") && probe("dvisvgm");
	return available;
}

/** A fence is display math: strip its own `\[…\]` or `$$…$$` wrapper. */
function displayBody(source: string): string {
	const trimmed = source.trim();
	const wrapped = /^\\\[([\s\S]*?)\\\]$/.exec(trimmed) ?? /^\$\$([\s\S]*?)\$\$$/.exec(trimmed);
	return (wrapped?.[1] ?? trimmed).trim();
}

/** Compile display math to an SVG at 4x, or undefined when TeX cannot draw it. */
export function latexToSvg(source: string): string | undefined {
	const body = displayBody(source);
	if (!body || body.length > MAX_SOURCE_BYTES) return undefined;
	if (cache.has(body)) return cache.get(body);
	if (!hasTex()) {
		cache.set(body, undefined);
		return undefined;
	}
	let work: string | undefined;
	try {
		work = mkdtempSync(join(tmpdir(), "omp-latex-"));
		writeFileSync(
			join(work, "formula.tex"),
			[
				"\\documentclass[border=4pt]{standalone}",
				"\\usepackage{amsmath,amssymb}",
				"\\begin{document}",
				"$\\displaystyle",
				body,
				"$",
				"\\end{document}",
				"",
			].join("\n"),
		);
		const tex = spawnSync("latex", ["-interaction=nonstopmode", "-halt-on-error", "formula.tex"], {
			cwd: work,
			stdio: "ignore",
			timeout: 15000,
		});
		if (tex.status !== 0) {
			cache.set(body, undefined);
			return undefined;
		}
		const svgRun = spawnSync(
			"dvisvgm",
			["--no-fonts", "--exact-bbox", "-c", "4", "formula.dvi", "-o", "formula.svg"],
			{ cwd: work, stdio: "ignore", timeout: 15000 },
		);
		if (svgRun.status !== 0) {
			cache.set(body, undefined);
			return undefined;
		}
		const raw = readFileSync(join(work, "formula.svg"), "utf8");
		const at = raw.indexOf("<svg");
		if (at < 0) {
			cache.set(body, undefined);
			return undefined;
		}
		let svg = raw.slice(at);
		// dvisvgm paints black by default. currentColor lets the figure palette
		// resolve the theme's foreground; the glyphs inherit it from the root.
		if (!/\sfill\s*=/.test(svg.slice(0, svg.indexOf(">") + 1))) {
			svg = svg.replace("<svg", '<svg fill="currentColor"');
		}
		if (cache.size >= MAX_CACHE) {
			const oldest = cache.keys().next().value;
			if (oldest !== undefined) cache.delete(oldest);
		}
		cache.set(body, svg);
		return svg;
	} catch {
		cache.set(body, undefined);
		return undefined;
	} finally {
		if (work) {
			try {
				rmSync(work, { recursive: true, force: true });
			} catch {
				// A leaked temp dir is better than failing the render.
			}
		}
	}
}
