/** @jsxImportSource @oh-my-pi/pi-tui */
/**
 * A reply's Markdown with its figures: ```` ```svg ```` fences drawn as
 * rasters, chartable tables followed by their chart, and HTML `<img>` /
 * `<iframe>` blocks as embeds; the prose between them stays Markdown.
 *
 * While the reply streams it is one streaming `md` node (figures appear once
 * it settles). With images off, SVG fences and tables stay code and tables;
 * embeds still show as notes. A settled reply also lifts a finished SVG
 * document written as a raw `<svg>` block or inside an `xml` / `html` fence.
 * Where a terminal cannot place an image, the raster draws as colored
 * half-blocks; the source is the last resort (see the terminal look).
 *
 * Terminal look: `src/ui/styles/figures/figure.ts` (`omp.figures`).
 */
import { computed, effect, For, type JSXNode, type Reactive, read, Show, untrack } from "@oh-my-pi/pi-tui";
import { readFileSync } from "node:fs";
import type { TspImageProps } from "@oh-my-pi/pi-wire";
import { registerBlob } from "@oh-my-pi/pi-tui/native/blobs";
import { lexMarkdown, linkDefinitions, type Tokens } from "@oh-my-pi/pi-tui/text/markdown/lexer";
import { type EmbedHost, EmbedFigure, parseEmbed } from "./embed";
import { latexToSvg } from "./latex";
import { svgDocument } from "./svg";
import { fenced, type FigureOptions, RasterImage, SvgRaster } from "./svg-figure";
import type { FigureTerm } from "./svg-figure";
import { TableChart, tableChartSvg } from "./table-chart";

/** One run of a reply: prose, an SVG fence, a table's chart, or an embed. */
type Segment =
	| { readonly kind: "md"; readonly text: string }
	| { readonly kind: "svg"; readonly source: string }
	| { readonly kind: "math"; readonly source: string; readonly code: string }
	| { readonly kind: "figimage"; readonly blob: string; readonly w: number; readonly h: number; readonly code: string }
	| { readonly kind: "chart"; readonly table: string }
	| { readonly kind: "embed"; readonly html: string };

export interface FigureMarkdownOptions extends FigureOptions {
	/** Chart tables. */
	readonly charts: boolean;
	/** Draw figures and load embeds (the images setting). */
	readonly showImages: boolean;
	/** Lift SVG fences and HTML embeds independently; both default on for standalone figure Markdown. */
	readonly renderSvg?: boolean;
	readonly renderEmbeds?: boolean;
	readonly host?: EmbedHost;
}

const SVG_FENCE =
	/^ {0,3}(?:`{3,}|~{3,})[ \t]*(?:svg|svg\+xml|xml|html|xhtml)[ \t]*$|^ {0,3}(?:`{3,}|~{3,})[ \t]*\r?\n[ \t]*<svg[\s>/]/im;
const BARE_SVG = /^[ \t]*<svg[\s>/]/im;
const EMBED_LINE = /^ {0,3}<(?:img|iframe)\b/im;
const SVG_LANG = new Set(["svg", "svg+xml"]);
const SVG_DOC_LANG = new Set(["", "xml", "html", "xhtml"]);
const LATEX_LANG = new Set(["latex", "tex", "math"]);
const LATEX_FENCE = /^ {0,3}(?:`{3,}|~{3,})[ \t]*(?:latex|tex|math)[ \t]*(?:\r?\n|$)/im;
export const MATH_FIGURE_MAX: TspImageProps["max"] = { w: "100ch", h: "12lines" };
export const IMAGE_FIGURE_MAX: TspImageProps["max"] = { w: "100ch", h: "12lines" };
const LOCAL_IMAGE =
	/!\[[^\]]*\]\(\s*(?:file:\/\/)?\/[^\s)"]+\.(?:png|jpe?g|webp)|\bsrc=["'](?:file:\/\/)?\/[^\s"']+\.(?:png|jpe?g|webp)|^[ \t]*(?:file:\/\/)?\/[^\s]+\.(?:png|jpe?g|webp)[ \t]*$/im;

/** Cheap check before lexing a reply; false positives stay Markdown. */
export function mightHaveFigures(text: string, svg: boolean, embeds: boolean): boolean {
	return (
		(svg && (SVG_FENCE.test(text) || BARE_SVG.test(text) || LATEX_FENCE.test(text) || LOCAL_IMAGE.test(text))) ||
		(embeds && EMBED_LINE.test(text))
	);
}

/** The SVG inside a closed fence, when the fence is an SVG or its body is a finished SVG document. */
function svgFenceSource(token: Tokens.Code): string | null {
	if (!closedFence(token.raw)) return null;
	const lang = token.lang?.trim().toLowerCase() ?? "";
	if (SVG_LANG.has(lang)) return token.text;
	if (SVG_DOC_LANG.has(lang)) return svgDocument(token.text);
	return null;
}

/**
 * A streaming reply without the embed tag still being written on its last line: Tern shows the
 * embed once the tag closes, not its source letter by letter.
 */
export function holdPartialEmbed(text: string): string {
	const start = text.lastIndexOf("\n") + 1;
	const line = text.slice(start);
	return EMBED_LINE.test(line) && !parseEmbed(line.trim()) ? text.slice(0, start) : text;
}

function closedFence(raw: string): boolean {
	const opener = /^ {0,3}(`{3,}|~{3,})/.exec(raw)?.[1];
	const closer = /\n {0,3}(`{3,}|~{3,})[ \t]*\n?$/.exec(raw)?.[1];
	return !!opener && !!closer && closer[0] === opener[0] && closer.length >= opener.length;
}

/** A standalone local image paragraph: Markdown image, bare path, or `<img src>`. */
function localImagePath(token: { type: string; raw: string; tokens?: readonly unknown[] }): string | null {
	if (token.type !== "paragraph" && token.type !== "html") return null;
	const raw = token.raw.trim();
	const first = token.tokens?.[0] as { type?: unknown; href?: unknown } | undefined;
	let source: string | undefined;
	if (
		token.type === "paragraph" &&
		token.tokens?.length === 1 &&
		first?.type === "image" &&
		typeof first.href === "string"
	) {
		source = first.href;
	} else {
		const img = /^<img\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>$/i.exec(raw);
		if (img) source = img[1];
		else if (token.type === "paragraph")
			source = /^(?:file:\/\/)?(\/[^\s]+\.(?:png|jpe?g|webp))$/i.exec(raw)?.[1] ?? undefined;
	}
	if (!source) return null;
	const path = source.startsWith("file://") ? source.slice("file://".length) : source;
	if (!path.startsWith("/") || !/\.(?:png|jpe?g|webp)$/i.test(path)) return null;
	try {
		return decodeURIComponent(path);
	} catch {
		return path;
	}
}

/** A local PNG as an image segment; only PNG is decoded for dimensions. */
function loadLocalImage(path: string, code: string): Segment | null {
	try {
		const bytes = readFileSync(path);
		if (bytes.length < 24 || bytes.length > 32 * 1024 * 1024) return null;
		const png = [137, 80, 78, 71, 13, 10, 26, 10];
		if (png.some((byte, index) => bytes[index] !== byte)) return null;
		const w = bytes.readUInt32BE(16);
		const h = bytes.readUInt32BE(20);
		if (w < 1 || h < 1) return null;
		const blob = registerBlob(new Uint8Array(bytes), "image/png");
		return { kind: "figimage", blob, w, h, code };
	} catch {
		return null;
	}
}

/** `text` split into its runs. */
export function figureSegments(
	text: string,
	options: Pick<FigureMarkdownOptions, "charts" | "showImages" | "renderSvg" | "renderEmbeds">,
): Segment[] {
	const segments: Segment[] = [];
	let prose = "";
	const flush = (): void => {
		const trimmed = prose.replace(/^\n+/, "").trimEnd();
		if (trimmed) segments.push({ kind: "md", text: trimmed });
		prose = "";
	};
	const addEmbed = (html: string): boolean => {
		if (!EMBED_LINE.test(html) || !parseEmbed(html)) return false;
		flush();
		segments.push({ kind: "embed", html: html.trim() });
		return true;
	};
	const tokens = lexMarkdown(text);
	// Reference links can use definitions on either side of a figure.
	const definitions = linkDefinitions(tokens);
	for (const token of tokens) {
		if (options.showImages && options.renderSvg !== false) {
			const mathToken = token as unknown as { type: string; text?: string; display?: boolean };
			if (mathToken.type === "math" && mathToken.display === true && typeof mathToken.text === "string") {
				const svg = latexToSvg(mathToken.text);
				if (svg) {
					flush();
					segments.push({ kind: "math", source: svg, code: fenced("latex", mathToken.text) });
					continue;
				}
			}
			if (token.type === "code") {
				const source = svgFenceSource(token as Tokens.Code);
				if (source) {
					flush();
					segments.push({ kind: "svg", source });
					continue;
				}
				const lang = token.lang?.trim().toLowerCase() ?? "";
				if (LATEX_LANG.has(lang) && closedFence(token.raw)) {
					const svg = latexToSvg(token.text);
					if (svg) {
						flush();
						segments.push({ kind: "math", source: svg, code: fenced("latex", token.text) });
						continue;
					}
				}
			}
			if (token.type === "html" || token.type === "paragraph") {
				const source = svgDocument(token.raw);
				if (source) {
					flush();
					segments.push({ kind: "svg", source });
					continue;
				}
			}
		}
		if (options.showImages) {
			const path = localImagePath(token);
			if (path) {
				const image = loadLocalImage(path, token.raw.trim());
				if (image) {
					flush();
					segments.push(image);
					continue;
				}
			}
		}
		if (options.renderEmbeds !== false) {
			if (token.type === "html" && addEmbed(token.raw)) continue;
			if (token.type === "paragraph" && token.tokens && EMBED_LINE.test(token.raw)) {
				// Lift only a standalone HTML tag, not an example inside an inline code span.
				let start = 0;
				let at = 0;
				for (const inline of token.tokens) {
					const end = at + inline.raw.length;
					if (
						inline.type === "html" &&
						/^ {0,3}$/.test(token.raw.slice(token.raw.lastIndexOf("\n", at - 1) + 1, at)) &&
						/^[ \t]*(?:\n|$)/.test(token.raw.slice(end)) &&
						EMBED_LINE.test(inline.raw) &&
						parseEmbed(inline.raw)
					) {
						prose += token.raw.slice(start, at);
						addEmbed(inline.raw);
						start = end;
					}
					at = end;
				}
				prose += token.raw.slice(start);
				continue;
			}
		}
		prose += token.raw;
		if (options.charts && options.showImages && token.type === "table" && tableChartSvg(token.raw) !== undefined) {
			flush();
			segments.push({ kind: "chart", table: token.raw.trimEnd() });
		}
	}
	flush();
	if (definitions && segments.some(segment => segment.kind !== "md")) {
		return segments.map(segment =>
			segment.kind === "md" ? { kind: "md", text: `${definitions}\n\n${segment.text}` } : segment,
		);
	}
	return segments;
}

/** A segment as an identity key (equal runs keep their node, and its raster, across edits). */
function keyOf(segment: Segment): string {
	switch (segment.kind) {
		case "md":
			return `md\0${segment.text}`;
		case "svg":
			return `svg\0${segment.source}`;
		case "math":
			return `math\0${JSON.stringify({ source: segment.source, code: segment.code })}`;
		case "figimage":
			return `figimage\0${JSON.stringify({ blob: segment.blob, w: segment.w, h: segment.h, code: segment.code })}`;
		case "chart":
			return `chart\0${segment.table}`;
		case "embed":
			return `embed\0${segment.html}`;
	}
}

/** An SVG fence of a reply: its raster once drawn, its code until then (and wherever it cannot be drawn). */
export function SvgFence(
	props: {
		readonly source: Reactive<string>;
		readonly nodeKey?: string;
		readonly code?: string | Reactive<string>;
		readonly max?: TspImageProps["max"];
	} & FigureOptions,
): JSXNode {
	const raster = new SvgRaster(props);
	const code = computed(() => (props.code === undefined ? fenced("svg", read(props.source)) : read(props.code)));
	effect(() => {
		const source = read(props.source);
		untrack(() => raster.update(source, true));
	});
	return () => {
		const state = raster.state();
		if (state.status !== "ready") return <md key={props.nodeKey} role="omp.figure.code" text={code} />;
		const term: FigureTerm = { code: code() };
		return untrack(() => (
			<RasterImage raster={state.raster} role="omp.figure.svg" nodeKey={props.nodeKey} term={term} max={props.max} />
		));
	};
}

/** See the module docs. */
export function FigureMarkdown(
	props: { readonly text: Reactive<string>; readonly streaming?: Reactive<boolean> } & FigureMarkdownOptions,
): JSXNode {
	const streaming = (): boolean => read(props.streaming) === true;
	const keys = computed(() => (streaming() ? [] : figureSegments(read(props.text), props).map(keyOf)));
	const segment = (key: string): JSXNode => {
		const at = key.indexOf("\0");
		const kind = key.slice(0, at);
		const body = key.slice(at + 1);
		switch (kind) {
			case "md":
				return <md text={body} />;
			case "svg":
				return <SvgFence source={body} cell={props.cell} maxRows={props.maxRows} theme={props.theme} />;
			case "math": {
				const parsed = JSON.parse(body) as { source: string; code: string };
				return (
					<SvgFence
						source={parsed.source}
						code={parsed.code}
						cell={props.cell}
						maxRows={props.maxRows}
						theme={props.theme}
						max={MATH_FIGURE_MAX}
					/>
				);
			}
			case "figimage": {
				const parsed = JSON.parse(body) as { blob: string; w: number; h: number; code: string };
				return (
					<RasterImage
						raster={{ blob: parsed.blob, w: parsed.w, h: parsed.h }}
						role="omp.figure"
						nodeKey={key}
						term={{ code: parsed.code }}
						max={IMAGE_FIGURE_MAX}
					/>
				);
			}
			case "chart":
				return <TableChart markdown={body} inline cell={props.cell} maxRows={props.maxRows} theme={props.theme} />;
			default:
				return (
					<EmbedFigure
						embed={parseEmbed(body)}
						showImages={props.showImages}
						host={props.host}
						cell={props.cell}
						maxRows={props.maxRows}
						theme={props.theme}
					/>
				);
		}
	};
	return (
		<col role="omp.figures">
			<Show when={streaming} fallback={<For each={keys}>{key => segment(key)}</For>}>
				<md stream text={() => read(props.text)} />
			</Show>
		</col>
	);
}
