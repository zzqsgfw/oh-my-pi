import { describe, expect, it } from "bun:test";
import { figureSegments } from "../../../../src/ui/transcript/figures/figure-markdown";
import { decodePngRgba, svgBlockRows } from "../../../../src/ui/transcript/figures/blocks";
import {
	DEFAULT_FIGURE_CELL,
	prepareSvg,
	rasterizeFigure,
	svgDocument,
} from "../../../../src/ui/transcript/figures/svg";

const DOC = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" fill="#ff0000"/></svg>`;
const OPTS = { charts: false, showImages: true } as const;

describe("svg documents", () => {
	it("accepts a finished document and rejects a fragment or a mention", () => {
		expect(svgDocument(`<?xml version="1.0"?>\n${DOC}\n`)).toContain("<rect");
		expect(svgDocument("<svg><rect")).toBeNull();
		expect(svgDocument("the tag is <svg> in prose")).toBeNull();
	});

	it("lifts a raw svg, an xml fence, and an uppercase svg fence", () => {
		expect(figureSegments(`legend\n\n${DOC}`, OPTS).map(segment => segment.kind)).toEqual(["md", "svg"]);
		expect(figureSegments(`\`\`\`xml\n${DOC}\n\`\`\``, OPTS).map(segment => segment.kind)).toEqual(["svg"]);
		expect(figureSegments(`\`\`\`SVG\n${DOC}\n\`\`\``, OPTS)[0]?.kind).toBe("svg");
		expect(figureSegments(`\`\`\`\n${DOC}\n\`\`\``, OPTS)[0]?.kind).toBe("svg");
		expect(figureSegments("the tag is <svg> in prose", OPTS).every(segment => segment.kind === "md")).toBe(true);
		expect(figureSegments("```\nnot an svg\n```", OPTS).every(segment => segment.kind === "md")).toBe(true);
		expect(figureSegments("```html\n<div>no</div>\n```", OPTS).every(segment => segment.kind === "md")).toBe(true);
		expect(
			figureSegments(`\`\`\`xml\n${DOC}\n\`\`\``, { ...OPTS, renderSvg: false }).every(s => s.kind === "md"),
		).toBe(true);
	});
});

describe("half-block fallback", () => {
	it("reads a one-pixel PNG", () => {
		const png = Buffer.from(
			"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
			"base64",
		);
		const image = decodePngRgba(png);
		expect(image && [image.w, image.h, image.rgba.length]).toEqual([1, 1, 4]);
		expect(image!.rgba[3]).toBeGreaterThan(0);
	});

	it("draws a raster as colored half-blocks", async () => {
		const raster = await rasterizeFigure(prepareSvg(DOC, { fg: "#ffffff" }), DEFAULT_FIGURE_CELL, 4);
		const rows = svgBlockRows(raster.blob, 40, 8);
		expect(rows && rows.length > 0).toBe(true);
		const colored = rows!.join("");
		expect(colored).not.toContain("<svg");
		const red = [...colored.matchAll(/\x1b\[38;2;(\d+);(\d+);(\d+)m/g)].some(
			match => Number(match[1]) > 200 && Number(match[2]) < 40,
		);
		expect(red).toBe(true);
	});
});
