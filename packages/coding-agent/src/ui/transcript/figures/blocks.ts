/**
 * A raster drawn with half-blocks when the terminal has no image protocol.
 *
 * One cell is two stacked pixels (`▀`): the top half is the foreground, the
 * bottom half the background. Transparent samples stay the terminal's own
 * background, so a diagram with no painted backdrop does not become a slab.
 */
import { inflateSync } from "node:zlib";
import { getBlob } from "@oh-my-pi/pi-tui/native/blobs";

/** A decoded 8-bit image. */
export interface RgbaImage {
	readonly w: number;
	readonly h: number;
	readonly rgba: Uint8Array;
}

const PNG_SIG = [137, 80, 78, 71, 13, 10, 26, 10];
const rowsCache = new Map<string, readonly string[]>();

function u32(bytes: Uint8Array, at: number): number {
	return ((bytes[at]! << 24) | (bytes[at + 1]! << 16) | (bytes[at + 2]! << 8) | bytes[at + 3]!) >>> 0;
}

function paeth(left: number, up: number, upLeft: number): number {
	const estimate = left + up - upLeft;
	const dl = Math.abs(estimate - left);
	const du = Math.abs(estimate - up);
	const dul = Math.abs(estimate - upLeft);
	if (dl <= du && dl <= dul) return left;
	return du <= dul ? up : upLeft;
}

function unfilter(filter: number, row: Uint8Array, prev: Uint8Array, bpp: number): Uint8Array | null {
	if (filter < 0 || filter > 4) return null;
	const out = new Uint8Array(row.length);
	for (let i = 0; i < row.length; i++) {
		const left = i >= bpp ? out[i - bpp]! : 0;
		const up = prev[i] ?? 0;
		const upLeft = i >= bpp ? (prev[i - bpp] ?? 0) : 0;
		const sample = row[i]!;
		if (filter === 1) out[i] = (sample + left) & 255;
		else if (filter === 2) out[i] = (sample + up) & 255;
		else if (filter === 3) out[i] = (sample + ((left + up) >> 1)) & 255;
		else if (filter === 4) out[i] = (sample + paeth(left, up, upLeft)) & 255;
		else out[i] = sample;
	}
	return out;
}

/**
 * An 8-bit non-interlaced PNG as straight RGBA. Null when the bytes are not
 * that kind of PNG (the rasterizer writes one that is).
 */
export function decodePngRgba(bytes: Uint8Array): RgbaImage | null {
	if (bytes.length < 8 || PNG_SIG.some((b, i) => bytes[i] !== b)) return null;
	let w = 0;
	let h = 0;
	let bitDepth = 0;
	let colorType = -1;
	let interlace = 0;
	let palette: Uint8Array | undefined;
	const idat: Uint8Array[] = [];
	let offset = 8;
	while (offset + 12 <= bytes.length) {
		const len = u32(bytes, offset);
		if (offset + 12 + len > bytes.length) return null;
		const type = String.fromCharCode(bytes[offset + 4]!, bytes[offset + 5]!, bytes[offset + 6]!, bytes[offset + 7]!);
		const data = bytes.subarray(offset + 8, offset + 8 + len);
		if (type === "IHDR") {
			w = u32(data, 0);
			h = u32(data, 4);
			bitDepth = data[8] ?? 0;
			colorType = data[9] ?? -1;
			interlace = data[12] ?? 0;
		} else if (type === "PLTE") palette = data;
		else if (type === "IDAT") idat.push(data);
		else if (type === "IEND") break;
		offset += 12 + len;
	}
	if (w < 1 || h < 1 || bitDepth !== 8 || interlace !== 0 || idat.length === 0) return null;
	const channels =
		colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 0 || colorType === 3 ? 1 : 0;
	if (channels === 0 || (colorType === 3 && !palette)) return null;
	let raw: Uint8Array;
	try {
		const packed = new Uint8Array(idat.reduce((n, part) => n + part.length, 0));
		let at = 0;
		for (const part of idat) {
			packed.set(part, at);
			at += part.length;
		}
		raw = inflateSync(packed);
	} catch {
		return null;
	}
	const stride = w * channels;
	if (raw.length < h * (stride + 1)) return null;
	const rgba = new Uint8Array(w * h * 4);
	let src = 0;
	let prev: Uint8Array = new Uint8Array(stride);
	for (let y = 0; y < h; y++) {
		const filter = raw[src++]!;
		const row = unfilter(filter, raw.subarray(src, src + stride), prev, channels);
		if (!row) return null;
		src += stride;
		prev = row;
		for (let x = 0; x < w; x++) {
			const i = x * channels;
			const dst = (y * w + x) * 4;
			if (colorType === 6) {
				rgba.set(row.subarray(i, i + 4), dst);
			} else if (colorType === 2) {
				rgba.set(row.subarray(i, i + 3), dst);
				rgba[dst + 3] = 255;
			} else if (colorType === 0) {
				rgba.fill(row[i]!, dst, dst + 3);
				rgba[dst + 3] = 255;
			} else if (colorType === 4) {
				rgba.fill(row[i]!, dst, dst + 3);
				rgba[dst + 3] = row[i + 1]!;
			} else {
				const index = row[i]! * 3;
				rgba[dst] = palette![index] ?? 0;
				rgba[dst + 1] = palette![index + 1] ?? 0;
				rgba[dst + 2] = palette![index + 2] ?? 0;
				rgba[dst + 3] = 255;
			}
		}
	}
	return { w, h, rgba };
}

function sample(image: RgbaImage, x: number, y: number): [number, number, number, number] {
	const i = (Math.min(image.h - 1, Math.max(0, y)) * image.w + Math.min(image.w - 1, Math.max(0, x))) * 4;
	return [image.rgba[i]!, image.rgba[i + 1]!, image.rgba[i + 2]!, image.rgba[i + 3]!];
}

function glyph(top: [number, number, number, number], bottom: [number, number, number, number]): string {
	const topOn = top[3] >= 128;
	const bottomOn = bottom[3] >= 128;
	if (!topOn && !bottomOn) return " ";
	let style = "";
	let ch = "▀";
	if (topOn && bottomOn)
		style = `\x1b[38;2;${top[0]};${top[1]};${top[2]}m\x1b[48;2;${bottom[0]};${bottom[1]};${bottom[2]}m`;
	else if (topOn) style = `\x1b[38;2;${top[0]};${top[1]};${top[2]}m`;
	else {
		ch = "▄";
		style = `\x1b[38;2;${bottom[0]};${bottom[1]};${bottom[2]}m`;
	}
	return `${style}${ch}\x1b[39;49m`;
}

/** `image` as half-block rows, fitted to `width` columns and at most `maxRows` rows. */
export function halfBlockRows(image: RgbaImage, width: number, maxRows?: number): readonly string[] {
	let cols = Math.max(1, Math.min(width, Math.ceil(image.w / 8)));
	let rows = Math.max(1, Math.ceil(image.h / 16));
	if (cols > width) {
		rows = Math.max(1, Math.round((rows * width) / cols));
		cols = width;
	}
	if (maxRows !== undefined && rows > maxRows) {
		cols = Math.max(1, Math.min(width, Math.round((cols * maxRows) / rows)));
		rows = maxRows;
	}
	const out: string[] = [];
	for (let row = 0; row < rows; row++) {
		let line = "";
		const y0 = Math.floor(((row + 0.25) * image.h) / rows);
		const y1 = Math.floor(((row + 0.75) * image.h) / rows);
		for (let col = 0; col < cols; col++) {
			const x = Math.floor(((col + 0.5) * image.w) / cols);
			line += glyph(sample(image, x, y0), sample(image, x, y1));
		}
		out.push(line);
	}
	return out;
}

/**
 * The half-block picture of a registered PNG blob, or undefined when the
 * blob is missing or not a PNG this can read. Repeated paints reuse the rows.
 */
export function svgBlockRows(blob: string, width: number, maxRows?: number): readonly string[] | undefined {
	const key = `${blob}:${width}:${maxRows ?? ""}`;
	const hit = rowsCache.get(key);
	if (hit) return hit;
	const entry = getBlob(blob);
	if (!entry || entry.mime !== "image/png") return undefined;
	const image = decodePngRgba(entry.bytes);
	if (!image) return undefined;
	const rows = halfBlockRows(image, Math.max(1, width), maxRows);
	if (rowsCache.size > 32) rowsCache.clear();
	rowsCache.set(key, rows);
	return rows;
}
