import { createHash } from "node:crypto";

/** SHA-256 of a file's bytes, as lowercase hex. */
export const sha256 = (/** @type {Uint8Array} */ bytes) =>
	createHash("sha256").update(bytes).digest("hex");

/** 1185 -> "0x04A1" */
export const hex = (/** @type {number} */ n) =>
	`0x${n.toString(16).toUpperCase().padStart(4, "0")}`;

/**
 * Byte offset of every "# Heading" line in a Markdown file, in document order.
 * Front matter and fenced code blocks are skipped. The page shows these next
 * to each section, the way a hex editor shows where a structure starts.
 *
 * @param {Buffer} source the raw file
 * @returns {number[]}
 */
export function headingOffsets(source) {
	const offsets = [];
	let pos = source[0] === 0xef && source[1] === 0xbb ? 3 : 0; // UTF-8 BOM
	let first = true;
	let inFrontMatter = false;
	/** @type {string | null} */
	let fence = null;

	while (pos < source.length) {
		let end = source.indexOf(0x0a, pos);
		if (end === -1) end = source.length;
		const line = source.toString("utf8", pos, end).replace(/\r$/, "");

		if (first && line.trim() === "---") {
			inFrontMatter = true;
		} else if (inFrontMatter) {
			if (/^(---|\.\.\.)\s*$/.test(line)) inFrontMatter = false;
		} else {
			const marker = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
			if (fence) {
				if (
					marker &&
					marker[0] === fence[0] &&
					marker.length >= fence.length &&
					line.trim() === marker
				) {
					fence = null;
				}
			} else if (marker) {
				fence = marker;
			} else if (/^ {0,3}#{1,6}([ \t]|$)/.test(line)) {
				offsets.push(pos + line.length - line.trimStart().length);
			}
		}

		first = false;
		pos = end + 1;
	}
	return offsets;
}
