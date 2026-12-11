import { readFileSync } from "node:fs";
import { visit } from "unist-util-visit";
import { headingOffsets, hex } from "../lib/source.mjs";

/**
 * Adds `data-offset="0x04A1"` to every heading: the byte offset of that
 * heading in the Markdown source file. If the headings found in the file do
 * not line up with the rendered ones, nothing is added.
 */
export function rehypeHeadingOffsets() {
	return (tree, file) => {
		if (!file.path) return;
		let source;
		try {
			source = readFileSync(file.path);
		} catch {
			return;
		}
		const offsets = headingOffsets(source);
		const headings = [];
		visit(tree, "element", (node) => {
			if (/^h[1-6]$/.test(node.tagName)) headings.push(node);
		});
		if (headings.length !== offsets.length) return;
		headings.forEach((node, i) => {
			node.properties = { ...node.properties, dataOffset: hex(offsets[i]) };
		});
	};
}
