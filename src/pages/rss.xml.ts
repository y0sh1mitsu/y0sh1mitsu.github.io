import { render } from "astro:content";
import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { site } from "../config";
import { getPosts, postUrl } from "../lib/posts";

export async function GET(context: APIContext) {
	const base = (context.site ?? new URL("https://y0sh1mitsu.github.io/")).href;
	const posts = await getPosts();
	const container = await AstroContainer.create();

	const items = await Promise.all(
		posts.map(async (post) => {
			// Full article in the feed, with links and images made absolute so
			// they work inside feed readers.
			const { Content } = await render(post);
			const html = (await container.renderToString(Content))
				.replace(/ data-offset="[^"]*"/g, "") // page-only decoration
				.replace(/(src|href)="\/(?!\/)/g, `$1="${base}`)
				.replace(/href="#/g, `href="${new URL(postUrl(post), base).href}#`);
			return {
				title: post.data.title,
				pubDate: post.data.published,
				description: post.data.description,
				link: postUrl(post),
				categories: [post.data.category, ...post.data.tags].filter(Boolean),
				content: html,
			};
		}),
	);

	return rss({
		title: site.title,
		description: site.description,
		site: base,
		items,
		customData: `<language>${site.lang}</language>`,
	});
}
