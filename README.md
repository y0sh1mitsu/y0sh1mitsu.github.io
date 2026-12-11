# y0sh1mitsu.github.io

Source of my blog, published at <https://y0sh1mitsu.github.io/>.

Built with [Astro](https://astro.build/) and deployed to GitHub Pages by
`.github/workflows/deploy.yml` on every push to `main`.

## Writing a post

Create a folder in `src/content/posts/` with an `index.md` and its images next to it
(`pnpm new-post my-post/index.md` scaffolds one). The folder name becomes the URL:
`src/content/posts/my-post/index.md` is served at `/posts/my-post/`.

```md
---
title: My post
published: 2026-01-31
description: One sentence shown in lists and link previews.
image: ./cover.jpg      # optional cover
tags: [DFIR]
category: Guide
draft: false            # true = hidden from the published site
---
```

Callouts are written `:::note` … `:::` (also `tip`, `important`, `warning`, `caution`).

## Commands

| Command        | Action                                   |
| -------------- | ---------------------------------------- |
| `pnpm install` | Install dependencies                     |
| `pnpm dev`     | Local preview at `http://localhost:4321` |
| `pnpm build`   | Build the site into `dist/`              |
| `pnpm check`   | Type-check the project                   |

Site name, intro text, navigation and social links live in `src/config.ts`;
colors and typography in `src/styles/global.css`; the About page in
`src/content/spec/about.md`.

## How the theme works

The site is laid out like a forensic timeline: a left gutter with dates, entry
numbers and offsets, and the content on the right. Everything shown is computed
at build time, there is nothing to maintain by hand.

- **Entry numbers** follow the publication order (`No. 001` is the oldest post).
- **Section offsets** (`0x04A1` next to a heading) are the byte offset of that
  heading in the post's `index.md`, added by `src/plugins/rehype-heading-offsets.mjs`.
- **Chain of custody**, at the end of each post, gives the SHA-256 of the post's
  `index.md` and the commit the site was built from, with a command to check it
  (`src/lib/source.mjs`, `src/lib/build.mjs`).

Code blocks are syntax-highlighted when a language is given after the opening fence
(for example `powershell`, `vb`, `bash`, `json`, `yaml`). Blocks without a language,
such as debugger output, are shown as plain text. The colors are the
`--astro-code-*` variables in `src/styles/global.css`.
