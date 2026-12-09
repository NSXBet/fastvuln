// The page shell shared by the landing page and the docs: head, nav, the
// ⌘K palette, footer. Everything is static HTML; client.js adds behaviour.

export const REPO = "https://github.com/NSXBet/fastvuln";

export interface NavPage {
  slug: string;
  title: string;
  group: string;
  order: number;
  description: string;
  headings: { id: string; text: string }[];
}

import { icon } from "./icons.ts";

export const GROUPS = ["Start", "Guides", "Operate", "Reference"] as const;

// No inline script or style anywhere: the policy allows only this origin.
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  "connect-src 'none'",
  "frame-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

const MARK = `<svg viewBox="0 0 20 20" aria-hidden="true" focusable="false"><path d="M6 3H3v14h3M14 3h3v14h-3" fill="none" stroke="currentColor" stroke-width="1.6"/><path class="tick" d="M6.5 10.2l2.4 2.4 4.6-5.2" fill="none" stroke-width="1.8" stroke-linecap="square"/></svg>`;

function nav(current: string): string {
  const link = (href: string, label: string) =>
    `<li><a href="${href}"${current === href ? ' aria-current="page"' : ""}>${label}</a></li>`;
  return `<header class="nav">
  <div class="wrap nav__inner">
    <a class="wordmark" href="index.html">${MARK}fastvuln</a>
    <ul class="nav__links">
      ${link("quickstart.html", "Docs")}
      ${link("security.html", "Security guide")}
      ${link("reference.html", "Reference")}
    </ul>
    <div class="nav__end">
      <button class="cmdk" type="button" data-palette-open aria-haspopup="dialog" aria-label="Search docs">${icon("search")}<span>Search docs</span><kbd>⌘K</kbd></button>
      <a class="btn btn--primary btn--sm" href="${REPO}">GitHub</a>
    </div>
  </div>
</header>`;
}

function palette(index: string): string {
  return `<div class="palette" data-palette hidden>
  <div class="palette__box" role="dialog" aria-modal="true" aria-label="Search the docs">
    <input type="text" placeholder="Search pages and sections" aria-label="Search" autocomplete="off" spellcheck="false" data-palette-input>
    <ul role="listbox" data-palette-list></ul>
    <p class="palette__empty" data-palette-empty hidden>Nothing matches. Try “exit code” or “bun”.</p>
  </div>
</div>
<script type="application/json" id="search-index">${index.replace(/</g, "\\u003c")}</script>`;
}

function footer(): string {
  return `<footer class="footer">
  <div class="wrap footer__inner">
    <a class="wordmark" href="index.html">${MARK}fastvuln</a>
    <span>Offline vulnerability and malware checks. MIT licensed. Advisory data via <a href="https://osv.dev">OSV</a>; each source keeps its own license.</span>
    <nav aria-label="Footer">
      <a href="quickstart.html">Quick start</a>
      <a href="security.html">Security guide</a>
      <a href="${REPO}">Source</a>
    </nav>
  </div>
</footer>`;
}

export function page(opts: { title: string; description: string; current: string; body: string; index: string; fonts?: string[] }): string {
  const title = opts.current === "index.html" ? opts.title : `${opts.title} · fastvuln`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="referrer" content="no-referrer">
<title>${esc(title)}</title>
<meta name="description" content="${esc(opts.description)}">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
${(opts.fonts ?? []).map((f) => `<link rel="preload" href="${f}" as="font" type="font/woff2" crossorigin>`).join("\n")}
<link rel="stylesheet" href="site.css">
<script src="client.js" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${nav(opts.current)}
<main id="main">
${opts.body}
</main>
${footer()}
${palette(opts.index)}
</body>
</html>
`;
}

export function docsBody(p: NavPage, pages: NavPage[], html: string): string {
  const side = GROUPS.map((g) => {
    const items = pages.filter((x) => x.group === g).sort((a, b) => a.order - b.order);
    if (items.length === 0) return "";
    return `<span class="label">${g}</span><ul>${items
      .map((x) => `<li><a href="${x.slug}.html"${x.slug === p.slug ? ' aria-current="page"' : ""}>${esc(x.title)}</a></li>`)
      .join("")}</ul>`;
  }).join("");
  const toc = p.headings.length
    ? `<aside class="toc" aria-label="On this page"><span class="label">On this page</span><ul>${p.headings
        .map((h) => `<li><a href="#${h.id}">${esc(h.text)}</a></li>`)
        .join("")}</ul></aside>`
    : "<div></div>";
  const ordered = GROUPS.flatMap((g) => pages.filter((x) => x.group === g).sort((a, b) => a.order - b.order));
  const i = ordered.findIndex((x) => x.slug === p.slug);
  const prev = ordered[i - 1];
  const next = ordered[i + 1];
  const pager = `<nav class="pager" aria-label="Pages">${
    prev ? `<a href="${prev.slug}.html"><span class="label">${icon("arrow-left")}Previous</span><span>${esc(prev.title)}</span></a>` : ""
  }${next ? `<a class="next" href="${next.slug}.html"><span class="label">Next${icon("arrow-right")}</span><span>${esc(next.title)}</span></a>` : ""}</nav>`;
  return `<div class="wrap docs">
  <nav class="side" aria-label="Docs">${side}</nav>
  <article class="prose">${html}${pager}</article>
  ${toc}
</div>`;
}
