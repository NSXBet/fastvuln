// Builds the static site into dist/: content/*.md through Bun.markdown, the
// landing page from src/landing.ts, and site.css + client.js through
// Bun.build (fonts are bundled from @fontsource, nothing is fetched from a
// third party at runtime). `bun run build.ts --serve` rebuilds on change and
// serves dist/ on http://localhost:4321.
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, watch, writeFileSync } from "node:fs";
import { join } from "node:path";
import { icon } from "./src/icons.ts";
import { landing } from "./src/landing.ts";
import { type NavPage, GROUPS, docsBody, esc, page } from "./src/layout.ts";

const root = import.meta.dir;
const dist = join(root, "dist");

const FONTS: [pkg: string, family: string, weight: number][] = [
  ["space-grotesk", "Space Grotesk", 500],
  ["space-grotesk", "Space Grotesk", 600],
  ["inter", "Inter", 400],
  ["inter", "Inter", 500],
  ["inter", "Inter", 600],
  ["jetbrains-mono", "JetBrains Mono", 400],
  ["jetbrains-mono", "JetBrains Mono", 500],
];

export interface Doc extends NavPage {
  html: string;
}

/** Parses the front matter block: one `key: value` per line. */
export function frontMatter(src: string): { meta: Record<string, string>; body: string } {
  const m = /^---\n([\s\S]*?)\n---\n/.exec(src);
  if (!m) throw new Error("missing front matter");
  const meta: Record<string, string> = {};
  for (const line of m[1]!.split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) meta[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { meta, body: src.slice(m[0].length) };
}

const stripTags = (s: string) =>
  s.replace(/<[^>]+>/g, "").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** Markdown to the page HTML: .md links become .html, tables scroll, Gap notes get their class, h2/h3 get anchors. */
export function render(slug: string, src: string): Doc {
  const { meta, body } = frontMatter(src);
  for (const k of ["title", "description", "group", "order"]) {
    if (!meta[k]) throw new Error(`${slug}.md: front matter needs ${k}`);
  }
  if (!GROUPS.includes(meta.group as (typeof GROUPS)[number])) throw new Error(`${slug}.md: unknown group ${meta.group}`);
  let html = Bun.markdown.html(body, { headings: { ids: true } });
  html = html.replace(/href="([a-z0-9-]+)\.md(#[^"]*)?"/g, (_, p: string, h = "") => `href="${p}.html${h}"`);
  html = html.replace(/<table>/g, '<div class="table-wrap"><table>').replace(/<\/table>/g, "</table></div>");
  html = html.replace(/<blockquote>\n<p><strong>Gap:<\/strong>/g, `<blockquote class="gap">\n<p>${icon("triangle-alert")}<strong>Gap:</strong>`);
  // A paragraph that is only a link to diagrams/<name>.html becomes the diagram itself, with the link under it.
  html = html.replace(/<p><a href="(diagrams\/[a-z0-9-]+\.html)">([^<]+)<\/a><\/p>/g, (_, src: string, label: string) =>
    `<figure class="diagram"><iframe src="${src}?embed=1" title="${label}" loading="lazy" data-diagram></iframe><figcaption>${label} <a href="${src}">${icon("maximize-2")}Open full page</a></figcaption></figure>`,
  );
  const headings: { id: string; text: string }[] = [];
  html = html.replace(/<(h[23]) id="([^"]+)">([\s\S]*?)<\/\1>/g, (_, tag: string, id: string, inner: string) => {
    if (tag === "h2") headings.push({ id, text: stripTags(inner) });
    return `<${tag} id="${id}">${inner}<a class="anchor" href="#${id}" aria-label="Link to this section">${icon("link")}</a></${tag}>`;
  });
  return { slug, title: meta.title!, description: meta.description!, group: meta.group!, order: Number(meta.order), headings, html };
}

export function loadDocs(): Doc[] {
  const dir = join(root, "content");
  return readdirSync(dir)
    .filter((f) => f.endsWith(".md"))
    .sort()
    .map((f) => render(f.replace(/\.md$/, ""), readFileSync(join(dir, f), "utf8")));
}

/** The ⌘K index: every page and its h2 sections. */
export function searchIndex(docs: Doc[]): string {
  const items = docs.flatMap((d) => [
    { t: d.title, k: d.group, u: `${d.slug}.html` },
    ...d.headings.map((h) => ({ t: h.text, k: d.title, u: `${d.slug}.html#${h.id}` })),
  ]);
  return JSON.stringify(items);
}

/** Builds the site into out (dist/ by default) and returns the pages written. */
export async function build(out = dist): Promise<string[]> {
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const assets = await Bun.build({
    entrypoints: [join(root, "src/site.css"), join(root, "src/client.ts")],
    outdir: out,
    naming: { entry: "[name].[ext]", asset: "fonts/[name]-[hash].[ext]" },
    minify: true,
    target: "browser",
  });
  if (!assets.success) throw new AggregateError(assets.logs, "asset build failed");
  // Fonts: the latin woff2 files from @fontsource, copied next to the CSS.
  mkdirSync(join(out, "fonts"));
  const faces = FONTS.map(([pkg, family, weight]) => {
    const file = `${pkg}-latin-${weight}-normal.woff2`;
    copyFileSync(Bun.resolveSync(`@fontsource/${pkg}/files/${file}`, root), join(out, "fonts", file));
    return `@font-face{font-family:"${family}";font-style:normal;font-display:block;font-weight:${weight};src:url(fonts/${file}) format("woff2")}`;
  });
  // Preloaded from every page, so the text is drawn once, in its own font.
  const fonts = FONTS.map(([pkg, , weight]) => `fonts/${pkg}-latin-${weight}-normal.woff2`);
  writeFileSync(join(out, "site.css"), faces.join("") + readFileSync(join(out, "site.css"), "utf8"));

  const docs = loadDocs();
  const index = searchIndex(docs);
  const written: string[] = [];
  const write = (name: string, html: string) => {
    writeFileSync(join(out, name), html);
    written.push(name);
  };
  write(
    "index.html",
    page({
      title: "fastvuln: offline vulnerability and malware checks",
      description: "Check exact package versions and lockfiles against OSV, offline, before they install.",
      current: "index.html",
      body: landing,
      index,
      fonts,
    }),
  );
  for (const d of docs) {
    write(`${d.slug}.html`, page({ title: d.title, description: d.description, current: `${d.slug}.html`, body: docsBody(d, docs, d.html), index, fonts }));
  }
  writeFileSync(join(out, "favicon.svg"), readFileSync(join(root, "src/favicon.svg")));
  // The interactive diagrams: standalone pages rendered by Archify (see diagrams/README.md).
  mkdirSync(join(out, "diagrams"));
  for (const f of readdirSync(join(root, "diagrams")).filter((f) => f.endsWith(".html"))) {
    copyFileSync(join(root, "diagrams", f), join(out, "diagrams", f));
  }
  return written;
}

if (import.meta.main) {
  const pages = await build();
  console.log(`docs-web: ${pages.length} pages in dist/`);
  if (process.argv.includes("--serve")) {
    let pending: Timer | undefined;
    for (const dir of ["content", "src", "diagrams"]) {
      watch(join(root, dir), { recursive: true }, () => {
        clearTimeout(pending);
        pending = setTimeout(() => build().then((p) => console.log(`rebuilt ${p.length} pages`), (e) => console.error(e)), 100);
      });
    }
    const server = Bun.serve({
      port: 4321,
      async fetch(req) {
        const path = new URL(req.url).pathname;
        const file = Bun.file(join(dist, path === "/" ? "index.html" : path.slice(1)));
        return (await file.exists()) ? new Response(file) : new Response("not found", { status: 404 });
      },
    });
    console.log(`serving ${esc(server.url.href)}`);
  }
}
