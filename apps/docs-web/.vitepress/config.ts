// The documentation site: VitePress (static site generation) on the Vite+
// core. Pages are content/*.md; their front matter (group, order) builds the
// sidebar. `bun run dev` serves it with hot reload, `bun run build` writes
// dist/.
import { copyFileSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { type DefaultTheme, defineConfig } from "vitepress";
import { llmsFull, llmsTxt, pageMarkdown } from "./llms.ts";

const REPO = "https://github.com/NSXBet/fastvuln";
const content = join(import.meta.dirname, "..", "content");

/**
 * Where the site lives. DOCS_BASE is "/" at the root of a domain (a custom
 * domain) and "/fastvuln/" at the project address of GitHub Pages. Slashes
 * are added at both ends, so "fastvuln" works too.
 */
export function siteBase(value = process.env.DOCS_BASE): string {
  const trimmed = (value ?? "").trim().replace(/^\/+|\/+$/g, "");
  return trimmed === "" ? "/" : `/${trimmed}/`;
}

const base = siteBase();

// Diátaxis (https://diataxis.fr): a page is a tutorial (learn by doing), a
// how-to guide (reach one goal), reference (look a fact up) or explanation
// (understand why). Each page's front matter names one.
export const GROUPS = ["Tutorial", "How-to guides", "Reference", "Explanation"] as const;

const require = createRequire(import.meta.url);
const icons = join(dirname(require.resolve("lucide-static/package.json")), "icons");

const brands = join(dirname(fileURLToPath(import.meta.url)), "theme", "brands");

/**
 * The Lucide icon `name` as inline SVG, for a sidebar entry (their text is
 * HTML). `brand:<tool>` takes the tool's own mark from theme/brands instead.
 */
function icon(name: string): string {
  const file = name.startsWith("brand:") ? join(brands, `${name.slice(6)}.svg`) : join(icons, `${name}.svg`);
  const svg = readFileSync(file, "utf8")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/\s*\n\s*/g, " ")
    .replace(/ class="[^"]*"/, "")
    .trim();
  return `<span class="fv-icon fv-icon--nav" aria-hidden="true">${svg}</span>`;
}

export interface PageMeta {
  slug: string;
  title: string;
  description: string;
  group: string;
  order: number;
  /** A Lucide icon name, or `brand:<tool>`, shown beside the title in the sidebar. */
  icon: string;
}

/** The front matter block of a page: one `key: value` per line. */
export function frontMatter(src: string): Record<string, string> {
  const m = /^---\n([\s\S]*?)\n---\n/.exec(src);
  if (!m) throw new Error("missing front matter");
  const meta: Record<string, string> = {};
  for (const line of m[1]!.split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) meta[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return meta;
}

/** Every docs page (all of content/*.md but the home), with the front matter the sidebar needs. */
export function pages(): PageMeta[] {
  return readdirSync(content)
    .filter((f) => f.endsWith(".md") && f !== "index.md")
    .map((f) => {
      const slug = f.replace(/\.md$/, "");
      const meta = frontMatter(readFileSync(join(content, f), "utf8"));
      for (const k of ["title", "description", "group", "order", "icon"]) {
        if (!meta[k]) throw new Error(`${f}: front matter needs ${k}`);
      }
      if (!GROUPS.includes(meta.group as (typeof GROUPS)[number])) throw new Error(`${f}: unknown group ${meta.group}`);
      return { slug, title: meta.title!, description: meta.description!, group: meta.group!, order: Number(meta.order), icon: meta.icon! };
    });
}

const site = {
  title: "fastvuln",
  description: "Check exact package versions and lockfiles against OSV and a malware list, offline, before they install.",
};

const source = (slug: string) => readFileSync(join(content, `${slug}.md`), "utf8");

/**
 * The files for LLM agents, by path under the base `b`: /llms.txt,
 * /llms-full.txt and each page's markdown at /<page>.md.
 */
export function llmsFiles(b: string): Record<string, string> {
  const all = pages();
  const files: Record<string, string> = {
    "llms.txt": llmsTxt(site, all, GROUPS, b),
    "llms-full.txt": llmsFull(site, all, GROUPS, b, source),
  };
  for (const p of all) files[`${p.slug}.md`] = pageMarkdown(source(p.slug));
  return files;
}

function sidebar(): DefaultTheme.SidebarItem[] {
  const all = pages();
  return GROUPS.map((group) => ({
    text: group,
    items: all
      .filter((p) => p.group === group)
      .sort((a, b) => a.order - b.order)
      .map((p) => ({ text: `${icon(p.icon)}${p.title}`, link: `/${p.slug}` })),
  }));
}

export default defineConfig({
  srcDir: "content",
  base,
  // DOCS_OUT lets a test build a second copy beside dist/.
  outDir: process.env.DOCS_OUT ?? "dist",
  cacheDir: ".vitepress/cache",
  lang: "en-US",
  title: site.title,
  description: site.description,
  head: [
    ["link", { rel: "icon", href: `${base}favicon.svg`, type: "image/svg+xml" }],
    ["meta", { name: "referrer", content: "no-referrer" }],
  ],
  // The install script lives at the repository root (its raw GitHub URL is
  // the one the docs give); the site serves the same file as /install.sh.
  buildEnd({ outDir }) {
    copyFileSync(join(import.meta.dirname, "..", "..", "..", "install.sh"), join(outDir, "install.sh"));
    for (const [path, text] of Object.entries(llmsFiles(base))) writeFileSync(join(outDir, path), text);
  },
  vite: {
    plugins: [
      {
        // `bun run dev` serves the same files. A page's markdown is answered
        // only to a request that asks for text/markdown, as the copy button
        // does: the dev server loads the page itself from the same path.
        name: "fastvuln-llms-dev",
        configureServer(server) {
          server.middlewares.use((req, res, next) => {
            const url = (req.url ?? "").split("?")[0]!;
            const path = url.startsWith(base) ? url.slice(base.length) : url.replace(/^\//, "");
            const markdown = (req.headers.accept ?? "").startsWith("text/markdown");
            if (!/^llms(-full)?\.txt$/.test(path) && !(markdown && /^[a-z0-9-]+\.md$/.test(path))) return next();
            const text = llmsFiles(base)[path];
            if (text === undefined) return next();
            res.setHeader("Content-Type", `${path.endsWith(".md") ? "text/markdown" : "text/plain"}; charset=utf-8`);
            res.end(text);
          });
        },
      },
    ],
  },
  // Preload the fonts, so a page is not drawn in a fallback first. The asset
  // paths already carry the base.
  transformHead({ assets }) {
    return assets
      .filter((a) => /(inter|space-grotesk|jetbrains-mono)-latin-\d+-normal[^/]*\.woff2$/.test(a))
      .map((href) => ["link", { rel: "preload", href, as: "font", type: "font/woff2", crossorigin: "" }]);
  },
  themeConfig: {
    logo: "/favicon.svg",
    nav: [
      { text: "Docs", link: "/quickstart", activeMatch: "^/(?!security|reference)[a-z]" },
      { text: "Security guide", link: "/security" },
      { text: "Reference", link: "/reference" },
    ],
    sidebar: sidebar(),
    outline: { level: 2, label: "On this page" },
    search: { provider: "local" },
    socialLinks: [{ icon: "github", link: REPO }],
    footer: {
      message: `Offline vulnerability and malware checks. <a href="${base}sources.html">Advisory sources and terms</a>. For AI agents: <a href="${base}llms.txt">llms.txt</a>.`,
      copyright: "MIT licensed",
    },
  },
});
