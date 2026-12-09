import { beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build, frontMatter, render } from "../build.ts";

// Its own directory: turbo may run build (into dist/) at the same time.
const dist = mkdtempSync(join(tmpdir(), "docs-web-"));
const pages: Record<string, string> = {};

beforeAll(async () => {
  for (const name of await build(dist)) pages[name] = readFileSync(join(dist, name), "utf8");
});

describe("the built site", () => {
  test("has the landing page and every content page", () => {
    const content = readdirSync(join(import.meta.dir, "..", "content")).filter((f) => f.endsWith(".md"));
    expect(Object.keys(pages).sort()).toEqual(["index.html", ...content.map((f) => f.replace(/\.md$/, ".html"))].sort());
  });

  test("every internal link and anchor resolves", () => {
    const ids = (html: string) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
    const broken: string[] = [];
    for (const [name, html] of Object.entries(pages)) {
      for (const [, href] of html.matchAll(/href="([^"]+)"/g)) {
        if (!href || /^(https?:|mailto:)/.test(href)) continue;
        const [file, anchor] = href.split("#");
        const target = file === "" ? name : file!;
        if (target.endsWith(".css") || target.endsWith(".svg")) continue;
        // Fonts and the diagram pages are files beside the pages.
        if (target.startsWith("fonts/") || target.startsWith("diagrams/")) {
          if (!existsSync(join(dist, target))) broken.push(`${name}: ${href}`);
          continue;
        }
        const page = pages[target];
        if (!page) broken.push(`${name}: ${href}`);
        else if (anchor && !ids(page).has(anchor)) broken.push(`${name}: ${href} (no #${anchor})`);
      }
    }
    expect(broken).toEqual([]);
  });

  test("the search index points at real pages and sections", () => {
    const index = /<script type="application\/json" id="search-index">([\s\S]*?)<\/script>/.exec(pages["index.html"]!)?.[1];
    const items = JSON.parse(index!) as { u: string }[];
    expect(items.length).toBeGreaterThan(20);
    for (const { u } of items) {
      const [file, anchor] = u.split("#");
      expect(pages[file!]).toBeDefined();
      if (anchor) expect(pages[file!]).toContain(`id="${anchor}"`);
    }
  });

  test("a strict CSP, and no inline script that would need it relaxed", () => {
    for (const [name, html] of Object.entries(pages)) {
      expect(html, name).toContain(`http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'`);
      const scripts = [...html.matchAll(/<script([^>]*)>/g)].map((m) => m[1]!);
      for (const attrs of scripts) expect(attrs, name).toMatch(/src="client\.js"|type="application\/json"/);
      expect(html, name).not.toMatch(/\sstyle="/);
      expect(html, name).not.toMatch(/\son[a-z]+="/);
    }
  });

  test("nothing is loaded from another origin", () => {
    const css = readFileSync(join(dist, "site.css"), "utf8");
    expect(css).not.toMatch(/url\((https?:)?\/\//);
    for (const [name, html] of Object.entries(pages)) {
      expect(html, name).not.toMatch(/<(link|script|img)[^>]+(href|src)="(https?:)?\/\//);
    }
  });

  test("every page has a title, a description and one h1", () => {
    for (const [name, html] of Object.entries(pages)) {
      expect(html, name).toMatch(/<title>[^<]+<\/title>/);
      expect(html, name).toMatch(/<meta name="description" content="[^"]+">/);
      expect(html.match(/<h1[\s>]/g)?.length, name).toBe(1);
    }
  });

  test("no private infrastructure", () => {
    const banned = [/\bvps\b/i, /\.internal\b/i];
    for (const [name, html] of Object.entries(pages)) for (const re of banned) expect(html, name).not.toMatch(re);
  });
});

describe("render", () => {
  test("rewrites .md links, wraps tables, marks gaps, anchors h2", () => {
    const d = render(
      "x",
      "---\ntitle: X\ndescription: d\ngroup: Guides\norder: 1\n---\n# X\n\nSee [ci](ci.md#gate).\n\n## A b\n\n| a |\n|---|\n| 1 |\n\n> **Gap:** not yet.\n",
    );
    expect(d.html).toContain('href="ci.html#gate"');
    expect(d.html).toContain('<div class="table-wrap"><table>');
    expect(d.html).toContain('<blockquote class="gap">');
    expect(d.headings).toEqual([{ id: "a-b", text: "A b" }]);
    expect(d.html).toContain('href="#a-b"');
  });

  test("refuses a page without its front matter", () => {
    expect(() => frontMatter("# no front matter")).toThrow();
    expect(() => render("x", "---\ntitle: X\n---\n# X\n")).toThrow(/description/);
    expect(() => render("x", "---\ntitle: X\ndescription: d\ngroup: Nope\norder: 1\n---\n# X\n")).toThrow(/group/);
  });
});
