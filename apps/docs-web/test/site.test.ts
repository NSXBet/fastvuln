// Checks the built site (dist/, written by `bun run build`; turbo runs the
// build before this). VitePress already fails the build on a dead link to a
// page; these cover what it does not: anchors, the sidebar, files beside the
// pages, and what must never reach a public page.
import { beforeAll, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { GROUPS, frontMatter, pages as docs } from "../.vitepress/config.ts";

const root = join(import.meta.dir, "..");
const dist = join(root, "dist");
const pages: Record<string, string> = {};

beforeAll(() => {
  if (!existsSync(join(dist, "index.html"))) throw new Error("dist/ is missing: run `bun run build` first");
  for (const name of readdirSync(dist).filter((f) => f.endsWith(".html") && f !== "404.html")) {
    pages[name] = readFileSync(join(dist, name), "utf8");
  }
});

describe("the built site", () => {
  test("has the landing page and every content page", () => {
    const content = readdirSync(join(root, "content")).filter((f) => f.endsWith(".md"));
    expect(Object.keys(pages).sort()).toEqual(content.map((f) => f.replace(/\.md$/, ".html")).sort());
  });

  test("every internal link and anchor resolves", () => {
    const ids = (html: string) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
    const broken: string[] = [];
    for (const [name, html] of Object.entries(pages)) {
      for (const [, href] of html.matchAll(/<a\s[^>]*href="([^"]+)"/g)) {
        if (!href || /^(https?:|mailto:)/.test(href)) continue;
        const [path, anchor] = href.split("#");
        let target = path === "" ? name : path!.replace(/^\.?\//, "");
        if (target === "") target = "index.html";
        if (target.startsWith("diagrams/")) {
          if (!existsSync(join(dist, target))) broken.push(`${name}: ${href}`);
          continue;
        }
        if (!target.endsWith(".html")) target += ".html";
        const page = pages[target];
        if (!page) broken.push(`${name}: ${href}`);
        else if (anchor && !ids(page).has(decodeURIComponent(anchor))) broken.push(`${name}: ${href} (no #${anchor})`);
      }
    }
    expect(broken).toEqual([]);
  });

  test("the sidebar lists every page, in a known group", () => {
    const all = docs();
    expect(all.length).toBe(Object.keys(pages).length - 1);
    for (const p of all) {
      expect(GROUPS as readonly string[]).toContain(p.group);
      expect(pages["quickstart.html"], p.slug).toContain(`href="/${p.slug}.html"`);
    }
  });

  test("every diagram a page shows was rendered", () => {
    for (const f of readdirSync(join(root, "content")).filter((f) => f.endsWith(".md"))) {
      for (const [, name] of readFileSync(join(root, "content", f), "utf8").matchAll(/<Diagram name="([^"]+)"/g)) {
        expect(existsSync(join(dist, "diagrams", `${name}.html`)), `${f}: ${name}`).toBe(true);
      }
    }
  });

  test("nothing is loaded from another origin", () => {
    for (const css of readdirSync(join(dist, "assets")).filter((f) => f.endsWith(".css"))) {
      expect(readFileSync(join(dist, "assets", css), "utf8"), css).not.toMatch(/url\((["']?)(https?:)?\/\//);
    }
    for (const [name, html] of Object.entries(pages)) {
      expect(html, name).not.toMatch(/<(link|script|img|iframe)[^>]+(href|src)="(https?:)?\/\//);
    }
  });

  test("every page preloads its fonts", () => {
    for (const [name, html] of Object.entries(pages)) {
      expect(html.match(/<link rel="preload"[^>]+as="font"/g)?.length, name).toBe(7);
    }
  });

  test("every page has a title, a description and one h1", () => {
    for (const [name, html] of Object.entries(pages)) {
      expect(html, name).toMatch(/<title>[^<]+<\/title>/);
      expect(html, name).toMatch(/<meta name="description" content="[^"]+">/);
      expect(html.match(/<h1[\s>]/g)?.length, name).toBe(1);
    }
  });

  test("no line of a code block is wider than the block", () => {
    // 76 columns fit the text column; a longer line is cut off at the edge.
    const wide: string[] = [];
    for (const name of readdirSync(join(root, "content")).filter((f) => f.endsWith(".md"))) {
      let inside = false;
      readFileSync(join(root, "content", name), "utf8")
        .split("\n")
        .forEach((line, i) => {
          if (line.startsWith("```")) inside = !inside;
          else if (inside && line.length > 76) wide.push(`${name}:${i + 1} (${line.length})`);
        });
    }
    expect(wide).toEqual([]);
  });

  test("serves the install script of the repository", () => {
    expect(readFileSync(join(dist, "install.sh"), "utf8")).toBe(readFileSync(join(root, "..", "..", "install.sh"), "utf8"));
  });

  test("no private infrastructure", () => {
    const banned = [/\bvps\b/i, /\.internal\b/i];
    for (const [name, html] of Object.entries(pages)) for (const re of banned) expect(html, name).not.toMatch(re);
  });
});

describe("front matter", () => {
  test("is read as key: value lines", () => {
    expect(frontMatter("---\ntitle: X\norder: 2\n---\n# X\n")).toEqual({ title: "X", order: "2" });
  });

  test("a page without it is refused", () => {
    expect(() => frontMatter("# no front matter")).toThrow();
  });
});
