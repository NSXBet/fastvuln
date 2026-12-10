// The files for LLM agents (llms.txt, llms-full.txt, <page>.md) and the
// setup prompt, checked from the sources without a build. site.test.ts
// checks that the build writes them.
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { GROUPS, llmsFiles, pages } from "../.vitepress/config.ts";
import { inSidebarOrder, pageMarkdown } from "../.vitepress/llms.ts";
import { setupPrompt } from "../.vitepress/theme/prompt.ts";

const content = join(import.meta.dir, "..", "content");
const source = (slug: string) => readFileSync(join(content, `${slug}.md`), "utf8");

for (const base of ["/", "/fastvuln/"]) {
  describe(`llms.txt under ${base}`, () => {
    const files = llmsFiles(base);
    const txt = files["llms.txt"]!;
    const links = [...txt.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1]!);

    test("starts with the project name and a one-line summary", () => {
      const [h1, blank, quote] = txt.split("\n");
      expect(h1).toBe("# fastvuln");
      expect(blank).toBe("");
      expect(quote).toMatch(/^> \S/);
    });

    test("links every page with its description, grouped like the sidebar", () => {
      const all = pages();
      expect(all.length).toBeGreaterThan(0);
      for (const p of all) expect(txt).toContain(`- [${p.title}](${base}${p.slug}.md): ${p.description}\n`);
      const sections = [...txt.matchAll(/^## (.+)$/gm)].map((m) => m[1]);
      expect(sections).toEqual(GROUPS.filter((g) => all.some((p) => p.group === g)));
      // In sidebar order: each page sits under its group, by order.
      const listed = [...txt.matchAll(/^- \[[^\]]+\]\([^)]*?([a-z0-9-]+)\.md\)/gm)].map((m) => m[1]);
      expect(listed).toEqual(inSidebarOrder(all, GROUPS).map((p) => p.slug));
    });

    test("every link is under the base, and names a file the build writes", () => {
      for (const href of links) {
        expect(href.startsWith(base), href).toBe(true);
        expect(files[href.slice(base.length)], href).toBeDefined();
      }
      expect(links).toContain(`${base}llms-full.txt`);
    });

    test("llms-full.txt has every page once, each with its address", () => {
      const full = files["llms-full.txt"]!;
      for (const p of pages()) {
        expect(full).toContain(`Source: ${base}${p.slug}.html`);
        expect(full.split(pageMarkdown(source(p.slug)).split("\n")[0]! + "\n").length, p.slug).toBeGreaterThan(1);
      }
      expect(full).toContain(`[llms.txt](${base}llms.txt)`);
      expect(full).not.toMatch(/^(title|group|order|icon): /m);
      expect(full).not.toMatch(/^<Diagram\b/m);
      expect(full).not.toMatch(/^:::/m);
    });
  });
}

describe("a page as markdown", () => {
  test("drops front matter, components and comments, and turns containers into quotes", () => {
    const md = pageMarkdown(
      [
        "---",
        "title: T",
        "---",
        "",
        "# T",
        "",
        '<Diagram name="x" title="X" />',
        "<!-- marker -->",
        "::: warning Gap",
        "Not yet.",
        ":::",
        "",
      ].join("\n"),
    );
    expect(md).toBe("# T\n\n> **Gap:** Not yet.\n");
  });

  test("keeps code blocks as they are, VitePress-looking lines included", () => {
    const code = ["```text", "::: warning", "<Diagram />", "<!-- x -->", "---", "```"].join("\n");
    expect(pageMarkdown(`# T\n\n${code}\n`)).toBe(`# T\n\n${code}\n`);
  });

  test("keeps every code block of every page", () => {
    const fences = (s: string) => s.split("\n").filter((l) => /^\s*```/.test(l)).length;
    for (const f of readdirSync(content).filter((f) => f.endsWith(".md") && f !== "index.md")) {
      const src = source(f.replace(/\.md$/, ""));
      expect(fences(pageMarkdown(src)), f).toBe(fences(src));
    }
  });
});

describe("the setup prompt", () => {
  const prompt = setupPrompt("https://example.test/fastvuln/");

  test("points the agent at llms.txt and the pages it needs, under the site address", () => {
    expect(prompt).toContain("https://example.test/fastvuln/llms.txt");
    for (const slug of ["quickstart", "install-hooks", "mise"]) {
      expect(prompt).toContain(`https://example.test/fastvuln/${slug}.md`);
      expect(pages().some((p) => p.slug === slug), slug).toBe(true);
    }
  });

  test("gives only commands the docs give", () => {
    const docs = readdirSync(content).filter((f) => f.endsWith(".md")).map((f) => readFileSync(join(content, f), "utf8")).join("\n");
    const commands = [...prompt.matchAll(/`((?:fastvuln|npm|go) [^`]+)`/g)].map((m) => m[1]!);
    expect(commands.length).toBeGreaterThan(5);
    for (const c of commands) expect(docs, c).toContain(c);
  });
});
