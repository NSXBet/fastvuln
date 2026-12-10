// Checks the built site (dist/, written by `bun run build`; turbo runs the
// build before this). VitePress already fails the build on a dead link to a
// page; these cover what it does not: anchors, the sidebar, files beside the
// pages, and what must never reach a public page.
import { beforeAll, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { GROUPS, frontMatter, pages as docs, siteBase } from "../.vitepress/config.ts";

const root = join(import.meta.dir, "..");
const repoRoot = join(root, "..", "..");
const sub = "/fastvuln/";

test("the install proxy guide scopes Python refusals to observed requests", () => {
  const guide = readFileSync(join(root, "content", "install-hooks.md"), "utf8");
  const python = guide.split("\n").filter((line) => line.includes("source distribution") && line.includes("resolution"));
  expect(python).toHaveLength(2);
  for (const line of python) {
    expect(line).toMatch(/before forwarding/);
    expect(line).toMatch(/cached or unobserved/);
  }
});

test("the wrapper guide distinguishes pre-install checks from proxy checks", () => {
  const guide = readFileSync(join(root, "content", "install-hooks.md"), "utf8");
  expect(guide).toContain("not pre-checked");
  expect(guide).toContain("even on a cache hit and with the install proxy off");
  expect(guide).toContain("### Package runners");
  expect(guide).not.toContain("the `npx` and `uvx` shims pass through unchecked");
  expect(guide).not.toContain("a command that installs and is not on it is not checked");
});

test("Aikido source notes do not imply documented permission", () => {
  for (const path of [join(root, "content", "sources.md"), join(repoRoot, "README.md")]) {
    const text = readFileSync(path, "utf8");
    expect(text, path).toMatch(/no written\s+licence is recorded/i);
    expect(text, path).not.toMatch(/under\s+Aikido's\s+terms/);
  }
});

test("the guide and ADR show the same measured install coverage", () => {
  const table = (path: string) => readFileSync(path, "utf8")
    .split("<!-- proxy-coverage:start -->")[1]?.split("<!-- proxy-coverage:end -->")[0]?.trim();
  const guide = table(join(root, "content", "install-hooks.md"));
  const adr = table(join(repoRoot, "docs", "adr", "0017-install-proxy.md"));
  expect(guide).toBe(adr);
  expect(guide?.split("\n").slice(2)).toHaveLength(81);
});

/** `vitepress build` with DOCS_BASE (and DOCS_OUT) set, into its own folder. */
function build(base: string, out: string) {
  const run = Bun.spawnSync(["bun", "--bun", "vitepress", "build"], {
    cwd: root,
    env: { ...process.env, DOCS_BASE: base, DOCS_OUT: out },
    stdout: "pipe",
    stderr: "pipe",
  });
  if (run.exitCode !== 0) throw new Error(`build with base ${base} failed:\n${run.stdout}${run.stderr}`);
}

/** The checks of the built site, for a build with `base` written into `dist`. */
function suite(label: string, base: string, dist: string, prepare: () => void) {
const pages: Record<string, string> = {};
describe(label, () => {
  beforeAll(() => {
    prepare();
    if (!existsSync(join(dist, "index.html"))) throw new Error(`${dist} is missing: run \`bun run build\` first`);
    for (const name of readdirSync(dist).filter((f) => f.endsWith(".html") && f !== "404.html")) {
      pages[name] = readFileSync(join(dist, name), "utf8");
    }
  }, 120_000);

  test("has the landing page and every content page", () => {
    const content = readdirSync(join(root, "content")).filter((f) => f.endsWith(".md"));
    expect(Object.keys(pages).sort()).toEqual(content.map((f) => f.replace(/\.md$/, ".html")).sort());
  });

  test("publishes and links both advisory source guides", () => {
    for (const [slug, title] of [["sources", "Sources"], ["add-a-source", "How to add a source"]] as const) {
      const page = pages[`${slug}.html`];
      expect(page, slug).toBeDefined();
      expect(page).toContain(`<h1 id="${title.toLowerCase().replaceAll(" ", "-")}"`);
      expect(pages["quickstart.html"]).toContain(`href="${base}${slug}.html"`);
    }
    expect(pages["reference.html"]?.includes('href="./sources.html">Sources</a>'), "reference links to Sources").toBe(true);
    expect(pages["sources.html"]?.includes('href="./add-a-source.html">How to add a source</a>'), "Sources links to the contributor guide").toBe(true);
  });

  test("every internal link and anchor resolves", () => {
    const ids = (html: string) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
    const broken: string[] = [];
    for (const [name, html] of Object.entries(pages)) {
      for (const [, href] of html.matchAll(/<a\s[^>]*href="([^"]+)"/g)) {
        if (!href || /^(https?:|mailto:)/.test(href)) continue;
        if (href.startsWith("/") && !href.startsWith(base)) {
          broken.push(`${name}: ${href} (outside ${base})`);
          continue;
        }
        const [path, anchor] = href.split("#");
        let target = path === "" ? name : (path!.startsWith(base) ? path!.slice(base.length) : path!).replace(/^\.?\//, "");
        if (target === "") target = "index.html";
        if (target.startsWith("diagrams/") || /\.(txt|md)$/.test(target)) {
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
      expect(pages["quickstart.html"], p.slug).toContain(`href="${base}${p.slug}.html"`);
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

  test("every file a page asks for exists under the base, none at the root", () => {
    const asked = (ref: string, from: string) => {
      if (/^(https?:|mailto:|data:|#)/.test(ref) || ref === "") return null;
      if (ref.startsWith("//")) return `${from}: ${ref}`;
      if (ref.startsWith("/")) {
        if (!ref.startsWith(base)) return `${from}: ${ref} (outside ${base})`;
        const file = join(dist, ref.slice(base.length).split(/[?#]/)[0]!);
        return existsSync(file) || ref === base ? null : `${from}: ${ref} (no such file)`;
      }
      return null;
    };
    const bad: string[] = [];
    for (const [name, html] of Object.entries(pages)) {
      for (const [, ref] of html.matchAll(/<(?:link|script|img|iframe|source)\b[^>]*?\s(?:href|src)="([^"]*)"/g)) {
        const r = asked(ref!, name);
        if (r) bad.push(r);
      }
    }
    for (const css of readdirSync(join(dist, "assets")).filter((f) => f.endsWith(".css"))) {
      for (const [, ref] of readFileSync(join(dist, "assets", css), "utf8").matchAll(/url\(["']?([^)"']+)["']?\)/g)) {
        const r = asked(ref!, css);
        if (r) bad.push(r);
      }
    }
    expect(bad).toEqual([]);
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

  test("serves the install script of the repository, byte for byte", () => {
    expect(readFileSync(join(dist, "install.sh"))).toEqual(readFileSync(join(repoRoot, "install.sh")));
  });

  test("serves llms.txt, llms-full.txt and every page's markdown, under the base", () => {
    const txt = readFileSync(join(dist, "llms.txt"), "utf8");
    expect(txt.startsWith("# fastvuln\n")).toBe(true);
    const links = [...txt.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1]!);
    expect(links.length).toBe(docs().length + 1);
    for (const href of links) {
      expect(href.startsWith(base), href).toBe(true);
      expect(existsSync(join(dist, href.slice(base.length))), href).toBe(true);
    }
    const full = readFileSync(join(dist, "llms-full.txt"), "utf8");
    for (const p of docs()) {
      expect(txt).toContain(`(${base}${p.slug}.md): ${p.description}`);
      expect(full).toContain(`Source: ${base}${p.slug}.html`);
      expect(readFileSync(join(dist, `${p.slug}.md`), "utf8")).toStartWith(`# ${p.title}`);
    }
    expect(pages["index.html"]).toContain(`href="${base}llms.txt"`);
  });

  // Generic markers only; names of private systems stay out of the repository.
  // FASTVULN_BANNED_WORDS adds more, comma separated, from the environment.
  test("no private infrastructure", () => {
    const extra = (process.env.FASTVULN_BANNED_WORDS ?? "").split(",").map((w) => w.trim()).filter(Boolean);
    const banned = [/\bvps\b/i, /\.internal\b/i, ...extra.map((w) => new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"))];
    for (const [name, html] of Object.entries(pages)) for (const re of banned) expect(html, name).not.toMatch(re);
  });
});
}

suite("the built site", "/", join(root, "dist"), () => {});
suite("the built site under /fastvuln/", sub, join(root, "dist-fastvuln"), () => build(sub, "dist-fastvuln"));

test("publishing docs match the workflow's default ecosystems", () => {
  const workflow = readFileSync(join(repoRoot, ".github/workflows/build.yml"), "utf8");
  const defaults = workflow.match(/^\s+ECOSYSTEMS:.*vars\.FASTVULN_ECOSYSTEMS \|\| '([^']+)'/m)?.[1];
  expect(defaults).toBeDefined();
  const publish = readFileSync(join(root, "content/publish.md"), "utf8");
  expect(publish).toContain(`The default is \`${defaults}\`.`);
});

describe("the base setting", () => {
  test("is read from DOCS_BASE with a slash at each end", () => {
    expect(siteBase(undefined)).toBe("/");
    expect(siteBase("")).toBe("/");
    expect(siteBase("/")).toBe("/");
    expect(siteBase("fastvuln")).toBe("/fastvuln/");
    expect(siteBase("/fastvuln/")).toBe("/fastvuln/");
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
