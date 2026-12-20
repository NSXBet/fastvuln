// The site for LLM agents, after the llms.txt convention (llmstxt.org):
// /llms.txt links every page with its description, grouped like the sidebar;
// /llms-full.txt is every page in one file; and each page is also served as
// plain markdown at /<page>.md. These are pure functions of the sources, so
// the tests can check them without a build.

export interface LlmsPage {
  slug: string;
  title: string;
  description: string;
  group: string;
  order: number;
}

export interface LlmsSite {
  title: string;
  description: string;
}

/** The pages in sidebar order: by group, then by `order`. */
export function inSidebarOrder<P extends LlmsPage>(pages: P[], groups: readonly string[]): P[] {
  return [...pages].sort((a, b) => groups.indexOf(a.group) - groups.indexOf(b.group) || a.order - b.order);
}

/**
 * A page as plain markdown for a reader without VitePress: no front matter,
 * no components or HTML comments, and `::: kind Title` containers as
 * quotes. Code blocks are kept as they are.
 */
export function pageMarkdown(src: string): string {
  const body = src.replace(/^---\n[\s\S]*?\n---\n/, "");
  const out: string[] = [];
  let fence = "";
  // The open container: its label, then its lines.
  let box: string[] | null = null;
  const emit = (line: string) => (box ? box.push(line) : out.push(line));
  const quote = (lines: string[]) => {
    const [label, first, ...rest] = lines;
    // The label leads the first line of prose; before a list, a table or
    // code it stays on a line of its own.
    const prose = first !== undefined && /^(?!```|~~~)[^\s|>#*+-]/.test(first) && !/^\d+[.)]\s/.test(first);
    const body = prose ? [`${label} ${first}`, ...rest] : [label!, ...(first === undefined ? [] : [first, ...rest])];
    return body.map((l) => (l === "" ? ">" : `> ${l}`));
  };
  for (const line of body.split("\n")) {
    const marker = /^\s*(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence) {
      if (marker && line.trim().startsWith(fence) && line.trim().replace(/[`~]/g, "") === "") fence = "";
      emit(line);
      continue;
    }
    if (marker) {
      fence = marker;
      emit(line);
      continue;
    }
    const open = /^:::\s*(\w+)\s*(.*)$/.exec(line);
    if (open && !box) {
      const label = open[2]!.trim() || open[1]!.charAt(0).toUpperCase() + open[1]!.slice(1);
      box = [`**${label}:**`];
      continue;
    }
    if (line.trim() === ":::" && box) {
      out.push(...quote(box));
      box = null;
      continue;
    }
    // A component on its own line (<Diagram ... />) and an HTML comment
    // mean nothing outside the site.
    if (/^\s*<[A-Z][\w-]*\b[^>]*\/>\s*$/.test(line) || /^\s*<!--.*-->\s*$/.test(line)) continue;
    emit(line);
  }
  if (box) out.push(...quote(box));
  return `${out.join("\n").replace(/\n{3,}/g, "\n\n").trim()}\n`;
}

/** /llms.txt: the project, then a link to every page's markdown, grouped like the sidebar. */
export function llmsTxt(site: LlmsSite, pages: LlmsPage[], groups: readonly string[], base: string): string {
  const lines = [
    `# ${site.title}`,
    "",
    `> ${site.description}`,
    "",
    `fastvuln is a CLI, a Go SDK and install hooks that check exact package versions (npm, PyPI, Go, Packagist) against local databases: OSV advisories (vulnerabilities and malware) and, on by default, the Aikido malware list for npm and PyPI. \`fastvuln sync\` downloads them; \`fastvuln check\` and \`fastvuln scan\` then answer offline. Each link below is the plain markdown of one page; every page in one file is [llms-full.txt](${base}llms-full.txt).`,
  ];
  const ordered = inSidebarOrder(pages, groups);
  for (const group of groups) {
    const inGroup = ordered.filter((p) => p.group === group);
    if (inGroup.length === 0) continue;
    lines.push("", `## ${group}`, "");
    for (const p of inGroup) lines.push(`- [${p.title}](${base}${p.slug}.md): ${p.description}`);
  }
  return `${lines.join("\n")}\n`;
}

/** /llms-full.txt: every page's markdown in sidebar order, each with its address under its title. */
export function llmsFull(
  site: LlmsSite,
  pages: LlmsPage[],
  groups: readonly string[],
  base: string,
  source: (slug: string) => string,
): string {
  const parts = inSidebarOrder(pages, groups).map((p) => {
    const md = pageMarkdown(source(p.slug));
    const [first, ...rest] = md.split("\n");
    return first?.startsWith("# ")
      ? [first, "", `Source: ${base}${p.slug}.html`, ...rest].join("\n")
      : `# ${p.title}\n\nSource: ${base}${p.slug}.html\n\n${md}`;
  });
  const head = `# ${site.title} documentation\n\n> ${site.description}\n\nEvery page of the documentation in one file, in the order of the site's sidebar. The index of the pages is [llms.txt](${base}llms.txt).\n`;
  return [head, ...parts].join("\n---\n\n");
}
