// Lucide icons (ISC), inlined at build time from lucide-static: no icon font
// and no request at runtime. They draw with currentColor and size with the
// font, so they follow the text and the theme.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const dir = join(dirname(require.resolve("lucide-static/package.json")), "icons");
const cache = new Map<string, string>();

/** The Lucide icon `name` as an inline, decorative SVG. */
export function icon(name: string): string {
  let svg = cache.get(name);
  if (svg === undefined) {
    svg = readFileSync(join(dir, `${name}.svg`), "utf8")
      .replace(/<!--[\s\S]*?-->/g, "")
      .replace(/\s*\n\s*/g, " ")
      .replace(/class="[^"]*"/, `class="icon" aria-hidden="true" focusable="false"`)
      .replace(/ width="24" height="24"/, "")
      .replace(/\s*\/>/g, "/>")
      .trim();
    cache.set(name, svg);
  }
  return svg;
}
