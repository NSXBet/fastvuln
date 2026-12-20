#!/usr/bin/env bun
// Draws the artwork of the README: the banner, a card per section and the
// diagrams of "How it works", each in a light and a dark version, into
// docs/assets (or the directory given with --out).
//
// Every SVG stands alone on GitHub, which shows a README image without its
// fonts or scripts: text is drawn as glyph outlines (<defs><path id="gN">
// used through <use>), the words are in role="img", aria-label and <title>.
// The fonts are the docs site's own, from @fontsource; the colours are its
// Hallmark "Cobalt" tokens, read from tokens.css and converted to hex. The
// output depends only on those inputs, so scripts/test/readme-assets.test.ts
// can regenerate it and compare.
import opentype, { type Font, type Glyph } from "opentype.js";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const repo = join(import.meta.dir, "..");
const docsWeb = join(repo, "apps", "docs-web");

// ---------------------------------------------------------------- colours

// oklch reads `oklch(L% C h)` and returns the sRGB hex, clamped to the gamut.
export function oklch(l: number, c: number, h: number): string {
  const a = c * Math.cos((h * Math.PI) / 180);
  const b = c * Math.sin((h * Math.PI) / 180);
  const l_ = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m_ = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s_ = (l - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const lin = [
    4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_,
    -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_,
    -0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_,
  ];
  return `#${lin
    .map((x) => {
      const v = x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055;
      return Math.round(Math.min(1, Math.max(0, v)) * 255)
        .toString(16)
        .padStart(2, "0");
    })
    .join("")}`;
}

// mix moves hex colour a toward b by t (0 to 1), channel by channel.
function mix(a: string, b: string, t: number): string {
  const ch = (h: string, i: number) => parseInt(h.slice(1 + 2 * i, 3 + 2 * i), 16);
  return `#${[0, 1, 2]
    .map((i) =>
      Math.round(ch(a, i) + (ch(b, i) - ch(a, i)) * t)
        .toString(16)
        .padStart(2, "0"),
    )
    .join("")}`;
}

// tokens reads the opaque --color-* tokens of one block of tokens.css.
function tokens(css: string, selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`tokens.css has no ${selector} block`);
  const block = css.slice(start, css.indexOf("}", start));
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--color-([a-z0-9-]+):\s*oklch\(([\d.]+)%\s+([\d.]+)\s+([\d.]+)\)/g)) {
    out[m[1]!] = oklch(Number(m[2]) / 100, Number(m[3]), Number(m[4]));
  }
  return out;
}

export type Palette = {
  name: "light" | "dark";
  bg: string; // the card
  bg2: string; // boxes on the card
  stroke: string; // the card's edge and the boxes'
  grid: string; // the faint grid
  ink: string;
  ink2: string;
  muted: string;
  accent: string;
  accentSoft: string;
  onStatus: string; // a digit on a status colour
  ok: string;
  warn: string;
  bad: string;
};

export function palettes(css: string): Palette[] {
  const root = tokens(css, ":root");
  const dark = tokens(css, ".dark");
  const t = (set: Record<string, string>, name: string) => {
    const v = set[name];
    if (!v) throw new Error(`tokens.css has no --color-${name}`);
    return v;
  };
  return [
    {
      name: "light",
      bg: t(root, "paper"),
      bg2: t(root, "paper-2"),
      stroke: t(root, "rule-2"),
      grid: mix(t(root, "rule"), t(root, "paper"), 0.45),
      ink: t(root, "ink"),
      ink2: t(root, "ink-2"),
      muted: t(root, "muted"),
      accent: t(root, "accent"),
      accentSoft: t(root, "accent-soft"),
      onStatus: t(root, "graphite"),
      ok: t(root, "ok"),
      warn: t(root, "warn"),
      bad: t(root, "bad"),
    },
    {
      // The site's graphite band: the dark surface it already uses on a light
      // page, with the dark theme's rules for the boxes.
      name: "dark",
      bg: t(root, "graphite"),
      bg2: t(root, "graphite-2"),
      stroke: t(root, "graphite-rule"),
      grid: t(dark, "rule"),
      ink: t(root, "on-graphite"),
      ink2: t(dark, "ink-2"),
      muted: t(root, "on-graphite-muted"),
      accent: t(root, "accent-on-graphite"),
      accentSoft: t(dark, "accent-soft"),
      onStatus: t(root, "graphite"),
      ok: t(root, "ok"),
      warn: t(root, "warn"),
      bad: t(root, "bad"),
    },
  ];
}

// ------------------------------------------------------------------ fonts

const FONTS = {
  display500: ["space-grotesk", "500"],
  display600: ["space-grotesk", "600"],
  body400: ["inter", "400"],
  body500: ["inter", "500"],
  body600: ["inter", "600"],
  mono400: ["jetbrains-mono", "400"],
  mono500: ["jetbrains-mono", "500"],
} as const;
export type FontKey = keyof typeof FONTS;

// loadFonts reads the latin .woff files of the docs site's @fontsource
// packages, found through each package's own entry point.
export function loadFonts(): Record<FontKey, Font> {
  const out = {} as Record<FontKey, Font>;
  for (const [key, [pkg, weight]] of Object.entries(FONTS) as [FontKey, readonly [string, string]][]) {
    const entry = Bun.resolveSync(`@fontsource/${pkg}`, join(docsWeb, "package.json"));
    const file = join(dirname(entry), "files", `${pkg}-latin-${weight}-normal.woff`);
    const buf = readFileSync(file);
    out[key] = opentype.parse(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer);
  }
  return out;
}

// ------------------------------------------------------------- the canvas

// n prints a coordinate: two decimals at most, no trailing zeros.
const n = (v: number) => {
  const r = Math.round(v * 100) / 100;
  return Object.is(r, -0) ? "0" : String(r);
};

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

type TextOpts = {
  font: FontKey;
  size: number;
  fill: string;
  anchor?: "start" | "middle" | "end";
  tracking?: number; // extra space between letters, in px
};

type Run = { text: string } & Omit<TextOpts, "anchor">;

class Canvas {
  private body: string[] = [];
  private defs: string[] = [];
  private ids = new Map<string, string>();

  constructor(
    readonly fonts: Record<FontKey, Font>,
    readonly c: Palette,
    readonly w: number,
    readonly h: number,
    readonly label: string,
  ) {}

  // glyphs lays a string out in font units: each glyph with its pen position.
  private glyphs(text: string, font: FontKey, size: number, tracking = 0) {
    const f = this.fonts[font];
    const scale = size / f.unitsPerEm;
    const out: { g: Glyph; x: number }[] = [];
    let x = 0;
    let prev: Glyph | undefined;
    for (const ch of text) {
      const g = f.charToGlyph(ch);
      if (g.index === 0) throw new Error(`${font} has no glyph for ${JSON.stringify(ch)} in ${JSON.stringify(text)}`);
      if (prev) x += f.getKerningValue(prev, g) + tracking / scale;
      out.push({ g, x });
      x += g.advanceWidth ?? 0;
      prev = g;
    }
    return { out, width: x * scale, scale };
  }

  measure(text: string, font: FontKey, size: number, tracking = 0): number {
    return this.glyphs(text, font, size, tracking).width;
  }

  private glyphId(font: FontKey, g: Glyph): string | undefined {
    const key = `${font}:${g.index}`;
    const known = this.ids.get(key);
    if (known !== undefined) return known || undefined;
    const d = g.path.commands
      .map((c) => {
        const r = Math.round;
        switch (c.type) {
          case "M":
          case "L":
            return `${c.type}${r(c.x)} ${r(c.y)}`;
          case "Q":
            return `Q${r(c.x1)} ${r(c.y1)} ${r(c.x)} ${r(c.y)}`;
          case "C":
            return `C${r(c.x1)} ${r(c.y1)} ${r(c.x2)} ${r(c.y2)} ${r(c.x)} ${r(c.y)}`;
          case "Z":
            return "Z";
        }
      })
      .join("");
    if (!d) {
      this.ids.set(key, "");
      return undefined;
    }
    const id = `g${this.defs.length}`;
    this.defs.push(`<path id="${id}" d="${d}"/>`);
    this.ids.set(key, id);
    return id;
  }

  // text draws one line and returns its width. y is the baseline.
  text(text: string, x: number, y: number, o: TextOpts): number {
    return this.runs([{ text, ...o }], x, y, o.anchor);
  }

  // runs draws differently styled pieces of one line, one after another.
  runs(runs: Run[], x: number, y: number, anchor: TextOpts["anchor"] = "start"): number {
    const laid = runs.map((r) => ({ r, ...this.glyphs(r.text, r.font, r.size, r.tracking) }));
    const total = laid.reduce((s, l) => s + l.width, 0);
    let pen = anchor === "middle" ? x - total / 2 : anchor === "end" ? x - total : x;
    for (const l of laid) {
      const uses = l.out
        .map(({ g, x: gx }) => {
          const id = this.glyphId(l.r.font, g);
          return id ? `<use href="#${id}"${gx ? ` x="${Math.round(gx)}"` : ""}/>` : "";
        })
        .join("");
      if (uses) {
        const s = Number(l.scale.toPrecision(5));
        this.body.push(`<g fill="${l.r.fill}" transform="translate(${n(pen)} ${n(y)}) scale(${s} ${-s})">${uses}</g>`);
      }
      pen += l.width;
    }
    return total;
  }

  add(svg: string) {
    this.body.push(svg);
  }

  rect(x: number, y: number, w: number, h: number, o: { fill?: string; stroke?: string; rx?: number; dash?: boolean }) {
    this.add(
      `<rect x="${n(x)}" y="${n(y)}" width="${n(w)}" height="${n(h)}"${o.rx ? ` rx="${o.rx}"` : ""} fill="${o.fill ?? "none"}"${
        o.stroke ? ` stroke="${o.stroke}"` : ""
      }${o.dash ? ` stroke-dasharray="5 5"` : ""}/>`,
    );
  }

  line(d: string, stroke: string, width = 1.5, dash = false) {
    this.add(`<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${width}"${dash ? ` stroke-dasharray="5 4"` : ""}/>`);
  }

  // arrow draws a straight line from (x1, y1) to (x2, y2), with its head at
  // the end.
  arrow(x1: number, y1: number, x2: number, y2: number, color: string, dash = false) {
    const a = Math.atan2(y2 - y1, x2 - x1);
    const len = 9;
    const bx = x2 - Math.cos(a) * len;
    const by = y2 - Math.sin(a) * len;
    this.line(`M${n(x1)} ${n(y1)}L${n(bx)} ${n(by)}`, color, 1.6, dash);
    const px = Math.sin(a) * 4.5;
    const py = -Math.cos(a) * 4.5;
    this.add(`<path d="M${n(x2)} ${n(y2)}L${n(bx + px)} ${n(by + py)}L${n(bx - px)} ${n(by - py)}Z" fill="${color}"/>`);
  }

  // tick draws the check mark of the brand mark, s px wide, from (x, y) at
  // its top left.
  tick(x: number, y: number, s: number, color: string, width = 2) {
    const k = s / 7;
    this.line(`M${n(x)} ${n(y + 3 * k)}L${n(x + 2.4 * k)} ${n(y + 5.4 * k)}L${n(x + 7 * k)} ${n(y + 0.2 * k)}`, color, width);
  }

  // mark draws the brand mark (the site's favicon: a check inside brackets),
  // s px square, from (x, y).
  mark(x: number, y: number, s: number) {
    const k = s / 20;
    const p = (px: number, py: number) => `${n(x + px * k)} ${n(y + py * k)}`;
    this.line(`M${p(6, 3)}H${n(x + 3 * k)}V${n(y + 17 * k)}H${n(x + 6 * k)}M${p(14, 3)}H${n(x + 17 * k)}V${n(y + 17 * k)}H${n(x + 14 * k)}`, this.c.ink, 1.8 * k);
    this.add(
      `<path d="M${p(6.5, 10.2)}L${p(8.9, 12.6)}L${p(13.5, 7.4)}" fill="none" stroke="${this.c.accent}" stroke-width="${n(2 * k)}" stroke-linecap="square"/>`,
    );
  }

  // frame draws the card: rounded, with a faint grid of 48 px squares.
  frame() {
    const { w, h, c } = this;
    const grid: string[] = [];
    for (let x = 48; x < w; x += 48) grid.push(`M${x} 0V${h}`);
    for (let y = 48; y < h; y += 48) grid.push(`M0 ${y}H${w}`);
    this.add(`<rect x="0.5" y="0.5" width="${w - 1}" height="${h - 1}" rx="16" fill="${c.bg}" stroke="${c.stroke}"/>`);
    this.add(`<path d="${grid.join("")}" fill="none" stroke="${c.grid}" stroke-width="1" clip-path="url(#card)"/>`);
  }

  toString(): string {
    const { w, h } = this;
    const label = esc(this.label);
    return (
      `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${label}">` +
      `<title>${label}</title>` +
      `<defs><clipPath id="card"><rect x="1" y="1" width="${w - 2}" height="${h - 2}" rx="15"/></clipPath>${this.defs.join("")}</defs>` +
      `${this.body.join("")}</svg>\n`
    );
  }
}

// ------------------------------------------------------------------ pieces

// chip draws a rounded label and returns its width.
function chip(cv: Canvas, text: string, x: number, y: number, o: { font?: FontKey; size?: number; fill?: string; bg?: string; stroke?: string }) {
  const font = o.font ?? "mono400";
  const size = o.size ?? 17;
  const w = cv.measure(text, font, size) + 26;
  const h = size + 18;
  cv.rect(x, y, w, h, { fill: o.bg ?? cv.c.bg, stroke: o.stroke ?? cv.c.stroke, rx: h / 2 });
  cv.text(text, x + 13, y + h / 2 + size * 0.36, { font, size, fill: o.fill ?? cv.c.ink2 });
  return w;
}

// verdict draws an exit code tile with its meaning and returns the width.
function verdict(cv: Canvas, code: string, meaning: string, color: string, x: number, y: number, size = 19) {
  const box = size + 17;
  cv.rect(x, y, box, box, { fill: color, rx: 7 });
  cv.text(code, x + box / 2, y + box / 2 + size * 0.36, { font: "mono500", size: size + 1, fill: cv.c.onStatus, anchor: "middle" });
  const w = cv.text(meaning, x + box + 12, y + box / 2 + size * 0.36, { font: "body500", size, fill: cv.c.ink });
  return box + 12 + w;
}

// node draws a box with a title and sub-lines.
function node(
  cv: Canvas,
  x: number,
  y: number,
  w: number,
  h: number,
  title: string,
  sub: string[],
  you = false,
) {
  const { c } = cv;
  cv.rect(x, y, w, h, { fill: you ? c.accentSoft : c.bg2, stroke: you ? c.accent : c.stroke, rx: 8 });
  cv.text(title, x + 16, y + 31, { font: "body600", size: 19, fill: c.ink });
  sub.forEach((s, i) => cv.text(s, x + 16, y + 56 + i * 21, { font: "body400", size: 16, fill: c.muted }));
}

// nodeWidth is the width a node needs for its title and sub-lines.
function nodeWidth(cv: Canvas, title: string, sub: string[]) {
  return Math.ceil(Math.max(cv.measure(title, "body600", 19), ...sub.map((s) => cv.measure(s, "body400", 16))) + 34);
}

// region draws a dashed trust boundary with its label.
function region(cv: Canvas, x: number, y: number, w: number, h: number, label: string) {
  cv.rect(x, y, w, h, { stroke: cv.c.stroke, rx: 12, dash: true });
  cv.text(label, x + 16, y + 26, { font: "mono500", size: 14, fill: cv.c.muted, tracking: 1.2 });
}

// header draws the crumb and the heading of a diagram, and returns the y
// below them.
function header(cv: Canvas, crumb: string, heading: string, lede: string[]) {
  const { c } = cv;
  cv.mark(48, 34, 22);
  cv.text(`fastvuln  /  ${crumb}`, 82, 52, { font: "mono400", size: 16, fill: c.muted });
  cv.text(heading, 48, 104, { font: "display600", size: 36, fill: c.ink, tracking: -0.4 });
  lede.forEach((l, i) => cv.text(l, 48, 142 + i * 27, { font: "body400", size: 18, fill: c.ink2 }));
  return 142 + lede.length * 27;
}

// ------------------------------------------------------------------ assets

type Asset = { name: string; w: number; h: number; label: string; draw: (cv: Canvas) => void };

const BANNER_LABEL =
  "fastvuln: check the version before it installs. Exact versions, checked offline against OSV and a malware feed, at install, in CI and from your code. " +
  "Reads package-lock.json, bun.lock, pnpm-lock.yaml and yarn.lock for npm; uv.lock, poetry.lock and pinned requirements.txt for PyPI; go.mod for Go; composer.lock for PHP. " +
  "The exit code is the verdict: 0 clean, 1 vulnerable or malicious, 2 no answer.";

const banner: Asset = {
  name: "banner-hero",
  w: 1200,
  h: 600,
  label: BANNER_LABEL,
  draw(cv) {
    const { c, w } = cv;
    // Mark and wordmark, centred together.
    const word = cv.measure("fastvuln", "display600", 92, -1.5);
    const markS = 70;
    const gap = 22;
    const left = (w - (markS + gap + word)) / 2;
    cv.mark(left, 70, markS);
    cv.text("fastvuln", left + markS + gap, 134, { font: "display600", size: 92, fill: c.ink, tracking: -1.5 });

    cv.runs(
      [
        { text: "Check the version ", font: "display500", size: 46, fill: c.ink, tracking: -0.4 },
        { text: "before it installs.", font: "display500", size: 46, fill: c.accent, tracking: -0.4 },
      ],
      w / 2,
      214,
      "middle",
    );
    cv.text("Exact versions, checked offline against OSV and a malware feed:", w / 2, 262, {
      font: "body400",
      size: 22,
      fill: c.ink2,
      anchor: "middle",
    });
    cv.text("at install, in CI and from your code.", w / 2, 294, { font: "body400", size: 22, fill: c.ink2, anchor: "middle" });

    cv.line(`M${w / 2 - 36} 332H${w / 2 + 36}`, c.stroke, 2);

    // The lockfiles, one row per ecosystem group.
    const label = (text: string, x: number, y: number) =>
      cv.text(text, x, y, { font: "mono500", size: 15, fill: c.muted, tracking: 1.4, anchor: "middle" });
    label("LOCKFILES IT READS", w / 2, 376);
    const rows: [string, string[]][][] = [
      [["npm", ["package-lock.json", "bun.lock", "pnpm-lock.yaml", "yarn.lock"]]],
      [
        ["PyPI", ["uv.lock", "poetry.lock", "requirements.txt"]],
        ["Go", ["go.mod"]],
        ["PHP", ["composer.lock"]],
      ],
    ];
    rows.forEach((groups, r) => {
      const y = 394 + r * 48;
      const tagW = (t: string) => cv.measure(t, "mono500", 16) + 10;
      const chipW = (t: string) => cv.measure(t, "mono400", 17) + 26;
      const groupW = (g: [string, string[]]) => tagW(g[0]) + g[1].reduce((s, f) => s + chipW(f) + 8, 0) - 8;
      const total = groups.reduce((s, g) => s + groupW(g), 0) + (groups.length - 1) * 28;
      let x = (w - total) / 2;
      for (const g of groups) {
        cv.text(g[0], x, y + 23.5, { font: "mono500", size: 16, fill: c.accent });
        x += tagW(g[0]);
        for (const f of g[1]) x += chip(cv, f, x, y, {}) + 8;
        x += 20;
      }
    });

    // The exit code.
    label("THE EXIT CODE IS THE VERDICT", w / 2, 520);
    const codes: [string, string, string][] = [
      ["0", "clean", c.ok],
      ["1", "vulnerable or malicious", c.bad],
      ["2", "no answer", c.warn],
    ];
    const sizes = codes.map(([, m]) => 36 + 12 + cv.measure(m, "body500", 19));
    const total = sizes.reduce((s, v) => s + v, 0) + 40 * (codes.length - 1);
    let x = (w - total) / 2;
    codes.forEach(([code, meaning, color], i) => {
      verdict(cv, code, meaning, color, x, 538);
      x += sizes[i]! + 40;
    });
  },
};

// The README's sections: [file, heading, crumb].
const SECTIONS: [string, string, string][] = [
  ["what-it-does", "What it does", "check · scan"],
  ["install", "Install", "install.sh · mise · npm · go install"],
  ["protect-installs", "Protect installs", "Bun · pnpm · npm · uv · Poetry · Composer · pip"],
  ["gate-ci", "Gate CI", "scan --strict --sync ."],
  ["freshness", "Keep the database fresh", "sync · service · status"],
  ["use-from-code", "Use it from code", "Go SDK · TypeScript client"],
  ["development", "Development", "mise run ci"],
  ["how-it-works", "How it works", "the engine · data path"],
  ["license", "License", "MIT"],
];

const sections: Asset[] = SECTIONS.map(([file, heading, crumb]) => ({
  name: `section-${file}`,
  w: 960,
  h: 168,
  label: `${heading}: fastvuln / ${crumb}`,
  draw(cv) {
    const { c, w } = cv;
    const text = `fastvuln  /  ${crumb}`;
    const tw = cv.measure(text, "mono400", 17);
    const left = (w - (22 + 14 + tw)) / 2;
    cv.mark(left, 36, 22);
    cv.text(text, left + 36, 53, { font: "mono400", size: 17, fill: c.muted });
    cv.text(heading, w / 2, 122, { font: "display600", size: 48, fill: c.ink, anchor: "middle", tracking: -0.6 });
  },
}));

const dataPath: Asset = {
  name: "diagram-data-path",
  w: 1200,
  h: 668,
  label:
    "The fastvuln data path. OSV (GHSA, PyPA, OpenSSF) feeds the publisher, fastvuln-build, which runs a full build daily and a delta every 10 minutes, " +
    "refuses a shrink over 2% and an older cursor, and publishes bundles to a stream: an OCI tag or an S3 prefix. Who can write the stream decides what is published. " +
    "On your machine, fastvuln sync runs every 10 minutes and at install, downloads a changed bundle, checks its sha256 and size and every file's hash, " +
    "and swaps it atomically into the local, memory-mapped database. The CI gate (scan --strict), the install hooks and the Go SDK answer from that database, offline, " +
    "and refuse one older than --max-age, 2 hours.",
  draw(cv) {
    const { c } = cv;
    const top = header(cv, "how it works", "OSV, a publisher, your disk. Every download is checked.", [
      "Work happens once, upstream. What reaches your machine is verified before it can answer,",
      "and nothing after the sync touches the network.",
    ]);
    const y0 = top + 36; // the regions' top
    const ny = y0 + 50; // the first row of nodes
    const nh = 84;
    const pad = 20; // between a region's edge and its nodes

    // The upstream row, each node sized to its text, then spread so the
    // database ends a region's padding before the card's right margin.
    const row: [string, string[], boolean?][] = [
      ["OSV", ["GHSA, PyPA,", "OpenSSF"]],
      ["fastvuln-build", ["full daily,", "delta every 10 min"]],
      ["Stream", ["OCI tag or", "S3 prefix"]],
      ["fastvuln sync", ["every 10 min,", "at install"]],
      ["Local database", ["memory-mapped,", "atomic swap"], true],
    ];
    const widths = row.map(([t, s]) => nodeWidth(cv, t, s));
    const consumers: [string, string][] = [
      ["scan --strict", "the CI gate"],
      ["installs", "Bun, pnpm, uv…"],
      ["Go SDK", "your tool"],
    ];
    const cw = consumers.map(([t, s]) => nodeWidth(cv, t, [s]));
    const sum = (v: number[]) => v.reduce((a, b) => a + b, 0);

    // Your machine's region is as wide as its widest row, and ends at the
    // right margin; the upstream nodes share what is left.
    const bW = Math.max(sum(cw) + 2 * 16, widths[3]! + widths[4]! + 40) + 2 * pad;
    const bL = 1152 - bW;
    const aR = bL - 28;
    const unit = (aR - pad - 48 - widths[0]! - widths[1]! - widths[2]!) / 3;
    const xs = [48, 48 + widths[0]! + 2 * unit, aR - pad - widths[2]!, bL + pad, 1152 - pad - widths[4]!];
    const at = (i: number) => ({ x: xs[i]!, w: widths[i]! });
    const aL = at(1).x - pad;
    region(cv, aL, y0, aR - aL, 236, "WHO CAN WRITE THE STREAM");
    region(cv, bL, y0, 1152 - bL, 414, "YOUR MACHINE · OFFLINE AFTER SYNC");

    row.forEach(([t, s, you], i) => node(cv, at(i).x, ny, at(i).w, nh, t, s, you));
    const mid = ny + nh / 2;
    for (let i = 0; i < row.length - 1; i++) cv.arrow(at(i).x + at(i).w, mid, at(i + 1).x - 2, mid, c.accent);

    // What each step checks, under it.
    const note = (lines: string[], x: number, y: number, ticked: boolean) =>
      lines.forEach((l, i) => {
        if (ticked) cv.tick(x, y + i * 24 - 12, 12, c.accent, 2);
        cv.text(l, x + (ticked ? 20 : 0), y + i * 24, { font: "mono400", size: 15, fill: ticked ? c.ink2 : c.muted });
      });
    const ny2 = ny + nh + 34;
    note(["refuses a 2% shrink", "and an older cursor"], at(1).x + 2, ny2, false);
    note(["sha256 + size", "per-file hash"], at(3).x + 2, ny2, true);
    note(["--max-age 2h"], at(4).x + 2, ny2, true);

    // Fan-out from the database to what reads it.
    const cgap = (bW - 2 * pad - sum(cw)) / (consumers.length - 1);
    const by = ny + nh + 98; // the bus
    const cy = by + 40; // the consumers' top
    const dbx = at(4).x + at(4).w / 2;
    const cxs: number[] = [];
    let cx = bL + pad;
    for (const wd of cw) {
      cxs.push(cx);
      cx += wd + cgap;
    }
    const centre = (i: number) => cxs[i]! + cw[i]! / 2;
    cv.line(`M${n(dbx)} ${ny + nh + 50}V${by}M${n(centre(0))} ${by}H${n(centre(cw.length - 1))}`, c.stroke, 1.6);
    consumers.forEach(([t, s], i) => {
      cv.arrow(centre(i), by, centre(i), cy - 2, c.stroke);
      node(cv, cxs[i]!, cy, cw[i]!, 70, t, [s]);
    });

    // The publisher and trust notes, in the space under the upstream half.
    const ty = y0 + 276;
    const facts: [string, string[]][] = [
      ["Publisher", ["Full build daily, delta every", "10 minutes. Stamps verified_at", "on every run."]],
      ["Trust", ["Who can write the stream decides", "what is published. After sync,", "every lookup is local."]],
    ];
    const colW = (bL - 48 - 32) / 2;
    facts.forEach(([t, lines], i) => {
      const fx = 48 + i * (colW + 32);
      cv.text(t.toUpperCase(), fx, ty, { font: "mono500", size: 14, fill: c.accent, tracking: 1.2 });
      lines.forEach((l, j) => cv.text(l, fx, ty + 30 + j * 24, { font: "body400", size: 16, fill: c.ink2 }));
    });
  },
};

const lookup: Asset = {
  name: "diagram-lookup",
  w: 1200,
  h: 710,
  label:
    "One lookup. fastvuln check npm lodash 4.17.20 asks the npm shard. Step 1: the MARISA trie in fst.bin maps the package name to a key ID, " +
    "and the table of row ends after it gives that ID's row in ranges.bin; a name it does not hold has no advisories, so the answer is clean. Step 2: ranges.bin holds the package's vulnerable ranges, " +
    "each with its boundaries in versions.dict and its advisory in advisories.dict. Step 3: the exact version is compared with each range, in the ecosystem's version order: inside one is vulnerable, " +
    "exit 1; inside none is clean, exit 0. Sub-microsecond per query, no I/O, no locks. Each shard is one memory-mapped bundle: manifest.json, fst.bin, ranges.bin, " +
    "versions.dict and advisories.dict.",
  draw(cv) {
    const { c } = cv;
    const top = header(cv, "how it works", "Find the name once, then judge the exact version.", [
      "Each ecosystem is a shard: one memory-mapped bundle. Sub-µs per query, no I/O, no locks.",
    ]);

    // The query.
    const qy = top + 30;
    const qw = chip(cv, "fastvuln check npm lodash 4.17.20", 48, qy, { font: "mono500", size: 17, fill: c.ink, bg: c.bg2 });
    cv.text("asks the npm shard", 48 + qw + 16, qy + 23.5, { font: "body400", size: 16, fill: c.muted });

    // The three steps.
    const sy = qy + 76;
    const sh = 150;
    const steps: [number, number, string, string, string[]][] = [
      [48, 316, "1", "fst.bin", ["MARISA trie: the package name", "to a key ID, then that ID's", "row end, in the same file"]],
      [412, 316, "2", "ranges.bin row id", ["the package's vulnerable ranges:", "bounds in versions.dict,", "advisory in advisories.dict"]],
      [776, 376, "3", "compare the exact version", ["with each range, by the", "ecosystem's version order"]],
    ];
    steps.forEach(([x, wd, num, title, lines], i) => {
      cv.rect(x, sy, wd, sh, { fill: c.bg2, stroke: c.stroke, rx: 8 });
      cv.add(`<circle cx="${x + 30}" cy="${sy + 30}" r="14" fill="${c.accent}"/>`);
      cv.text(num, x + 30, sy + 36, { font: "mono500", size: 16, fill: c.bg, anchor: "middle" });
      cv.text(title, x + 56, sy + 36, { font: "mono500", size: 17, fill: c.ink });
      lines.forEach((l, j) => cv.text(l, x + 20, sy + 76 + j * 24, { font: "body400", size: 16, fill: c.ink2 }));
      if (i > 0) cv.arrow(x - 44 + 6, sy + sh / 2, x - 2, sy + sh / 2, c.accent);
    });

    // Where each step can end.
    const vy = sy + sh + 28;
    const drop = (x: number, dash: boolean) => cv.line(`M${x} ${sy + sh}V${vy + 20}`, c.stroke, 1.6, dash);
    drop(68 + 17, true);
    cv.text("name not in the trie", 100, vy + 8, { font: "body400", size: 16, fill: c.muted });
    verdict(cv, "0", "clean, no advisories", c.ok, 68, vy + 20, 17);
    drop(796 + 17, false);
    verdict(cv, "1", "in a range: vulnerable", c.bad, 796, vy + 20, 17);
    verdict(cv, "0", "in none: clean", c.ok, 796, vy + 66, 17);

    // The bundle.
    const by = vy + 136;
    cv.text("ONE SHARD'S BUNDLE", 48, by, { font: "mono500", size: 14, fill: c.muted, tracking: 1.2 });
    const files: [string, string][] = [
      ["manifest.json", "cursor, sizes, checksums"],
      ["fst.bin", "trie + row ends"],
      ["ranges.bin", "ranges per package"],
      ["versions.dict", "front-coded versions"],
      ["advisories.dict", "front-coded IDs"],
    ];
    const fw = (1104 - 4 * 10) / 5;
    files.forEach(([f, d], i) => {
      const x = 48 + i * (fw + 10);
      const hot = f === "fst.bin" || f === "ranges.bin";
      cv.rect(x, by + 14, fw, 64, { fill: hot ? c.accentSoft : c.bg2, stroke: hot ? c.accent : c.stroke, rx: 6 });
      cv.text(f, x + 14, by + 40, { font: "mono500", size: 16, fill: c.ink });
      cv.text(d, x + 14, by + 64, { font: "body400", size: 15, fill: c.muted });
    });
  },
};

export const ASSETS: Asset[] = [banner, ...sections, dataPath, lookup];

// render draws every asset in both themes: file name → SVG.
export function render(): Map<string, string> {
  const css = readFileSync(join(docsWeb, ".vitepress", "theme", "tokens.css"), "utf8");
  const fonts = loadFonts();
  const out = new Map<string, string>();
  for (const a of ASSETS) {
    for (const p of palettes(css)) {
      const cv = new Canvas(fonts, p, a.w, a.h, a.label);
      cv.frame();
      a.draw(cv);
      out.set(`${a.name}-${p.name}.svg`, cv.toString());
    }
  }
  return out;
}

if (import.meta.main) {
  const i = process.argv.indexOf("--out");
  const dir = i > 0 ? process.argv[i + 1]! : join(repo, "docs", "assets");
  mkdirSync(dir, { recursive: true });
  for (const [name, svg] of render()) writeFileSync(join(dir, name), svg);
  console.log(`Wrote ${ASSETS.length * 2} SVGs to ${dir}`);
}
