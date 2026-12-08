// Compares `fastvuln scan --json` with `osv-scanner scan source --format json`
// on the same tree: per package version, the advisory ids each tool reports.
//
//   bun bench/compare/compare.ts <fastvuln.json> <osv-scanner.json> [timings.json]
//
// Prints a markdown report on stdout; exits 1 when the tools disagree on any
// package beyond the explained differences (see the notes printed with it).

type FvReport = {
  database: { status: string; built_at?: string; verified_at?: string };
  results: { ecosystem: string; name: string; version: string; verdict: string; reason?: string; findings?: { ids: string[]; aliases?: string[] }[] }[];
};
type OsvReport = {
  results: {
    source: { path: string };
    packages: { package: { name: string; version: string; ecosystem: string }; vulnerabilities?: { id: string; aliases?: string[] }[] }[];
  }[];
};

const [fvPath, osvPath, timingsPath] = process.argv.slice(2);
if (!fvPath || !osvPath) {
  console.error("usage: compare.ts <fastvuln.json> <osv-scanner.json> [timings.json]");
  process.exit(2);
}
const fv = (await Bun.file(fvPath).json()) as FvReport;
const osv = (await Bun.file(osvPath).json()) as OsvReport;

// PyPI names are case- and separator-insensitive; the tools spell them as
// their extractors found them.
const key = (eco: string, name: string, version: string) =>
  `${eco}\t${eco === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name}\t${version}`;

type Side = { ids: Set<string>; aliases: Set<string> };
const fvBy = new Map<string, Side>();
const unknown = new Map<string, string>();
for (const r of fv.results) {
  const k = key(r.ecosystem, r.name, r.version);
  const side = fvBy.get(k) ?? { ids: new Set(), aliases: new Set() };
  for (const f of r.findings ?? []) {
    f.ids.forEach((id) => side.ids.add(id));
    (f.aliases ?? []).forEach((a) => side.aliases.add(a));
  }
  fvBy.set(k, side);
  if (r.verdict === "unknown") unknown.set(k, r.reason ?? "");
}
const osvBy = new Map<string, Side>();
for (const res of osv.results ?? []) {
  for (const p of res.packages ?? []) {
    const k = key(p.package.ecosystem, p.package.name, p.package.version);
    const side = osvBy.get(k) ?? { ids: new Set(), aliases: new Set() };
    for (const v of p.vulnerabilities ?? []) {
      side.ids.add(v.id);
      (v.aliases ?? []).forEach((a) => side.aliases.add(a));
    }
    osvBy.set(k, side);
  }
}

// osv-scanner lists only packages with findings; fastvuln lists every
// package it checked. A package osv-scanner omits has no finding there.
const keys = [...new Set([...fvBy.keys(), ...osvBy.keys()])].sort();
let same = 0;
let bothClean = 0;
const rows: string[] = [];
const totals = { fvOnly: 0, osvOnly: 0, aliasOnly: 0, notScanned: 0 };
for (const k of keys) {
  const a = fvBy.get(k);
  const b = osvBy.get(k) ?? { ids: new Set<string>(), aliases: new Set<string>() };
  if (!a) {
    totals.notScanned++;
    rows.push(`| ${k.replaceAll("\t", " ")} | not extracted by fastvuln | ${[...b.ids].join(", ")} |`);
    continue;
  }
  // An id one tool reports and the other knows only as an alias of a
  // reported advisory is the same issue named differently.
  const fvOnly = [...a.ids].filter((id) => !b.ids.has(id) && !b.aliases.has(id));
  const osvOnly = [...b.ids].filter((id) => !a.ids.has(id) && !a.aliases.has(id));
  const aliasOnly = [...a.ids].filter((id) => !b.ids.has(id) && b.aliases.has(id)).length + [...b.ids].filter((id) => !a.ids.has(id) && a.aliases.has(id)).length;
  totals.aliasOnly += aliasOnly;
  if (fvOnly.length === 0 && osvOnly.length === 0) {
    same++;
    if (a.ids.size === 0 && b.ids.size === 0) bothClean++;
    continue;
  }
  totals.fvOnly += fvOnly.length;
  totals.osvOnly += osvOnly.length;
  rows.push(`| ${k.replaceAll("\t", " ")}${unknown.has(k) ? ` (unknown: ${unknown.get(k)})` : ""} | ${fvOnly.join(", ") || "—"} | ${osvOnly.join(", ") || "—"} |`);
}

const out: string[] = [];
out.push(`# fastvuln vs osv-scanner --offline`, "");
out.push(`fastvuln database: built ${fv.database.built_at ?? "?"}, status ${fv.database.status}.`, "");
out.push(`| | Count |`, `|---|---:|`);
out.push(`| package versions compared | ${keys.length} |`);
out.push(`| same advisories in both | ${same} (${same - bothClean} vulnerable, ${bothClean} clean) |`);
out.push(`| advisory ids only fastvuln reports | ${totals.fvOnly} |`);
out.push(`| advisory ids only osv-scanner reports | ${totals.osvOnly} |`);
out.push(`| ids one tool lists and the other has as an alias | ${totals.aliasOnly} |`);
out.push(`| packages only osv-scanner extracted | ${totals.notScanned} |`, "");
if (timingsPath) {
  const t = (await Bun.file(timingsPath).json()) as Record<string, string | number>;
  out.push(`| Cost | fastvuln | osv-scanner |`, `|---|---:|---:|`);
  for (const [label, [a, b]] of Object.entries(t as unknown as Record<string, [string, string]>)) out.push(`| ${label} | ${a} | ${b} |`);
  out.push("");
}
if (rows.length) {
  out.push(`## Differences`, "", `| Package | Only fastvuln | Only osv-scanner |`, `|---|---|---|`, ...rows, "");
}
console.log(out.join("\n"));
process.exit(rows.length ? 1 : 0);
