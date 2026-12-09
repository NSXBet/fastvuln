// mise run compare: fastvuln scan vs osv-scanner --offline on the same lockfiles,
// both with a database downloaded at the start of the run.
//
//   bun bench/compare/run.ts [workdir]
//
// The corpus is bench/compare/corpus (an npm lockfile and a requirements.txt
// pinned to old, vulnerable versions) plus this repository's go.mod.
// osv-scanner runs through mise, pinned; it downloads its own offline
// databases into the workdir.

import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const OSV_SCANNER = "osv-scanner@2.7.0";
const RUNS = 5;

const repo = resolve(import.meta.dir, "../..");
const work = resolve(process.argv[2] ?? mkdtempSync(join(tmpdir(), "fastvuln-compare-")));
const corpus = join(work, "corpus");
rmSync(corpus, { recursive: true, force: true });
cpSync(join(repo, "bench/compare/corpus"), corpus, { recursive: true });
mkdirSync(join(corpus, "go"), { recursive: true });
cpSync(join(repo, "go.mod"), join(corpus, "go/go.mod"));
cpSync(join(repo, "go.sum"), join(corpus, "go/go.sum"));
const fvCache = join(work, "fastvuln-cache");
const osvCache = join(work, "osv-scanner-cache");
rmSync(fvCache, { recursive: true, force: true });
rmSync(osvCache, { recursive: true, force: true });

async function run(cmd: string[], env: Record<string, string> = {}): Promise<{ ms: number; code: number; stdout: string; stderr: string }> {
  const start = performance.now();
  const p = Bun.spawn(cmd, { cwd: repo, env: { ...process.env, ...env }, stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { ms: performance.now() - start, code, stdout, stderr };
}
function must(r: { code: number; stderr: string }, what: string, ok = [0]) {
  if (!ok.includes(r.code)) throw new Error(`${what} exited ${r.code}: ${r.stderr.slice(-2000)}`);
}
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] ?? 0;
async function du(dir: string): Promise<string> {
  const r = await run(["du", "-sh", dir]);
  return r.stdout.split("\t")[0] ?? "?";
}

const fastvuln = join(work, "fastvuln");
console.error("building fastvuln");
must(await run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", fastvuln, join(repo, "../../apps/cli/cmd/fastvuln")]), "go build");
must(await run(["mise", "install", OSV_SCANNER]), "mise install");
const osv = join((await run(["mise", "where", OSV_SCANNER])).stdout.trim(), "osv-scanner");

console.error("downloading both databases");
const fvSync = await run([fastvuln, "sync", "--from", "osv", "--cache-dir", fvCache]);
must(fvSync, "fastvuln sync --from osv");
const osvArgs = ["scan", "source", "-r", "--offline-vulnerabilities", "--format", "json"];
const osvEnv = { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: osvCache };
const osvFirst = await run([osv, ...osvArgs, "--download-offline-databases", corpus], osvEnv);
must(osvFirst, "osv-scanner download", [0, 1]);

console.error(`scanning ${RUNS} times each`);
const fvMs: number[] = [];
const osvMs: number[] = [];
let fvOut = "";
let osvOut = "";
for (let i = 0; i < RUNS; i++) {
  const a = await run([fastvuln, "scan", "--json", "--cache-dir", fvCache, corpus]);
  must(a, "fastvuln scan", [0, 1]);
  fvMs.push(a.ms);
  fvOut = a.stdout;
  const b = await run([osv, ...osvArgs, corpus], osvEnv);
  must(b, "osv-scanner scan", [0, 1]);
  osvMs.push(b.ms);
  osvOut = b.stdout;
}
await Bun.write(join(work, "fastvuln.json"), fvOut);
await Bun.write(join(work, "osv-scanner.json"), osvOut);
const fmt = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`);
await Bun.write(
  join(work, "timings.json"),
  JSON.stringify({
    "database download + build (npm, PyPI, Go for fastvuln; what the corpus needs for osv-scanner)": [fmt(fvSync.ms), fmt(osvFirst.ms) + " (download + first scan)"],
    [`scan, median of ${RUNS}`]: [fmt(median(fvMs)), fmt(median(osvMs))],
    "database on disk": [await du(fvCache), await du(osvCache)],
  }),
);
const cmp = await run(["bun", join(repo, "bench/compare/compare.ts"), join(work, "fastvuln.json"), join(work, "osv-scanner.json"), join(work, "timings.json")]);
process.stdout.write(cmp.stdout);
console.error(`outputs in ${work}`);
process.exit(cmp.code);
