import { icon } from "./icons.ts";
// The landing page: a code hero, then the data path as one diagram (where
// trust is checked), the ways in, what the answers guarantee, and the
// security rules in the one dark band.

const terminal = `<figure class="term" aria-label="A real fastvuln session">
  <figcaption class="term__cap"><span>terminal</span><span>OSV data, 2026-12-08</span></figcaption>
<pre><span class="p">$ </span><span class="c">fastvuln sync --from-osv --ecosystems npm,PyPI,Go</span>
<span class="dim">osv: installed, shards Go,PyPI,npm, verified 0s ago</span>
<span class="p">$ </span><span class="c typed" data-type>fastvuln check npm flatmap-stream 0.1.1</span>
npm flatmap-stream@0.1.1: <span class="bad">vulnerable</span>
  <span class="bad">malware</span> unknown MAL-2025-20690
  vuln <span class="warn">critical</span> GHSA-mh6f-8j2x-4483
  vuln <span class="warn">critical</span> GHSA-9x64-5r7x-2q53
<span class="p">$ </span><span class="c">echo $?</span>
<span class="bad">1</span>
<span class="p">$ </span><span class="c">fastvuln check npm lodash 4.18.1 &amp;&amp; echo clean</span>
npm lodash@4.18.1: <span class="ok">not vulnerable</span>
clean</pre>
</figure>`;

function node(x: number, y: number, w: number, title: string, sub: string, you = false): string {
  return `<g class="node${you ? " node--you" : ""}"><rect x="${x}" y="${y}" width="${w}" height="58" rx="6"/><text class="t" x="${x + 14}" y="${y + 25}">${title}</text><text class="s" x="${x + 14}" y="${y + 44}">${sub}</text></g>`;
}

const map = `<div class="map" data-reveal-map>
<svg viewBox="0 0 1110 370" role="img" aria-labelledby="map-title map-desc">
  <title id="map-title">The fastvuln data path</title>
  <desc id="map-desc">OSV dumps feed the publisher, fastvuln-build, which writes bundles to a stream: an OCI registry tag or an S3 prefix. fastvuln sync downloads a changed bundle, checks its SHA-256 and size against the pointer and every file against the manifest, and swaps it into the local database. The CLI syncs from OCI; S3 streams are read through the Go SDK. It runs in the background every 10 minutes and in front of an install when the database is due. The CI gate, the install hooks (Bun, pnpm, Poetry, npm, pip, uv) and the Go SDK then answer from that local database, and refuse one older than --max-age (2 hours).</desc>
  <rect class="boundary" x="200" y="30" width="430" height="180" rx="10"/>
  <text class="boundary-label" x="216" y="54">WHO CAN WRITE THE STREAM</text>
  <rect class="boundary" x="660" y="30" width="435" height="325" rx="10"/>
  <text class="boundary-label" x="676" y="54">YOUR MACHINE · OFFLINE AFTER SYNC</text>
  <path class="edge" d="M170 121 H220"/>
  <path class="edge" d="M400 121 H430"/>
  <path class="edge" d="M610 121 H680"/>
  <path class="edge" d="M830 121 H860"/>
  <path class="edge" d="M970 150 V215 M745 215 H1022 M745 215 V262 M887 215 V262 M1022 215 V262"/>
  ${node(20, 92, 150, "OSV dumps", "osv.dev + change feed")}
  ${node(220, 92, 180, "fastvuln-build", "full daily, delta /10 min")}
  ${node(430, 92, 180, "Stream", "OCI tag or S3 prefix")}
  ${node(680, 92, 150, "fastvuln sync", "/10 min, at install")}
  ${node(860, 92, 220, "Local database", "memory-mapped, atomic swap", true)}
  ${node(680, 262, 130, "scan --strict", "the CI gate")}
  ${node(822, 262, 130, "installs", "bun, pnpm, uv…")}
  ${node(964, 262, 116, "Go SDK", "your tool")}
  <text class="check" x="690" y="176">✓ sha256 + size</text>
  <text class="check" x="690" y="192">✓ per-file hash</text>
  <text class="check" x="984" y="200">✓ --max-age</text>
  <text class="edge-label" x="236" y="176">refuses a 2% shrink</text>
  <text class="edge-label" x="236" y="192">and an older cursor</text>
</svg>
<div class="map__legend">
  <span><i class="swatch"></i>trust boundary</span>
  <span><i class="swatch swatch--edge"></i>data flow</span>
  <span><i class="swatch--you"></i>what every check reads</span>
</div>
</div>`;

const tabs: { id: string; label: string; lang: string; code: string; note: string }[] = [
  {
    id: "ci",
    label: "CI gate",
    lang: "sh",
    code: `fastvuln scan --strict --sync .
# 0 clean · 1 vulnerable or malicious · 2 no answer`,
    note: "Fail the job on any non-zero exit. <a href=\"ci.html\">The CI guide</a> has a full workflow.",
  },
  {
    id: "installs",
    label: "Installs",
    lang: "sh",
    code: `# Bun: bunfig.toml
#   [install.security]
#   scanner = "fastvuln-bun-scanner"

# pnpm and Poetry
fastvuln hook install pnpm
fastvuln hook install poetry

# npm, pip and uv
alias npm="fastvuln npm" pip="fastvuln pip" uv="fastvuln uv"`,
    note: "Malware and high or critical vulnerabilities are refused before anything is written, and the database syncs first when it is due. <a href=\"install-hooks.html\">Install hooks</a>.",
  },
  {
    id: "go",
    label: "Go SDK",
    lang: "go",
    code: `db, _ := fastvuln.Open(fastvuln.Options{})
_, _ = db.Sync(ctx, fastvuln.SyncOptions{})
found, _ := lockfile.Extract(ctx, ".")
report, _ := db.Check(ctx, found.Queries(),
    fastvuln.CheckOptions{Strict: true})
report.Skipped = found.Skipped
os.Exit(report.ExitCode())`,
    note: "The same report and exit code as the CLI, in-process. <a href=\"embed.html\">Embed it</a>.",
  },
  {
    id: "ts",
    label: "TypeScript",
    lang: "ts",
    code: `const fastvuln = new Client();
const report = await fastvuln.scan(".", { strict: true, sync: true });
requireDatabase(report, { failOnStale: true });
process.exit(exitCode(report));`,
    note: "Typed results over the CLI, for Bun tooling (bring a runner for Node). <a href=\"embed.html#typescript\">TypeScript client</a>.",
  },
];

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

const ways = `<div class="tabs" data-tabs>
  <div class="tabs__list" role="tablist" aria-label="Ways in">
    ${tabs.map((t, i) => `<button class="tabs__tab" role="tab" id="tab-${t.id}" aria-controls="panel-${t.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">${t.label}</button>`).join("")}
  </div>
  ${tabs
    .map(
      (t, i) => `<div class="tabs__panel" role="tabpanel" id="panel-${t.id}" aria-labelledby="tab-${t.id}"${i === 0 ? "" : " hidden"}>
    <figure class="term"><figcaption class="term__cap"><span>${t.lang}</span></figcaption><pre>${esc(t.code)}</pre></figure>
    <p>${t.note}</p>
  </div>`,
    )
    .join("")}
</div>`;

export const landing = `
<section class="hero">
  <div class="wrap hero__grid">
    <div>
      <span class="label">CLI · install hooks · Go SDK</span>
      <h1>Check the version <span class="signal">before it installs.</span></h1>
      <p class="hero__lede">fastvuln answers, for an exact package version or a whole lockfile: vulnerable, malicious, or no answer. The database is built from OSV and lives on your disk, so the check needs no network and takes milliseconds.</p>
      <div class="hero__cta">
        <a class="btn btn--primary" href="security.html">Read the security guide</a>
        <a class="btn btn--ghost" href="quickstart.html">Quick start</a>
      </div>
    </div>
    <div>${terminal}</div>
  </div>
</section>

<section class="section" aria-labelledby="path">
  <div class="wrap">
    <div class="section__head">
      <span class="label">The data path</span>
      <h2 id="path">OSV, a publisher, your disk. Every download is checked.</h2>
      <p>Work happens once, upstream. What reaches your machine is verified before it can answer, and nothing after the sync touches the network.</p>
    </div>
    ${map}
    <ol class="steps">
      <li>${icon("cloud-download")}<span class="label">Sync</span><h3>Stay current</h3><p>A conditional request every 10 minutes in the background, and before an install when due. A failed sync keeps the last good database.</p></li>
      <li>${icon("shield-check")}<span class="label">Verify</span><h3>Refuse a bad bundle</h3><p>Pointer digest, size and every file hash, before the swap.</p></li>
      <li>${icon("search-check")}<span class="label">Check</span><h3>Answer offline</h3><p>Exact version against every advisory range; aliases grouped, malware kept apart.</p></li>
      <li>${icon("octagon-x")}<span class="label">Decide</span><h3>Fail closed</h3><p>Stale, missing or partial data is exit 2, not a pass.</p></li>
    </ol>
  </div>
</section>

<section class="section" aria-labelledby="ways">
  <div class="wrap ways">
    <div class="section__head reveal">
      <span class="label">Up in a minute</span>
      <h2 id="ways">Four ways in, one answer.</h2>
      <p>The CLI, the Go SDK and the TypeScript client share one report and one exit code, so a gate means the same thing everywhere. The install hooks map the same report onto refusals and warnings, for every package manager.</p>
    </div>
    <div class="reveal">${ways}</div>
  </div>
</section>

<section class="section" aria-labelledby="facts">
  <div class="wrap">
    <div class="section__head">
      <span class="label">What the answer means</span>
      <h2 id="facts">Precise about versions. Honest about gaps.</h2>
    </div>
    <div class="facts">
      <div class="fact reveal"><h3>The exact version, not the name</h3><p>lodash 4.18.0 is vulnerable and 4.18.1 is not. A package that once had an advisory is not a finding; the version you install has to fall in an affected range.</p></div>
      <div class="fact reveal"><span class="num">&lt;5 ms</span><h3>One package, one CLI run</h3><p>From process start to exit on one Linux x86-64 machine, against npm, PyPI and Go. 10,000 packages take about 58 ms.</p></div>
      <div class="fact reveal"><span class="num">0.4 ms</span><h3>To open npm, PyPI and Go</h3><p>About a million version ranges, memory-mapped from a 24 MB database, about 9 MiB resident.</p></div>
      <div class="fact reveal"><h3>Malware is its own kind</h3><p>OpenSSF malicious-package reports are never folded into a vulnerability, and they refuse an install at any severity setting.</p></div>
    </div>
  </div>
</section>

<section class="band" aria-labelledby="secure">
  <div class="wrap band__grid">
    <div>
      <span class="label">Security guide</span>
      <h2 id="secure">A gate is only as strong as how you run it.</h2>
      <p>Five rules carry most of the weight. The guide covers each, and says plainly what fastvuln does not do yet.</p>
      <p><a class="btn btn--primary" href="security.html">Read the security guide</a></p>
    </div>
    <ol class="rules">
      <li><span><strong>Fail on every non-zero exit.</strong> 2 means no answer, never clean.</span></li>
      <li><span><strong>Gate with <code>--strict</code>.</strong> Unknown versions and unpinned ranges then fail too.</span></li>
      <li><span><strong>Keep the database fresh.</strong> A 2-hour max age, synced at install and in the background.</span></li>
      <li><span><strong>Sync every ecosystem you install.</strong> A missing one is no answer.</span></li>
      <li><span><strong>Choose who may publish your database.</strong> Bundles are hashed, not signed yet.</span></li>
    </ol>
  </div>
</section>
`;
