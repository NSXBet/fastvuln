<!--
  The landing page: the setup per package manager with a refused install,
  then the data path as one diagram (where trust is checked), the other ways
  in, what the answers guarantee, and the security rules in the one dark band.
-->
<script setup lang="ts">
import check from "lucide-static/icons/check.svg?raw";
import cloudDownload from "lucide-static/icons/cloud-download.svg?raw";
import copy from "lucide-static/icons/copy.svg?raw";
import octagonX from "lucide-static/icons/octagon-x.svg?raw";
import searchCheck from "lucide-static/icons/search-check.svg?raw";
import shieldCheck from "lucide-static/icons/shield-check.svg?raw";
import { withBase } from "vitepress";
import { ref } from "vue";
import { data as ways } from "./ways.data";

const P = `<span class="p">$ </span>`;

// The setup, then what a refused install prints. The advisories are real OSV
// records and the output is each hook's own (pnpm's middle line shortened).
const setup = [
  {
    id: "bun",
    label: "Bun",
    body: `${P}<span class="c">bun add -d @nsxbet/fastvuln-bun-scanner</span>
<span class="dim"># bunfig.toml
[install.security]
scanner = "@nsxbet/fastvuln-bun-scanner"</span>
${P}<span class="c">bun add ua-parser-js@0.7.29</span>
  <span class="bad">FATAL</span>: ua-parser-js
    via app › ua-parser-js
    Vulnerability (<span class="warn">high</span>) in ua-parser-js@0.7.29: GHSA-pjwm-rvh2-c87w
<span class="bad">Installation aborted due to fatal security advisories</span>`,
  },
  {
    id: "pnpm",
    label: "pnpm",
    body: `${P}<span class="c">fastvuln hook install pnpm</span>
<span class="dim"># once per machine: a global pnpmfile</span>
${P}<span class="c">pnpm add event-stream@3.3.6</span>
<span class="bad">ERR_PNPM_PNPMFILE_FAIL</span>
  <span class="dim">╰─▶ … Error during pnpmfile execution …</span>
  fastvuln blocked the install:
    <span class="warn">critical</span> vulnerability in event-stream@3.3.6: GHSA-mh6f-8j2x-4483`,
  },
  {
    id: "python",
    label: "Python",
    body: `${P}<span class="c">fastvuln shims install</span>
<span class="dim"># its directory first on PATH: uv and pip check first</span>
${P}<span class="c">fastvuln hook install poetry</span>
${P}<span class="c">uv add num2words==0.5.15</span>
fastvuln blocked the install:
  <span class="bad">malicious package</span> in num2words@0.5.15: GHSA-jxr6-qrxx-2ph2
<span class="dim"># pyproject.toml and uv.lock are put back</span>`,
  },
];

const steps = [
  { icon: cloudDownload, label: "Sync", title: "Stay current", text: "A conditional request every 10 minutes in the background, and before an install when due. A failed sync keeps the last good database." },
  { icon: shieldCheck, label: "Verify", title: "Refuse a bad bundle", text: "Pointer digest, size and every file hash, before the swap." },
  { icon: searchCheck, label: "Check", title: "Answer offline", text: "Exact version against every advisory range; aliases grouped, malware kept apart." },
  { icon: octagonX, label: "Decide", title: "Fail closed", text: "Stale, missing or partial data is exit 2, not a pass." },
];

// The data path: [x, y, width, title, sublabel, the node every check reads].
const nodes: [number, number, number, string, string, boolean?][] = [
  [20, 92, 150, "OSV", "GHSA, PyPA, OpenSSF"],
  [220, 92, 180, "fastvuln-build", "full daily, delta /10 min"],
  [430, 92, 180, "Stream", "OCI tag or S3 prefix"],
  [680, 92, 150, "fastvuln sync", "/10 min, at install"],
  [860, 92, 220, "Local database", "memory-mapped, atomic swap", true],
  [680, 262, 130, "scan --strict", "the CI gate"],
  [822, 262, 130, "installs", "bun, pnpm, uv…"],
  [964, 262, 116, "Go SDK", "your tool"],
];

// A line is a command, or a comment when it starts with "#". Only the
// commands are copied.
const installs = [
  {
    id: "script",
    label: "Script",
    lines: [
      "curl -fsSL https://raw.githubusercontent.com/NSXBet/fastvuln/main/install.sh | sh",
      "# Linux and macOS: the release binary, checked against its checksum, in ~/.local/bin",
    ],
  },
  { id: "brew", label: "Homebrew", lines: ["brew install nsxbet/tap/fastvuln"] },
  { id: "mise", label: "mise", lines: ["mise use -g github:NSXBet/fastvuln"] },
  {
    id: "npm",
    label: "npm",
    lines: ["npm install -g fastvuln", "# or run it without installing: bunx fastvuln ... / npx fastvuln ..."],
  },
  { id: "go", label: "Go", lines: ["go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@latest"] },
];

const afterInstall = [
  "# then, with fastvuln on your PATH",
  "fastvuln sync",
  "fastvuln service install",
  "fastvuln hook install pnpm",
];

const installTab = ref(0);
const copied = ref("");
let copiedTimer: ReturnType<typeof setTimeout> | undefined;

const isNote = (line: string) => line.startsWith("#");

/** Copy the commands of one card, without comments or prompts. */
async function copyLines(id: string, lines: string[]) {
  const text = lines.filter((l) => !isNote(l)).join("\n");
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return;
  }
  copied.value = id;
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => (copied.value = ""), 1500);
}

const setupTab = ref(0);
const waysTab = ref(0);

/** Arrow keys move between the tabs of a list, as the ARIA tabs pattern asks. */
function onKey(e: KeyboardEvent, tab: { value: number }, count: number) {
  const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
  if (!d) return;
  e.preventDefault();
  tab.value = (tab.value + d + count) % count;
  const list = (e.currentTarget as HTMLElement).parentElement;
  (list?.children[tab.value] as HTMLElement | undefined)?.focus();
}
</script>

<template>
  <div class="fv-landing">
    <section class="hero">
      <div class="wrap hero__grid">
        <div>
          <span class="label">Bun · pnpm · npm · uv · Poetry · pip</span>
          <h1>Check the version <span class="signal">before it installs.</span></h1>
          <p class="hero__lede">
            One setup step per package manager, and every install is checked first. Malware and high or critical
            vulnerabilities are refused before they install. The check answers from a copy of OSV on your disk that
            keeps itself fresh, in milliseconds.
          </p>
          <div class="hero__cta">
            <a class="btn btn--primary" :href="withBase('/install-hooks')">Set up install hooks</a>
            <a class="btn btn--ghost" :href="withBase('/quickstart')">Quick start</a>
          </div>
        </div>
        <div class="tabs tabs--hero">
          <div class="tabs__list" role="tablist" aria-label="Set up">
            <button
              v-for="(t, i) in setup"
              :id="`tab-setup-${t.id}`"
              :key="t.id"
              class="tabs__tab"
              role="tab"
              :aria-controls="`panel-setup-${t.id}`"
              :aria-selected="i === setupTab"
              :tabindex="i === setupTab ? 0 : -1"
              @click="setupTab = i"
              @keydown="onKey($event, setupTab, setup.length)"
            >
              {{ t.label }}
            </button>
          </div>
          <div
            v-for="(t, i) in setup"
            v-show="i === setupTab"
            :id="`panel-setup-${t.id}`"
            :key="t.id"
            class="tabs__panel"
            role="tabpanel"
            :aria-labelledby="`tab-setup-${t.id}`"
          >
            <figure class="term" :aria-label="`Setting up ${t.label}, then a refused install`">
              <figcaption class="term__cap"><span>terminal</span><span>OSV data, 2026-12-08</span></figcaption>
              <pre v-html="t.body"></pre>
            </figure>
          </div>
        </div>
      </div>
    </section>

    <section class="section" aria-labelledby="install">
      <div class="wrap install">
        <div class="section__head">
          <span class="label">Up in a minute</span>
          <h2 id="install">Install the CLI, then hook your package managers.</h2>
          <p>
            Pick one way to get the binary. The same three commands then fetch the database, keep it fresh and guard
            pnpm.
          </p>
        </div>
        <div class="tabs">
          <div class="tabs__list" role="tablist" aria-label="Install the CLI">
            <button
              v-for="(t, i) in installs"
              :id="`tab-install-${t.id}`"
              :key="t.id"
              class="tabs__tab"
              role="tab"
              :aria-controls="`panel-install-${t.id}`"
              :aria-selected="i === installTab"
              :tabindex="i === installTab ? 0 : -1"
              @click="installTab = i"
              @keydown="onKey($event, installTab, installs.length)"
            >
              {{ t.label }}
            </button>
          </div>
          <div
            v-for="(t, i) in installs"
            v-show="i === installTab"
            :id="`panel-install-${t.id}`"
            :key="t.id"
            class="tabs__panel"
            role="tabpanel"
            :aria-labelledby="`tab-install-${t.id}`"
          >
            <figure class="term" :aria-label="`Install with ${t.label}`">
                <figcaption class="term__cap">
                  <span>{{ t.label }}</span>
                  <button
                    class="term__copy"
                    type="button"
                    :aria-label="copied === t.id ? 'Copied' : 'Copy the install commands'"
                    @click="copyLines(t.id, t.lines)"
                  >
                    <span class="fv-icon" aria-hidden="true" v-html="copied === t.id ? check : copy"></span>
                    <span aria-hidden="true">{{ copied === t.id ? "Copied" : "Copy" }}</span>
                  </button>
                </figcaption>
                <pre><span v-for="(l, n) in t.lines" :key="n" class="line"><template v-if="isNote(l)"><span class="dim">{{ l }}</span></template><template v-else><span class="p">$ </span><span class="c">{{ l }}</span></template></span></pre>
              </figure>
          </div>
          <div class="install__after">
            <figure class="term" aria-label="Then sync and set up hooks">
                <figcaption class="term__cap">
                  <span>then</span>
                  <button
                    class="term__copy"
                    type="button"
                    :aria-label="copied === 'after' ? 'Copied' : 'Copy the setup commands'"
                    @click="copyLines('after', afterInstall)"
                  >
                    <span class="fv-icon" aria-hidden="true" v-html="copied === 'after' ? check : copy"></span>
                    <span aria-hidden="true">{{ copied === 'after' ? "Copied" : "Copy" }}</span>
                  </button>
                </figcaption>
                <pre><span v-for="(l, n) in afterInstall" :key="n" class="line"><template v-if="isNote(l)"><span class="dim">{{ l }}</span></template><template v-else><span class="p">$ </span><span class="c">{{ l }}</span></template></span></pre>
              </figure>
          </div>
          <p class="install__note">
            The <a :href="withBase('/quickstart')">Quick start</a> goes on from here, and the
            <a :href="withBase('/mise')">mise guide</a> protects a whole project from its <code>mise.toml</code>.
          </p>
        </div>
      </div>
    </section>

    <section class="section" aria-labelledby="path">
      <div class="wrap">
        <div class="section__head">
          <span class="label">The data path</span>
          <h2 id="path">OSV, a publisher, your disk. Every download is checked.</h2>
          <p>
            Work happens once, upstream. What reaches your machine is verified before it can answer, and nothing after
            the sync touches the network.
          </p>
        </div>
        <div class="map">
          <svg viewBox="0 0 1110 370" role="img" aria-labelledby="map-title map-desc">
            <title id="map-title">The fastvuln data path</title>
            <desc id="map-desc">
              OSV, which aggregates the GitHub Advisory Database, PyPA and the OpenSSF malicious packages, feeds the
              publisher, fastvuln-build, which writes bundles to a stream: an OCI registry tag or an S3 prefix. fastvuln
              sync downloads a changed bundle, checks its SHA-256 and size against the pointer and every file against
              the manifest, and swaps it into the local database. The CLI syncs from OCI; S3 streams are read through
              the Go SDK. It runs in the background every 10 minutes and in front of an install when the database is
              due. The CI gate, the install hooks (Bun, pnpm, npm, uv, Poetry, pip) and the Go SDK then answer from
              that local database, and refuse one older than --max-age (2 hours).
            </desc>
            <rect class="boundary" x="200" y="30" width="430" height="180" rx="10" />
            <text class="boundary-label" x="216" y="54">WHO CAN WRITE THE STREAM</text>
            <rect class="boundary" x="660" y="30" width="435" height="325" rx="10" />
            <text class="boundary-label" x="676" y="54">YOUR MACHINE · OFFLINE AFTER SYNC</text>
            <path class="edge" d="M170 121 H220" />
            <path class="edge" d="M400 121 H430" />
            <path class="edge" d="M610 121 H680" />
            <path class="edge" d="M830 121 H860" />
            <path class="edge" d="M970 150 V215 M745 215 H1022 M745 215 V262 M887 215 V262 M1022 215 V262" />
            <g v-for="[x, y, w, title, sub, you] in nodes" :key="title" class="node" :class="{ 'node--you': you }">
              <rect :x="x" :y="y" :width="w" height="58" rx="6" />
              <text class="t" :x="x + 14" :y="y + 25">{{ title }}</text>
              <text class="s" :x="x + 14" :y="y + 44">{{ sub }}</text>
            </g>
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
        </div>
        <ol class="steps">
          <li v-for="s in steps" :key="s.label">
            <span class="fv-icon" aria-hidden="true" v-html="s.icon"></span>
            <span class="label">{{ s.label }}</span>
            <h3>{{ s.title }}</h3>
            <p>{{ s.text }}</p>
          </li>
        </ol>
      </div>
    </section>

    <section class="section" aria-labelledby="ways">
      <div class="wrap ways">
        <div class="section__head">
          <span class="label">Beyond installs</span>
          <h2 id="ways">In CI and in your own tools.</h2>
          <p>
            The CLI, the Go SDK and the TypeScript client share one report and one exit code, so a gate means the same
            thing everywhere.
          </p>
        </div>
        <div class="tabs">
          <div class="tabs__list" role="tablist" aria-label="Ways in">
            <button
              v-for="(t, i) in ways"
              :id="`tab-${t.id}`"
              :key="t.id"
              class="tabs__tab"
              role="tab"
              :aria-controls="`panel-${t.id}`"
              :aria-selected="i === waysTab"
              :tabindex="i === waysTab ? 0 : -1"
              @click="waysTab = i"
              @keydown="onKey($event, waysTab, ways.length)"
            >
              {{ t.label }}
            </button>
          </div>
          <div
            v-for="(t, i) in ways"
            v-show="i === waysTab"
            :id="`panel-${t.id}`"
            :key="t.id"
            class="tabs__panel"
            role="tabpanel"
            :aria-labelledby="`tab-${t.id}`"
          >
            <figure class="term" :aria-label="`${t.label} example`">
              <figcaption class="term__cap">
                <span>{{ t.lang }}</span>
                <button
                  class="term__copy"
                  type="button"
                  :aria-label="copied === t.id ? 'Copied' : 'Copy the example'"
                  @click="copyLines(t.id, t.code.split('\n'))"
                >
                  <span class="fv-icon" aria-hidden="true" v-html="copied === t.id ? check : copy"></span>
                  <span aria-hidden="true">{{ copied === t.id ? "Copied" : "Copy" }}</span>
                </button>
              </figcaption>
              <pre class="term__code"><code v-html="t.html"></code></pre>
            </figure>
            <p>
              {{ t.note }} <a :href="withBase(t.link.href)">{{ t.link.text }}</a
              >.
            </p>
          </div>
        </div>
      </div>
    </section>

    <section class="section" aria-labelledby="facts">
      <div class="wrap">
        <div class="section__head">
          <span class="label">What the answer means</span>
          <h2 id="facts">Precise about versions. Honest about gaps.</h2>
        </div>
        <div class="facts">
          <div class="fact">
            <h3>The exact version, not the name</h3>
            <p>
              lodash 4.18.0 is vulnerable and 4.18.1 is not. A package that once had an advisory is not a finding; the
              version you install has to fall in an affected range.
            </p>
          </div>
          <div class="fact">
            <span class="num">&lt;5 ms</span>
            <h3>One package, one CLI run</h3>
            <p>
              From process start to exit on one Linux x86-64 machine, against npm, PyPI and Go. 10,000 packages take
              about 58 ms.
            </p>
          </div>
          <div class="fact">
            <span class="num">0.4 ms</span>
            <h3>To open npm, PyPI and Go</h3>
            <p>About a million version ranges, memory-mapped from a 24 MB database, about 9 MiB resident.</p>
          </div>
          <div class="fact">
            <h3>Malware is its own kind</h3>
            <p>
              OpenSSF malicious-package reports are never folded into a vulnerability, and they refuse an install at
              any severity setting.
            </p>
          </div>
        </div>
      </div>
    </section>

    <section class="band" aria-labelledby="secure">
      <div class="wrap band__grid">
        <div>
          <span class="label">Security guide</span>
          <h2 id="secure">A gate is only as strong as how you run it.</h2>
          <p>
            Five rules carry most of the weight. The guide covers each, and says plainly what fastvuln does not do yet.
          </p>
          <p><a class="btn btn--primary" :href="withBase('/security')">Read the security guide</a></p>
        </div>
        <ol class="rules">
          <li>
            <span><strong>Fail on every non-zero exit.</strong> 2 means no answer, never clean.</span>
          </li>
          <li>
            <span><strong>Gate with <code>--strict</code>.</strong> Unknown versions and unpinned ranges then fail too.</span>
          </li>
          <li>
            <span><strong>Keep the database fresh.</strong> A 2-hour max age, synced at install and in the background.</span>
          </li>
          <li>
            <span><strong>Sync every ecosystem you install.</strong> A missing one is no answer.</span>
          </li>
          <li>
            <span><strong>Choose who may publish your database.</strong> Bundles are hashed, not signed yet.</span>
          </li>
        </ol>
      </div>
    </section>
  </div>
</template>
