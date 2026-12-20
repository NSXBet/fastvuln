<!--
  The landing page: the setup per package manager with a refused install,
  how to install, what the answers guarantee, the data path as one diagram
  (where trust is checked), the other ways in, and the security rules in the
  one dark band.
-->
<script setup lang="ts">
import check from "lucide-static/icons/check.svg?raw";
import copy from "lucide-static/icons/copy.svg?raw";
import bunMark from "./brands/bun.svg?raw";
import composerMark from "./brands/composer.svg?raw";
import curlMark from "./brands/curl.svg?raw";
import actionsMark from "./brands/github-actions.svg?raw";
import goMark from "./brands/go.svg?raw";
import miseMark from "./brands/mise.svg?raw";
import npmMark from "./brands/npm.svg?raw";
import pipMark from "./brands/pip.svg?raw";
import pnpmMark from "./brands/pnpm.svg?raw";
import poetryMark from "./brands/poetry.svg?raw";
import tsMark from "./brands/typescript.svg?raw";
import uvMark from "./brands/uv.svg?raw";
import { withBase } from "vitepress";
import { reactive, ref } from "vue";
import AgentActions from "./AgentActions.vue";
import { data as ways } from "./ways.data";

const P = `<span class="p">$ </span>`;

// The setup, then what a refused install prints. The advisories are real OSV
// records and the output is each hook's own, shortened: pnpm's middle line,
// and the osv.dev link that ends every finding.
const SHIMS = `${P}<span class="c">fastvuln shims install</span>
<span class="dim"># once per machine: its directory goes first on PATH</span>`;

const setup = [
  {
    id: "bun",
    label: "Bun",
    icon: bunMark,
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
    icon: pnpmMark,
    body: `${P}<span class="c">fastvuln hook install pnpm</span>
<span class="dim"># once per machine: a global pnpmfile</span>
${P}<span class="c">pnpm add event-stream@3.3.6</span>
<span class="bad">ERR_PNPM_PNPMFILE_FAIL</span>
  <span class="dim">╰─▶ … Error during pnpmfile execution …</span>
  fastvuln blocked the install:
    <span class="warn">critical</span> vulnerability in event-stream@3.3.6: GHSA-mh6f-8j2x-4483`,
  },
  {
    id: "npm",
    label: "npm",
    icon: npmMark,
    body: `${SHIMS}
${P}<span class="c">npm install minimist@1.2.5</span>
fastvuln blocked the install:
  <span class="warn">critical</span> vulnerability in minimist@1.2.5: GHSA-xvch-5gv4-984h
<span class="dim"># package.json and package-lock.json are put back</span>`,
  },
  {
    id: "uv",
    label: "uv",
    icon: uvMark,
    body: `${SHIMS}
${P}<span class="c">uv add num2words==0.5.15</span>
fastvuln blocked the install:
  <span class="bad">malicious package</span> in num2words@0.5.15: GHSA-jxr6-qrxx-2ph2
<span class="dim"># pyproject.toml and uv.lock are put back</span>`,
  },
  {
    id: "poetry",
    label: "Poetry",
    icon: poetryMark,
    body: `${P}<span class="c">fastvuln hook install poetry</span>
<span class="dim"># once per machine: a Poetry plugin</span>
${P}<span class="c">poetry add wheel==0.37.1</span>
fastvuln blocked the install:
  <span class="warn">high</span> vulnerability in wheel==0.37.1: GHSA-qwmp-2cf2-g9g6`,
  },
  {
    id: "composer",
    label: "Composer",
    icon: composerMark,
    body: `${P}<span class="c">fastvuln hook install composer</span>
<span class="dim"># once per machine: a Composer plugin</span>
<span class="dim"># Composer 2.9+ blocks known advisories too; this is with audit.block-insecure off</span>
${P}<span class="c">composer require phpmailer/phpmailer:5.2.17</span>
fastvuln blocked the install:
  <span class="warn">critical</span> vulnerability in phpmailer/phpmailer@v5.2.17: GHSA-5f37-gxvh-23v6
<span class="dim"># composer.json and composer.lock are put back</span>`,
  },
  {
    id: "pip",
    label: "pip",
    icon: pipMark,
    body: `${SHIMS}
${P}<span class="c">pip install idna==3.6</span>
fastvuln: medium vulnerability in idna@3.6: GHSA-65pc-fj4g-8rjx
fastvuln blocked the install:
  <span class="warn">high</span> vulnerability in idna@3.6: PYSEC-2024-60`,
  },
];

// The data path: [x, y, width, title, sublabel, the node every check reads].
const nodes: [number, number, number, string, string, boolean?][] = [
  [20, 92, 160, "OSV", "GHSA, PyPA, OpenSSF"],
  [222, 92, 196, "fastvuln-build", "full daily, delta /10 min"],
  [440, 92, 180, "Stream", "OCI tag or S3 prefix"],
  [690, 92, 165, "fastvuln sync", "/10 min, at install"],
  [880, 92, 220, "Local database", "memory-mapped, atomic swap", true],
  [690, 262, 130, "scan --strict", "the CI gate"],
  [832, 262, 130, "installs", "bun, pnpm, uv…"],
  [974, 262, 126, "Go SDK", "your tool"],
];

// The same path as a list, for a screen too narrow for the drawing.
const path = [
  { title: "OSV", sub: "GHSA, PyPA, OpenSSF" },
  { group: "Who can write the stream", title: "fastvuln-build", sub: "full daily, delta /10 min", checks: ["refuses a 2% shrink", "refuses an older cursor"] },
  { title: "Stream", sub: "OCI tag or S3 prefix" },
  { group: "Your machine · offline after sync", title: "fastvuln sync", sub: "/10 min, at install", checks: ["sha256 + size", "per-file hash"] },
  { title: "Local database", sub: "memory-mapped, atomic swap", checks: ["--max-age"], you: true },
  { title: "scan --strict · installs · Go SDK", sub: "the CI gate, your package managers, your tool" },
];

// A line is a command, or a comment when it starts with "#". Only the
// commands are copied.
const installs = [
  {
    id: "curl",
    label: "curl",
    icon: curlMark,
    lines: [
      "curl -fsSL https://raw.githubusercontent.com/NSXBet/fastvuln/main/install.sh | sh",
      "# Linux and macOS: the release binary, checked against its checksum, in ~/.local/bin",
    ],
  },
  { id: "mise", label: "mise", icon: miseMark, lines: ["mise use -g github:NSXBet/fastvuln"] },
  {
    id: "npm",
    label: "npm",
    icon: npmMark,
    lines: ["npm install -g fastvuln", "# or run it without installing: bunx fastvuln ... / npx fastvuln ..."],
  },
  { id: "go", label: "Go", icon: goMark, lines: ["go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@latest"] },
];

const afterInstall = [
  "fastvuln sync",
  "# downloads the database and checks it",
  "fastvuln service install",
  "# keeps it fresh in the background",
];

const wayIcons: Record<string, string> = { ci: actionsMark, go: goMark, ts: tsMark };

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

// The selected tab of each list.
const tab = reactive({ setup: 0, install: 0, ways: 0 });

/** Arrow keys, Home and End move between the tabs of a list, as the ARIA tabs pattern asks. */
function onKey(e: KeyboardEvent, list: keyof typeof tab, count: number) {
  const to: Record<string, number> = {
    ArrowRight: (tab[list] + 1) % count,
    ArrowLeft: (tab[list] - 1 + count) % count,
    Home: 0,
    End: count - 1,
  };
  const next = to[e.key];
  if (next === undefined) return;
  e.preventDefault();
  tab[list] = next;
  const tabs = (e.currentTarget as HTMLElement).parentElement;
  (tabs?.children[next] as HTMLElement | undefined)?.focus();
}
</script>

<template>
  <div class="fv-landing">
    <section class="hero">
      <div class="wrap hero__grid">
        <div>
          <span class="label">Bun · pnpm · npm · uv · Poetry · Composer · pip</span>
          <h1>Check the version <span class="signal">before it installs.</span></h1>
          <p class="hero__lede">
            Install once, then one line per package manager: every install is checked first. Malware and high or critical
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
              :aria-selected="i === tab.setup"
              :tabindex="i === tab.setup ? 0 : -1"
              @click="tab.setup = i"
              @keydown="onKey($event, 'setup', setup.length)"
            >
              <span class="fv-icon" aria-hidden="true" v-html="t.icon"></span>{{ t.label }}
            </button>
          </div>
          <div class="tabs__panels">
            <div
              v-for="(t, i) in setup"
              :id="`panel-setup-${t.id}`"
              :key="t.id"
              class="tabs__panel"
              :class="{ 'is-off': i !== tab.setup }"
              role="tabpanel"
              :aria-labelledby="`tab-setup-${t.id}`"
            >
              <figure class="term" :aria-label="`Setting up ${t.label}, then a refused install`">
                <figcaption class="term__cap"><span>terminal</span><span>real OSV advisories</span></figcaption>
                <pre v-html="t.body"></pre>
              </figure>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="section" aria-labelledby="install">
      <div class="wrap install">
        <div class="section__head">
          <h2 id="install">Install the CLI, then hook your package managers.</h2>
          <p>Pick one way to get the binary. Two commands then fetch the database and keep it fresh.</p>
        </div>
        <div class="install__grid">
          <div class="tabs">
            <div class="tabs__list" role="tablist" aria-label="Install the CLI">
              <button
                v-for="(t, i) in installs"
                :id="`tab-install-${t.id}`"
                :key="t.id"
                class="tabs__tab"
                role="tab"
                :aria-controls="`panel-install-${t.id}`"
                :aria-selected="i === tab.install"
                :tabindex="i === tab.install ? 0 : -1"
                @click="tab.install = i"
                @keydown="onKey($event, 'install', installs.length)"
              >
                <span class="fv-icon" aria-hidden="true" v-html="t.icon"></span>{{ t.label }}
              </button>
            </div>
            <div class="tabs__panels">
              <div
                v-for="(t, i) in installs"
                :id="`panel-install-${t.id}`"
                :key="t.id"
                class="tabs__panel"
                :class="{ 'is-off': i !== tab.install }"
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
            </div>
          </div>
          <div class="install__then">
            <p class="install__step">Then, with fastvuln on your PATH</p>
            <figure class="term" aria-label="Then fetch the database and keep it fresh">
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
        </div>
        <p class="install__note">
          Last, the line for each package manager you use, as at the top of this page:
          <a :href="withBase('/install-hooks')">Install hooks</a> has every one. The
          <a :href="withBase('/quickstart')">Quick start</a> goes on from here, and the
          <a :href="withBase('/mise')">mise guide</a> protects a whole project from its <code>mise.toml</code>.
        </p>
        <p class="install__note">
          Working with an AI coding agent? Give it the setup prompt: it reads the docs from
          <code>llms.txt</code>, installs the CLI and the hooks your project needs, and checks the result.
        </p>
        <AgentActions landing />
      </div>
    </section>

    <section class="section" aria-labelledby="facts">
      <div class="wrap">
        <div class="section__head">
          <h2 id="facts">Precise about versions. Honest about gaps.</h2>
        </div>
        <div class="facts">
          <div class="fact">
            <span class="num">12 ms</span>
            <h3>One package, one CLI run</h3>
            <p>
              From process start to exit on Linux, with npm, PyPI, Go and PHP synced. 10,000 packages take about
              31 ms. <a :href="withBase('/how-it-works')">How it was measured</a>.
            </p>
          </div>
          <div class="fact">
            <span class="num">28 MB</span>
            <h3>npm, PyPI, Go and PHP on disk</h3>
            <p>About 1.8 million version ranges, memory-mapped. One check peaks at about 20 MiB resident.</p>
          </div>
          <div class="fact">
            <h3>The exact version, not the name</h3>
            <p>
              lodash 4.18.0 is vulnerable and 4.18.1 is not. A package that once had an advisory is not a finding; the
              version you install has to fall in an affected range.
            </p>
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

    <section class="section" aria-labelledby="path">
      <div class="wrap">
        <div class="section__head">
          <h2 id="path">OSV, a publisher, your disk. Every download is checked.</h2>
          <p>
            Work happens once, upstream. What reaches your machine is verified before it can answer, and nothing after
            the sync touches the network.
          </p>
        </div>
        <div class="map">
          <svg viewBox="0 0 1130 370" role="img" aria-labelledby="map-title map-desc">
            <title id="map-title">The fastvuln data path</title>
            <desc id="map-desc">
              OSV, which aggregates the GitHub Advisory Database, PyPA and the OpenSSF malicious packages, feeds the
              publisher, fastvuln-build, which writes bundles to a stream: an OCI registry tag or an S3 prefix. fastvuln
              sync downloads a changed bundle, checks its SHA-256 and size against the pointer and every file against
              the manifest, and swaps it into the local database. The CLI syncs from OCI; S3 streams are read through
              the Go SDK. It runs in the background every 10 minutes and in front of an install when the database is
              due. The CI gate, the install hooks (Bun, pnpm, npm, uv, Poetry, Composer, pip) and the Go SDK then answer from
              that local database, and refuse one older than --max-age (2 hours).
            </desc>
            <defs>
              <marker id="map-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
                <path class="arrow" d="M0 0.5 L8 4 L0 7.5 z" />
              </marker>
            </defs>
            <rect class="boundary" x="204" y="30" width="434" height="180" rx="10" />
            <text class="boundary-label" x="220" y="54">WHO CAN WRITE THE STREAM</text>
            <rect class="boundary" x="672" y="30" width="444" height="325" rx="10" />
            <text class="boundary-label" x="688" y="54">YOUR MACHINE · OFFLINE AFTER SYNC</text>
            <path class="edge" marker-end="url(#map-arrow)" d="M180 121 H221" />
            <path class="edge" marker-end="url(#map-arrow)" d="M418 121 H439" />
            <path class="edge" marker-end="url(#map-arrow)" d="M620 121 H689" />
            <path class="edge" marker-end="url(#map-arrow)" d="M855 121 H879" />
            <path class="edge" d="M990 150 V215 M755 215 H1037" />
            <path class="edge" marker-end="url(#map-arrow)" d="M755 215 V261" />
            <path class="edge" marker-end="url(#map-arrow)" d="M897 215 V261" />
            <path class="edge" marker-end="url(#map-arrow)" d="M1037 215 V261" />
            <g v-for="[x, y, w, title, sub, you] in nodes" :key="title" class="node" :class="{ 'node--you': you }">
              <rect :x="x" :y="y" :width="w" height="58" rx="6" />
              <text class="t" :x="x + 14" :y="y + 25">{{ title }}</text>
              <text class="s" :x="x + 14" :y="y + 44">{{ sub }}</text>
            </g>
            <text class="check" x="700" y="176">✓ sha256 + size</text>
            <text class="check" x="700" y="192">✓ per-file hash</text>
            <text class="check" x="1002" y="192">✓ --max-age</text>
            <text class="edge-label" x="238" y="176">refuses a 2% shrink</text>
            <text class="edge-label" x="238" y="192">and an older cursor</text>
          </svg>
          <ol class="map__list">
            <li v-for="n in path" :key="n.title" :class="{ 'is-you': n.you }">
              <span v-if="n.group" class="map__group">{{ n.group }}</span>
              <strong>{{ n.title }}</strong>
              <span class="map__sub">{{ n.sub }}</span>
              <span v-for="c in n.checks" :key="c" class="map__check">✓ {{ c }}</span>
            </li>
          </ol>
          <div class="map__legend">
            <span><i class="swatch"></i>trust boundary</span>
            <span><i class="swatch swatch--edge"></i>data flow</span>
            <span><i class="swatch--you"></i>what every check reads</span>
          </div>
        </div>
      </div>
    </section>

    <section class="section" aria-labelledby="ways">
      <div class="wrap ways">
        <div class="section__head">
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
              :aria-selected="i === tab.ways"
              :tabindex="i === tab.ways ? 0 : -1"
              @click="tab.ways = i"
              @keydown="onKey($event, 'ways', ways.length)"
            >
              <span class="fv-icon" aria-hidden="true" v-html="wayIcons[t.id]"></span>{{ t.label }}
            </button>
          </div>
          <div class="tabs__panels">
            <div
              v-for="(t, i) in ways"
              :id="`panel-${t.id}`"
              :key="t.id"
              class="tabs__panel"
              :class="{ 'is-off': i !== tab.ways }"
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
