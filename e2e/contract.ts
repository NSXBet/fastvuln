import { proxyCommandIDs } from "./proxy-coverage";
import { runnerContractIDs } from "./runcheck";

// The public table reports observations, not predictions from the command
// allowlists. The unproven inventory cannot turn into an observation.
export type Row = {
  id: string;
  argv: readonly string[];
  layer: string;
  scenario: string;
  observed: string;
  failed?: boolean;
};
type Pending = readonly [command: string, scenario: string];

export const primaryLayers = {
  bun: "Bun scanner", pnpm: "pnpm hook", poetry: "Poetry plugin",
  npm: "CLI wrapper", pip: "CLI wrapper", uv: "CLI wrapper",
} as const;

export const primaryScenarios = {
  "fresh: clean package": "clean",
  "fresh: high vulnerability": "high",
  "missing, sync failing": "missing",
  "stale, sync failing": "stale",
  "feed down: OSV allows package": "feed-down",
} as const;

export const proxyScenarios: Record<string, string> = {
  "proxy, cold cache: npm exec of malware refused at the download": "npm-exec",
  "proxy, cold cache: malware refused before the command": "cold",
  "proxy, warm cache: pre-check refuses before the command": "warm-check",
  "proxy still refuses downloads with the pre-check off": "npx-download",
  "proxy, warm cache: the pre-install check still refuses": "warm-check",
  "proxy, cold cache: pip download of malware refused": "pip-download",
  "proxy-only: uv run --with malware refused at the download": "uv-with",
  "proxy: uv pip preview refuses malware before a download": "uv-pip-preview",
  "proxy: pip preview and staging each download through it": "pip-stage",
};

export const additional = [
  "npm-preview-clean", "npm-preview-blocked", "npm-test-preview", "npm-test-preview-clean",
  "npm-it-preview", "npm-test-current", "npm-ci-test", "npm-cit",
  "npm-clean-install-test-alias", "npm-install-test-camel-alias",
  "npm-newer-unsatisfied-lock", "npm-matching-lock-preview", "npm-missing-lock-transitive", "npm-no-save-rollover", "npm-lock-only-preview",
  "npm-strict-skip", "npm-manifestless-child", "npm-no-manifest", "npm-bare-global", "npm-empty-global-preview", "npm-prefix-ci",
  "npm-leading-depth", "npm-leading-unknown", "npm-trailing-depth", "npm-leading-global",
  "npm-global-location", "npm-global-location-inline", "npm-global-location-after", "npm-global-location-inline-after",
  "npm-prefix-preview", "npm-prefix-inline", "npm-prefix-short-inline", "npm-prefix-attached",
  "npm-prefix-abbrev", "npm-prefix-abbrev-inline", "npm-prefix-env",
  "npm-prefix-project-config", "npm-prefix-user-config", "npm-user-global-config", "npm-project-global-config",
  "npm-no-save", "npm-save-false", "npm-no-package-lock", "npm-package-lock-false", "npm-no-save-clean",
  "npm-package-lock-project-config", "npm-package-lock-user-config", "npm-standalone-brace-ancestor",
  "npm-member-brace-ancestor",
  "npm-workspace-preview", "npm-workspace-lock",
  "pnpm-local", "pnpm-frozen", "pnpm-ignore",
  "poetry-root", "poetry-no-root", "poetry-local",
  "action-pip-transitive", "action-pip-full-pins", "action-pip-clean",
  "action-npm-shadow", "action-npm-shadow-guard", "action-bun-clean", "action-bun-shadow-guard",
  "bun-install", "bun-frozen", "bun-bootstrap", "bun-v1",
  "npm-i", "npm-add", "npm-ci", "npm-global", "pip-requirements",
  "npm-shim", "pip-shim", "pip3-shim", "uv-shim",
  "uv-sync", "uv-sync-locked", "uv-sync-frozen", "uv-run",
  "uv-pip-install", "uv-pip-advisory", "uv-remove-offline", "uv-edit-only",
] as const;

export const requiredRows = [
  ...Object.keys(primaryLayers).flatMap((m) =>
    Object.values(primaryScenarios).map((s) => `install-${m}-${s}`)),
  ...["npm-npm-exec", "npm-warm-check", "npx-cold", "npx-npx-download", "npx-warm-check",
    "pip-pip-download", "pip-pip-stage", "pip-warm-check",
    "uv-uv-with", "uv-uv-pip-preview", "uv-warm-check", "uvx-cold",
    "uvx-warm-check"].map((s) => "proxy-" + s),
  ...additional,
  ...proxyCommandIDs,
  ...runnerContractIDs,
];

export const unproven: readonly Pending[] = [
  ["bunx PACKAGE; npx PACKAGE", "Bare bootstrap launcher (no shim)"],
  ["bun install", "Standalone scanner with project policy disabled"],
  ["pnpm install; pnpm dlx", "Registry input in nonfrozen install or install-and-run"],
  ["bun update; bun ci", "Bun commands other than the measured install and add forms"],
  ["fastvuln npm install -- PACKAGE", "Argument separator before the package list"],
  ["bun install --frozen-lockfile", "Bun precedence with two valid text and legacy binary locks"],
  ["go get; go install; pipx install", "No fastvuln install integration"],
  ["poetry update; poetry sync", "Other executor entry points"],
  ["npm update", "Update may change the selected version"],
  ["npm init; npm audit fix; npm dedupe; npm link; npm rebuild", "Bare init without an initializer, or commands outside the wrapper pre-check"],
  ["npm install -g PACKAGE", "Bare quickstart, without a fastvuln shim"],
  ["python -m pip install; fastvuln pip wheel", "Alternate launcher or build command"],
  ["fastvuln pip install -e PATH", "Local editable build timing"],
  ["fastvuln pip install -c FILE PACKAGE", "Separate constraint flag and path"],
  ["uv pip sync", "Requirements-file sync"],
  ["uv run --isolated; uv run --no-sync; uv run --with-editable; uv run --with-requirements", "Alternate run inputs"],
  ["uv sync --script; uv run SCRIPT", "Standalone script environments"],
  ["uv tool install; uv build", "Tool and explicit project builds"],
  ["uv lock; uv tree; uv export; uv remove --no-sync", "Build restriction on resolve-only commands"],
  ["yarn add; yarn install; yarn install --immutable; yarn dlx", "No local fastvuln hook or proxy in this invocation"],
  ["bun install --frozen-lockfile; npm ci; pnpm install; uv sync; poetry install; yarn install --immutable", "Action followed by a locked install"],
  ["pip install -r requirements.txt", "Released Action and CLI combination"],
];

export function recordRows(required: readonly string[], rows: readonly Row[]): Row[] {
  const pending = new Set(required);
  const seen = new Set<string>();
  for (const row of rows) {
    if (seen.has(row.id)) throw new Error(`protection contract duplicate: ${row.id}`);
    if (!pending.delete(row.id)) throw new Error(`protection contract undeclared: ${row.id}`);
    if (row.failed) throw new Error(`protection contract failed: ${row.id}`);
    seen.add(row.id);
  }
  if (pending.size) throw new Error(`protection contract missing: ${[...pending].join(", ")}`);
  return [...rows].sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

export function displayArg(arg: string): string {
  if (/^fv-[\w-]+@https?:\/\//.test(arg)) return "PACKAGE@URL";
  if (/^fv-[\w-]+@git\+(?:file|https?):\/\//.test(arg)) return "PACKAGE@GIT_URL";
  if (/^git\+(?:file|https?):\/\//.test(arg)) return "GIT_URL";
  if (/^https?:\/\//.test(arg)) return "URL";
  if (arg.startsWith("/") && arg.endsWith("/bun")) return "bun";
  if (arg.startsWith("/")) return "PATH";
  if (/^fv-[\w-]+(@|==)1\.0\.0$/.test(arg)) return arg.includes("==") ? "PACKAGE==VERSION" : "PACKAGE@VERSION";
  if (/^fv-[\w-]+$/.test(arg)) return "PACKAGE";
  return arg;
}

const fenced = (s: string) => "`" + s.replaceAll("`", "&#96;").replaceAll("|", "&#124;") + "`";

export function render(rows: readonly Row[], pending: readonly Pending[]): string {
  return [
    "| Command | Layer | Fixture scenario | Checkout observation | Case |",
    "| --- | --- | --- | --- | --- |",
    ...rows.map((r) => `| ${fenced(r.argv.map(displayArg).join(" "))} | ${r.layer} | ${r.scenario} | ${r.observed} | ${fenced(r.id)} |`),
    ...pending.map(([cmd, scenario]) => `| ${fenced(cmd)} | — | ${scenario} | Unproven | — |`),
    "",
  ].join("\n");
}

const start = "<!-- protection-contract:start -->";
const end = "<!-- protection-contract:end -->";

function splitBlock(raw: string): [string, string, string] {
  const text = raw.replaceAll("\r\n", "\n");
  const parts = text.split(start);
  const rest = parts[1]?.split(end);
  if (parts.length !== 2 || rest?.length !== 2 || text.split(end).length !== 2) {
    throw new Error("protection contract needs exactly one start and end marker");
  }
  return [parts[0]!, rest[0]!, rest[1]!];
}

export function checkBlock(text: string, rendered: string): void {
  const [, current] = splitBlock(text);
  const expected = "\n\n" + rendered + "\n";
  if (current === expected) return;
  const before = current.split("\n");
  const after = expected.split("\n");
  const line = Array.from({ length: Math.max(before.length, after.length) })
    .findIndex((_, i) => before[i] !== after[i]);
  throw new Error(`protection contract drift at block line ${line + 1}:\n- ${before[line] ?? ""}\n+ ${after[line] ?? ""}`);
}

export function replaceBlock(text: string, rendered: string): string {
  const [before, , after] = splitBlock(text);
  return before + start + "\n\n" + rendered + "\n" + end + after;
}

const defaults = {
  "`FASTVULN_PROXY`": "off",
  "`FASTVULN_FATAL_SEVERITY`": "high",
  "`FASTVULN_STRICT` (local wrappers and Bun)": "off",
  "Aikido source": "on",
  "`FASTVULN_ALLOW_SOURCE_BUILD`": "off",
  "`FASTVULN_ALLOW_STALE`": "off",
  "Action `strict`": "on",
} as const;

export function checkDefaults(page: string, readAdr: (number: string) => string | undefined): void {
  const raw = /^## Defaults and changes\r?\n([\s\S]*?)(?=^## )/m.exec(page)?.[1] ?? "";
  const rows = [...raw.matchAll(/^\| ([^|]+) \| `([a-z]+)` \| ADR-(\d{4}) \|\r?$/gm)];
  if (rows.length !== Object.keys(defaults).length) throw new Error("protection contract needs each documented default exactly once");
  for (const [name, baseline] of Object.entries(defaults)) {
    const matching = rows.filter(([, setting]) => setting === name);
    if (matching.length !== 1) throw new Error(`protection contract needs the ${name} default exactly once`);
    const [, , value, adr] = matching[0]!;
    if (value === baseline && adr === "0022") continue;
    const key = name.match(/`([^`]+)`/)?.[1] ?? name;
    if (Number(adr) <= 22) throw new Error(`${key} needs an ADR amendment`);
    const evidence = readAdr(adr!);
    if (!evidence?.includes(`<!-- protection-default: ${key}=${value} -->`) ||
      !/^Preregistration commit: `[0-9a-f]{40}`$/m.test(evidence) ||
      !/^Matrix evidence: \S/m.test(evidence) || !/^Marker evidence: \S/m.test(evidence)) {
      throw new Error(`ADR-${adr} needs preregistration, matrix and marker evidence for ${key}`);
    }
  }
}
