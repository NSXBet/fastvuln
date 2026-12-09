// End-to-end run: real package managers installing from a local registry and
// index, checked by fastvuln against a database built and published on the
// spot. See README.md.
//
//   bun e2e/run.ts                 every manager on PATH
//   E2E_ONLY=npm,uv bun e2e/run.ts some of them
//   E2E_SHOW=1 bun e2e/run.ts      print what each tool printed
//   E2E_REQUIRE=1                  a manager missing from PATH fails the run (CI)
//   E2E_POETRY=1                   run Poetry (installs the plugin into the poetry on PATH;
//                                  set in CI, or locally against a throwaway poetry)
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { childEnvironment } from "./child-env";
import { PACKAGES, startServer, VERSION } from "./server";

const ROOT = resolve(import.meta.dir, "..");
const WORK = mkdtempSync(join(tmpdir(), "fastvuln-e2e-"));
const BIN = join(WORK, "bin");
const exe = process.platform === "win32" ? ".exe" : "";
const keep = process.env.E2E_KEEP === "1";
const show = process.env.E2E_SHOW === "1";
const childBase = childEnvironment(process.env);

type Run = { code: number; out: string; stdout: string; ms: number };

// run is async: the fixture server lives in this process and must keep
// answering while a child runs.
async function run(cmd: string[], opts: { cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number } = {}): Promise<Run> {
  const start = performance.now();
  const p = Bun.spawn(cmd, { cwd: opts.cwd ?? WORK, env: opts.env ?? childBase, stdout: "pipe", stderr: "pipe", timeout: opts.timeoutMs ?? 180_000 });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  if ((out + err).includes("test network guard blocked a non-loopback request")) {
    throw new Error(`network guard fired in ${cmd[0]}:\n${out}${err}`);
  }
  return { code, out: out + err, stdout: out, ms: performance.now() - start };
}

async function must(what: string, pending: Promise<Run>): Promise<Run> {
  const r = await pending;
  if (r.code !== 0) {
    console.error(`e2e setup: ${what} failed (exit ${r.code}):\n${r.out}`);
    process.exit(2);
  }
  return r;
}

function which(tool: string): string | null {
  return Bun.which(tool);
}

// --- setup: binaries, packed scanner, server, database ---

mkdirSync(BIN, { recursive: true });
await must("build fastvuln", run(["go", "build", "-tags", "fastvuln_e2e", "-o", join(BIN, "fastvuln" + exe), "./cmd/fastvuln"], { cwd: join(ROOT, "apps/cli") }));
await must("build fastvuln-build", run(["go", "build", "-o", join(BIN, "fastvuln-build" + exe), "./cmd/fastvuln-build"], { cwd: join(ROOT, "packages/fastvuln") }));

const packs = join(WORK, "packs");
mkdirSync(packs);
const extraNpm: Record<string, { version: string; tarball: Uint8Array; dependencies?: Record<string, string> }> = {};
for (const [dir, name] of [["packages/client", "fastvuln-client"], ["packages/bun-scanner", "@nsxbet/fastvuln-bun-scanner"]] as const) {
  await must(`pack ${name}`, run([process.execPath, "pm", "pack", "--destination", packs, "--quiet"], { cwd: join(ROOT, dir) }));
  // A scoped name packs as scope-name-version.tgz.
  const stem = name.replace(/^@/, "").replace("/", "-");
  const file = readdirSync(packs).find((f) => f.startsWith(stem + "-") && f.endsWith(".tgz"));
  if (!file) throw new Error(`no tarball for ${name} in ${packs}`);
  const manifest = JSON.parse((await must(`read ${name}'s manifest`, run(["tar", "-xzOf", join(packs, file), "package/package.json"]))).out);
  extraNpm[name] = { version: manifest.version, tarball: readFileSync(join(packs, file)), dependencies: manifest.dependencies };
}

const server = startServer(extraNpm);
const STREAM = `${server.url}/fv/bundle:current`;
const DOWN = "http://127.0.0.1:1/fv/bundle:current"; // nothing listens on port 1
const HOME = join(WORK, "home");
mkdirSync(HOME);
mkdirSync(join(WORK, "tmp"));

const env: Record<string, string | undefined> = {
  ...childBase,
  PATH: `${BIN}${process.platform === "win32" ? ";" : ":"}${process.env.PATH}`,
  HOME,
  USERPROFILE: HOME,
  TMPDIR: join(WORK, "tmp"),
  XDG_CONFIG_HOME: join(HOME, ".config"),
  XDG_CACHE_HOME: join(HOME, ".cache"),
  XDG_DATA_HOME: join(HOME, ".local/share"),
  FASTVULN_BIN: join(BIN, "fastvuln" + exe),
  FASTVULN_OCI_REPO: STREAM,
  FASTVULN_SOURCES: undefined,
  FASTVULN_TEST_AIKIDO_URL: `${server.url}/aikido`,
  FASTVULN_OCI_USERNAME: undefined,
  FASTVULN_OCI_PASSWORD: undefined,
  FASTVULN_SYNC: undefined,
  FASTVULN_MAX_AGE: undefined,
  FASTVULN_ALLOW_STALE: undefined,
  FASTVULN_FATAL_SEVERITY: undefined,
  FASTVULN_HOOK: undefined,
  FASTVULN_TRIGGER: undefined,
  // The metrics log lives in the user state directory, not the cache.
  FASTVULN_LOG_DIR: join(WORK, "logs"),
  npm_config_registry: `${server.url}/npm/`,
  pnpm_config_registry: `${server.url}/npm/`,
  npm_config_cache: join(WORK, "npm-cache"),
  npm_config_store_dir: join(WORK, "pnpm-store"),
  pnpm_config_store_dir: join(WORK, "pnpm-store"),
  npm_config_update_notifier: "false",
  npm_config_audit: "false",
  npm_config_fund: "false",
  BUN_INSTALL_CACHE_DIR: join(WORK, "bun-cache"),
  PIP_INDEX_URL: `${server.url}/simple/`,
  PIP_DISABLE_PIP_VERSION_CHECK: "1",
  PIP_CONFIG_FILE: "/dev/null",
  UV_DEFAULT_INDEX: `${server.url}/simple/`,
  UV_CACHE_DIR: join(WORK, "uv-cache"),
  UV_PYTHON_DOWNLOADS: "never",
  UV_NO_CONFIG: "1",
  POETRY_VIRTUALENVS_IN_PROJECT: "true",
  POETRY_CACHE_DIR: join(WORK, "poetry-cache"),
};

await must("build the bundle from the local OSV dumps", run(["fastvuln-build", "build-full", "--ecosystems", "npm,PyPI", "--base-url", `${server.url}/osv`, "--out", join(WORK, "bundle.tar.gz")], { env }));
await must("publish it to the local registry", run(["fastvuln-build", "publish", "--in", join(WORK, "bundle.tar.gz"), "--oci", STREAM], { env }));
const FRESH = join(WORK, "fresh-cache");
await must("sync a fresh database", run(["fastvuln", "sync", "--oci", STREAM], { env: { ...env, FASTVULN_CACHE_DIR: FRESH } }));
const publishedAt = Date.now();

const directEnv = { ...env, FASTVULN_CACHE_DIR: FRESH };
const pairSync = () => run(["fastvuln", "sync", "--min-interval", "0", "--json"], { env: directEnv });
const confirmed = await must("confirm both unchanged feed files", pairSync());
if (server.feed304s() !== 2 || JSON.parse(confirmed.stdout).sources?.[0]?.outcome !== "unchanged") {
  throw new Error(`expected two conditional feed requests: ${confirmed.out}`);
}
server.feedDown(true);
const degraded = await must("sync OSV despite optional feed failure", pairSync());
server.feedDown(false);
if (!JSON.parse(degraded.stdout).sources?.[0]?.error?.includes("npm resource")) throw new Error(degraded.out);

const checkArgs = ["fastvuln", "check", "--json", "npm", PACKAGES.feed, VERSION];
const checked = await run(checkArgs, { env: directEnv });
if (checked.code !== 1 || JSON.parse(checked.stdout).results[0].findings[0].ids[0] !== "AIKIDO-MALWARE"
    || !checked.out.includes("aikido last sync failed")) throw new Error(checked.out);
const overlap = await run(["fastvuln", "check", "--json", "npm", PACKAGES.evil, VERSION], { env: directEnv });
if (overlap.code !== 1 || JSON.parse(overlap.stdout).results[0].findings.length !== 2) throw new Error(overlap.out);
await must("dropped row does not block", run(["fastvuln", "check", "npm", PACKAGES.clean, VERSION], { env: directEnv }));
await must("opt-out ignores the installed feed", run(checkArgs, { env: { ...directEnv, FASTVULN_SOURCES: "osv" } }));
const lockfile = join(WORK, "package-lock.json");
writeFileSync(lockfile, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, [`node_modules/${PACKAGES.feed}`]: { version: VERSION } } }));
const scanned = await run(["fastvuln", "scan", "--json", "--lockfile", lockfile], { env: directEnv });
if (scanned.code !== 1 || JSON.parse(scanned.stdout).summary.malware !== 1) throw new Error(scanned.out);
await must("clear the fixture failure", pairSync());
console.log("ok   check/scan and Aikido pair (ETag, optional failure, overlap, filtering, opt-out)");


// --- managers ---

type Manager = {
  name: string;
  tools: string[]; // must be on PATH
  setup?: () => Promise<void>;
  project: (dir: string) => void;
  install: (pkg: string) => string[];
  installed: (dir: string, pkg: string) => boolean;
};

const pyMod = (pkg: string) => pkg.replaceAll("-", "_");
const sitePackages = (venv: string, pkg: string) => {
  const lib = join(venv, process.platform === "win32" ? "Lib" : "lib");
  if (!existsSync(lib)) return false;
  if (process.platform === "win32") return existsSync(join(lib, "site-packages", pyMod(pkg)));
  return readdirSync(lib).some((py) => existsSync(join(lib, py, "site-packages", pyMod(pkg))));
};
const packageJSON = (dir: string) => writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "e2e", version: "1.0.0", private: true }));
const pyproject = (dir: string, extra = "") =>
  writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "e2e"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = []\n${extra}`);

const BUN_TEMPLATE = join(WORK, "bun-template");

const managers: Manager[] = [
  {
    name: "bun",
    tools: [],
    async setup() {
      mkdirSync(BUN_TEMPLATE);
      writeFileSync(join(BUN_TEMPLATE, "package.json"), JSON.stringify({ name: "e2e", private: true, devDependencies: { "@nsxbet/fastvuln-bun-scanner": extraNpm["@nsxbet/fastvuln-bun-scanner"]?.version } }));
      // Bun refuses every install while the configured scanner is not
      // installed: install it first, then configure it.
      const bunfig = join(BUN_TEMPLATE, "bunfig.toml");
      writeFileSync(bunfig, `[install]\nregistry = "${server.url}/npm/"\n`);
      await must("bun: install the scanner", run([process.execPath, "install"], { cwd: BUN_TEMPLATE, env: { ...env, FASTVULN_CACHE_DIR: FRESH } }));
      writeFileSync(bunfig, `[install]\nregistry = "${server.url}/npm/"\n\n[install.security]\nscanner = "@nsxbet/fastvuln-bun-scanner"\n`);
    },
    project: (dir) => cpSync(BUN_TEMPLATE, dir, { recursive: true }),
    install: (pkg) => [process.execPath, "add", `${pkg}@${VERSION}`],
    installed: (dir, pkg) => existsSync(join(dir, "node_modules", pkg, "package.json")),
  },
  {
    name: "pnpm",
    tools: ["pnpm"],
    setup: async () => void (await must("pnpm: hook install", run(["fastvuln", "hook", "install", "pnpm"], { env }))),
    project: packageJSON,
    install: (pkg) => ["pnpm", "add", `${pkg}@${VERSION}`],
    installed: (dir, pkg) => existsSync(join(dir, "node_modules", pkg, "package.json")),
  },
  {
    name: "poetry",
    tools: ["poetry"],
    setup: async () => void (await must("poetry: hook install", run(["fastvuln", "hook", "install", "poetry"], { env }))),
    project: (dir) =>
      pyproject(dir, `\n[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\nname = "e2e"\nurl = "${server.url}/simple/"\npriority = "primary"\n`),
    install: (pkg) => ["poetry", "add", `${pkg}==${VERSION}`],
    installed: (dir, pkg) => sitePackages(join(dir, ".venv"), pkg),
  },
  {
    name: "npm",
    tools: ["npm"],
    project: packageJSON,
    install: (pkg) => ["fastvuln", "npm", "install", `${pkg}@${VERSION}`],
    installed: (dir, pkg) => existsSync(join(dir, "node_modules", pkg, "package.json")),
  },
  {
    name: "pip",
    tools: ["python3"],
    async setup() {
      // pip comes from a venv: python -m venv bundles it, no download.
      const venv = join(WORK, "pip-venv");
      await must("pip: venv", run(["python3", "-m", "venv", venv], { env }));
      const pipBin = join(WORK, "pip-bin");
      mkdirSync(pipBin);
      symlinkSync(join(venv, "bin", "pip"), join(pipBin, "pip"));
      env.PATH = `${pipBin}:${env.PATH}`;
    },
    project: () => {},
    install: (pkg) => ["fastvuln", "pip", "install", "--target", "site", `${pkg}==${VERSION}`],
    installed: (dir, pkg) => existsSync(join(dir, "site", pyMod(pkg))),
  },
  {
    name: "uv",
    tools: ["uv"],
    project: (dir) => pyproject(dir),
    install: (pkg) => ["fastvuln", "uv", "add", `${pkg}==${VERSION}`],
    installed: (dir, pkg) => sitePackages(join(dir, ".venv"), pkg),
  },
];

// --- cases: the database's state × what is installed ---

type Case = {
  name: string;
  db: "fresh" | "stale" | "missing";
  stream: "up" | "down";
  pkg: keyof typeof PACKAGES;
  env?: Record<string, string>;
  want: "installed" | "refused";
  // why: a refusal must give the case's reason, not any failure.
  why?: RegExp;
  managers?: string[];
};

const cases: Case[] = [
  { name: "fresh: clean package", db: "fresh", stream: "up", pkg: "clean", want: "installed" },
  { name: "fresh: low vulnerability warns", db: "fresh", stream: "up", pkg: "low", want: "installed" },
  { name: "fresh: high vulnerability", db: "fresh", stream: "up", pkg: "vuln", want: "refused", why: /GHSA-e2e-vuln/ },
  { name: "fresh: feed-only malware", managers: ["npm", "pip"], db: "fresh", stream: "up", pkg: "feed", want: "refused", why: /AIKIDO-MALWARE/ },
  { name: "fresh: feed disabled", managers: ["npm", "pip"], db: "fresh", stream: "up", pkg: "feed", want: "installed", env: { FASTVULN_SOURCES: "osv" } },
  { name: "fresh: malware", db: "fresh", stream: "up", pkg: "evil", want: "refused", why: /MAL-2026-e2e/ },
  { name: "fresh: FASTVULN_FATAL_SEVERITY=none lets a high one in", db: "fresh", stream: "up", pkg: "vuln", env: { FASTVULN_FATAL_SEVERITY: "none" }, want: "installed" },
  { name: "fresh, sync failing: clean package", db: "fresh", stream: "down", pkg: "clean", want: "installed" },
  { name: "missing: synced at install", db: "missing", stream: "up", pkg: "clean", want: "installed" },
  { name: "missing, sync failing", db: "missing", stream: "down", pkg: "clean", want: "refused", why: /no local (vulnerability )?database/i },
  { name: "stale, sync failing", db: "stale", stream: "down", pkg: "clean", want: "refused", why: /stale/i },
  { name: "stale, sync failing, FASTVULN_ALLOW_STALE=1", db: "stale", stream: "down", pkg: "clean", env: { FASTVULN_ALLOW_STALE: "1" }, want: "installed" },
  { name: "stale, sync failing: malware still refused", db: "stale", stream: "down", pkg: "evil", env: { FASTVULN_ALLOW_STALE: "1" }, want: "refused", why: /MAL-2026-e2e/ },
];

const only = process.env.E2E_ONLY?.split(",").filter(Boolean);
const results: { manager: string; case: string; ok: boolean; detail: string; ms: number; out?: string }[] = [];
let failed = false;

for (const m of managers) {
  if (only && !only.includes(m.name)) continue;
  const missing = m.tools.filter((t) => !which(t));
  if (m.name === "poetry" && !process.env.E2E_POETRY && !process.env.CI) missing.push("E2E_POETRY=1");
  if (missing.length) {
    const msg = `skipped: needs ${missing.join(", ")}`;
    results.push({ manager: m.name, case: "-", ok: !process.env.E2E_REQUIRE, detail: msg, ms: 0 });
    if (process.env.E2E_REQUIRE) failed = true;
    continue;
  }
  await m.setup?.();
  for (const c of cases) {
    if (c.managers && !c.managers.includes(m.name)) continue;
    const dir = join(WORK, "cases", `${m.name}-${cases.indexOf(c)}`);
    mkdirSync(dir, { recursive: true });
    m.project(dir);
    const cache = join(dir, ".fastvuln-cache");
    if (c.db !== "missing") cpSync(FRESH, cache, { recursive: true });
    if (c.db === "stale") {
      const wait = 1100 - (Date.now() - publishedAt);
      if (wait > 0) await Bun.sleep(wait);
    }
    const caseEnv = {
      ...env,
      FASTVULN_CACHE_DIR: cache,
      FASTVULN_OCI_REPO: c.stream === "up" ? STREAM : DOWN,
      ...(c.db === "stale" ? { FASTVULN_MAX_AGE: "1s" } : {}),
      ...c.env,
    };
    const pkg = PACKAGES[c.pkg];
    const r = await run(m.install(pkg), { cwd: dir, env: caseEnv });
    const installed = m.installed(dir, pkg);
    const got = r.code === 0 && installed ? "installed" : r.code !== 0 && !installed ? "refused" : `exit ${r.code}, ${installed ? "" : "not "}installed`;
    const ok = got === c.want && (!c.why || c.why.test(r.out)) && !r.out.includes("osv.dev/vulnerability/AIKIDO-MALWARE");
    if (!ok) failed = true;
    results.push({ manager: m.name, case: c.name, ok, detail: ok ? got : `want ${c.want}, got ${got}\n${indent(r.out)}`, ms: r.ms, out: r.out });
  }
}

server.stop();
for (const r of results) {
  console.log(`${r.ok ? "ok  " : "FAIL"} ${r.manager.padEnd(7)} ${r.case.padEnd(55)} ${r.ms ? `${Math.round(r.ms)} ms`.padStart(8) : "".padStart(8)}  ${r.ok ? r.detail : ""}`);
  if (!r.ok) console.log(r.detail);
  else if (show && r.out) console.log(indent(r.out));
}
const ran = results.filter((r) => r.case !== "-");
console.log(`\n${ran.filter((r) => r.ok).length} of ${ran.length} cases passed across ${new Set(ran.map((r) => r.manager)).size} managers${keep ? `; work dir ${WORK}` : ""}`);
if (!keep) {
  // Some tools cache read-only files (virtualenv's pip image).
  if (process.platform !== "win32") await run(["chmod", "-R", "u+w", WORK], { cwd: tmpdir() });
  rmSync(WORK, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);

function indent(s: string): string {
  return s
    .trim()
    .split("\n")
    .slice(-15)
    .map((l) => "       | " + l)
    .join("\n");
}
