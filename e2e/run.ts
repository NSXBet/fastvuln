// End-to-end run: real package managers installing from a local registry and
// index, checked by fastvuln against a database built and published on the
// spot. See README.md.
//
//   bun e2e/run.ts                 every manager on PATH
//   E2E_ONLY=npm,uv bun e2e/run.ts some of them
//   E2E_SHOW=1 bun e2e/run.ts      print what each tool printed
//   E2E_REQUIRE=1                  a manager missing from PATH fails the run (CI)
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { childEnvironment } from "./child-env";
import { POETRY_VERSION, startWheelIndex } from "./poetry";
import { PACKAGES, startServer, VERSION } from "./server";

const ROOT = resolve(import.meta.dir, "..");
const WORK = mkdtempSync(join(tmpdir(), "fastvuln-e2e-"));
const BIN = join(WORK, "bin");
const exe = process.platform === "win32" ? ".exe" : "";
const keep = process.env.E2E_KEEP === "1";
const show = process.env.E2E_SHOW === "1";
const childBase = childEnvironment(process.env);
const pythonGuard = join(import.meta.dir, "poetry-network");
const networkViolation = join(WORK, "network-violation");

type Run = { code: number; out: string; stdout: string; ms: number };

// run is async: the fixture server lives in this process and must keep
// answering while a child runs.
async function run(cmd: string[], opts: { cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number } = {}): Promise<Run> {
  const start = performance.now();
  const p = Bun.spawn(cmd, { cwd: opts.cwd ?? WORK, env: opts.env ?? childBase, stdout: "pipe", stderr: "pipe", timeout: opts.timeoutMs ?? 180_000 });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  if (existsSync(networkViolation) || (out + err).includes("test network guard blocked a non-loopback request")) {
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
// Module preparation is separate (mise run bootstrap). Fixture builds
// must never fetch modules or toolchains, even with private module settings.
const buildEnv = {
  ...childBase, GOPROXY: "off", GONOPROXY: "none", GOPRIVATE: "", GOSUMDB: "off", GOTOOLCHAIN: "local",
};
await must("build fastvuln (prepare modules with mise run bootstrap)", run(
  ["go", "build", "-mod=readonly", "-tags", "fastvuln_e2e", "-o", join(BIN, "fastvuln" + exe), "./cmd/fastvuln"],
  { cwd: join(ROOT, "apps/cli"), env: buildEnv },
));
await must("build fastvuln-build (prepare modules with mise run bootstrap)", run(
  ["go", "build", "-mod=readonly", "-o", join(BIN, "fastvuln-build" + exe), "./cmd/fastvuln-build"],
  { cwd: join(ROOT, "packages/fastvuln"), env: buildEnv },
));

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
mkdirSync(join(WORK, "runtime"), { mode: 0o700 });

const env: Record<string, string | undefined> = {
  ...childBase,
  PATH: `${BIN}${process.platform === "win32" ? ";" : ":"}${process.env.PATH}`,
  HOME,
  USERPROFILE: HOME,
  TMPDIR: join(WORK, "tmp"),
  XDG_CONFIG_HOME: join(HOME, ".config"),
  XDG_CACHE_HOME: join(HOME, ".cache"),
  XDG_DATA_HOME: join(HOME, ".local/share"),
  XDG_RUNTIME_DIR: join(WORK, "runtime"),
  FASTVULN_BIN: join(BIN, "fastvuln" + exe),
  FASTVULN_OCI_REPO: STREAM,
  FASTVULN_SOURCES: undefined,
  FASTVULN_SCHEMA_VERSION: "2", // Bun exercises the packed client and scanner with the real v2 CLI.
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
  FASTVULN_PROXY: undefined,
  FASTVULN_PROXY_HOSTS: undefined,
  FASTVULN_PROXY_DEBUG: undefined,
  FASTVULN_PROXY_ACTIVE: undefined,
  HTTP_PROXY: undefined,
  http_proxy: undefined,
  HTTPS_PROXY: undefined,
  https_proxy: undefined,
  NO_PROXY: undefined,
  no_proxy: undefined,
  npm_config_registry: `${server.url}/npm/`,
  pnpm_config_registry: `${server.url}/npm/`,
  npm_config_cache: join(WORK, "npm-cache"),
  npm_config_store_dir: join(WORK, "pnpm-store"),
  pnpm_config_store_dir: join(WORK, "pnpm-store"),
  pnpm_config_update_notifier: "false",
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
  PYTHONPATH: pythonGuard,
  PYTHONDONTWRITEBYTECODE: "1",
  FASTVULN_E2E_NETWORK_VIOLATION: networkViolation,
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
const v2 = await run(["fastvuln", "scan", "--schema-version", "2", "--lockfile", lockfile], { env: directEnv });
const report = JSON.parse(v2.stdout);
if (v2.code !== 1 || report.results[0].findings[0].source !== "aikido" ||
    !report.sources?.some((s: { name: string; status: string; answered: boolean }) =>
      s.name === "aikido" && s.status === "fresh" && s.answered)) throw new Error(v2.out);
console.log("ok   check/scan and Aikido pair (ETag, optional failure, overlap, filtering, opt-out, v2 provenance)");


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
const POETRY_PLUGIN = join(WORK, "poetry-plugin");
const poetrySource = (url: string) =>
  `\n[[tool.poetry.source]]\nname = "e2e"\nurl = "${url}"\npriority = "primary"\n`;
const poetryProject = (dir: string) =>
  pyproject(dir, `\n[tool.poetry]\npackage-mode = false\n${poetrySource(`${server.url}/simple/`)}`);

async function poetryInstallerSmoke(index: string) {
  const root = join(WORK, "poetry-installer");
  const venv = join(root, "venv");
  const config = join(root, "config");
  const project = join(root, "project");
  mkdirSync(config, { recursive: true });
  mkdirSync(project);
  writeFileSync(join(config, "pyproject.toml"), poetrySource(index));

  await must("poetry installer: create disposable venv", run(["python3", "-m", "venv", venv], { env }));
  const tools = join(venv, process.platform === "win32" ? "Scripts" : "bin");
  const python = join(tools, "python" + exe);
  const smokeEnv = {
    ...env,
    PATH: `${tools}${delimiter}${env.PATH}`,
    POETRY_CONFIG_DIR: config,
    POETRY_CACHE_DIR: join(root, "cache"),
    PIP_INDEX_URL: index,
    FASTVULN_CACHE_DIR: FRESH,
    VIRTUAL_ENV: undefined,
  };
  await must("poetry installer: install Poetry from the wheel index", run(
    [python, "-m", "pip", "install", "--no-cache-dir", `poetry==${POETRY_VERSION}`], { env: smokeEnv },
  ));
  await must("poetry installer: fastvuln hook install poetry", run(["fastvuln", "hook", "install", "poetry"], { env: smokeEnv }));
  const plugins = await must("poetry installer: show installed plugin", run(["poetry", "self", "show", "plugins"], { env: smokeEnv }));
  if (!plugins.stdout.includes("fastvuln-poetry")) throw new Error(plugins.out);
  poetryProject(project);
  const check = await run(["poetry", "add", `${PACKAGES.feed}==${VERSION}`], { cwd: project, env: smokeEnv });
  if (check.code === 0 || !check.out.includes("AIKIDO-MALWARE")) throw new Error(check.out);
  console.log("ok   poetry installer smoke (local wheels, installed plugin refused feed-only malware)");
}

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
    tools: ["poetry", "python3"],
    async setup() {
      const src = join(WORK, "poetry-plugin-src");
      const dist = join(src, "dist");
      const manifest = readFileSync(join(ROOT, "apps/cli/cmd/fastvuln/hooks/poetry/pyproject.toml"), "utf8");
      const plugin = await must("poetry: render hook", run(["fastvuln", "hook", "print", "poetry"], { env }));
      mkdirSync(src);
      writeFileSync(join(src, "fastvuln_poetry.py"), plugin.stdout);
      const wheelhouse = process.env.E2E_POETRY_WHEELHOUSE;
      if (!wheelhouse && process.env.E2E_REQUIRE) throw new Error("set E2E_POETRY_WHEELHOUSE to run the required Poetry installer smoke");
      const index = wheelhouse ? startWheelIndex(wheelhouse) : undefined;
      try {
        const source = index?.url ?? `${server.url}/simple/`;
        writeFileSync(join(src, "pyproject.toml"), manifest + poetrySource(source));
        // Use Poetry's installed backend or the loopback wheel index. The
        // matrix loads this wheel without changing the Poetry installation.
        await must("poetry: build hook wheel", run(["poetry", "build", "-f", "wheel"], {
          cwd: src, env: { ...env, PIP_INDEX_URL: source },
        }));
        const wheel = readdirSync(dist).find((file) => file.endsWith(".whl"));
        if (!wheel) throw new Error("Poetry did not build a plugin wheel");
        await must("poetry: unpack hook wheel", run(["python3", "-m", "zipfile", "-e", join(dist, wheel), POETRY_PLUGIN], { env }));
        if (index) await poetryInstallerSmoke(index.url);
        else console.log("skip poetry installer smoke (set E2E_POETRY_WHEELHOUSE)");
      } finally {
        index?.stop();
      }
    },
    project: poetryProject,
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
  feed?: "down" | "stale" | "off";
  pkg: keyof typeof PACKAGES;
  env?: Record<string, string>;
  want: "installed" | "refused";
  // Output must give the reason for a refusal or an expected warning.
  why?: RegExp[];
};

const cases: Case[] = [
  { name: "fresh: clean package", db: "fresh", stream: "up", pkg: "clean", want: "installed" },
  { name: "fresh: low vulnerability warns", db: "fresh", stream: "up", pkg: "low", want: "installed" },
  { name: "fresh: high vulnerability", db: "fresh", stream: "up", pkg: "vuln", want: "refused", why: [/GHSA-e2e-vuln/] },
  { name: "fresh: feed-only malware", db: "fresh", stream: "up", pkg: "feed", want: "refused", why: [/AIKIDO-MALWARE/] },
  { name: "feed off: feed-only package", db: "fresh", stream: "up", feed: "off", pkg: "feed", want: "installed" },
  { name: "feed down: OSV allows package", db: "fresh", stream: "up", feed: "down", pkg: "feed", want: "installed", why: [/aikido: sync failed/] },
  { name: "feed down: OSV refuses package", db: "fresh", stream: "up", feed: "down", pkg: "evil", want: "refused", why: [/aikido: sync failed/, /MAL-2026-e2e/] },
  { name: "feed stale: OSV allows package", db: "fresh", stream: "up", feed: "stale", pkg: "clean", want: "installed", why: [/aikido database is stale/] },
  { name: "feed stale: last-known malware refused", db: "fresh", stream: "up", feed: "stale", pkg: "feed", want: "refused", why: [/aikido database is stale/, /AIKIDO-MALWARE/] },
  { name: "fresh: malware", db: "fresh", stream: "up", pkg: "evil", want: "refused", why: [/MAL-2026-e2e/] },
  { name: "fresh: FASTVULN_FATAL_SEVERITY=none lets a high one in", db: "fresh", stream: "up", pkg: "vuln", env: { FASTVULN_FATAL_SEVERITY: "none" }, want: "installed" },
  { name: "fresh, sync failing: clean package", db: "fresh", stream: "down", pkg: "clean", want: "installed" },
  { name: "missing: synced at install", db: "missing", stream: "up", pkg: "clean", want: "installed" },
  { name: "missing, sync failing", db: "missing", stream: "down", pkg: "clean", want: "refused", why: [/no local (vulnerability )?database/i] },
  { name: "stale, sync failing", db: "stale", stream: "down", pkg: "clean", want: "refused", why: [/stale/i] },
  { name: "stale, sync failing, FASTVULN_ALLOW_STALE=1", db: "stale", stream: "down", pkg: "clean", env: { FASTVULN_ALLOW_STALE: "1" }, want: "installed" },
  { name: "stale, sync failing: malware still refused", db: "stale", stream: "down", pkg: "evil", env: { FASTVULN_ALLOW_STALE: "1" }, want: "refused", why: [/MAL-2026-e2e/] },
];

const only = process.env.E2E_ONLY?.split(",").filter(Boolean);
const results: { manager: string; case: string; ok: boolean; detail: string; ms: number; code?: number; out?: string }[] = [];
let failed = false;

for (const m of managers) {
  if (only && !only.includes(m.name)) continue;
  const missing = m.tools.filter((t) => !which(t));
  if (missing.length) {
    const msg = `skipped: needs ${missing.join(", ")}`;
    results.push({ manager: m.name, case: "-", ok: !process.env.E2E_REQUIRE, detail: msg, ms: 0 });
    if (process.env.E2E_REQUIRE) failed = true;
    continue;
  }
  await m.setup?.();
  for (const c of cases) {
    const dir = join(WORK, "cases", `${m.name}-${cases.indexOf(c)}`);
    mkdirSync(dir, { recursive: true });
    m.project(dir);
    const cache = join(dir, ".fastvuln-cache");
    if (c.db !== "missing") cpSync(FRESH, cache, { recursive: true });
    const feedDir = join(cache, "aikido");
    if (c.feed === "down") rmSync(feedDir, { recursive: true, force: true });
    if (c.feed === "stale") {
      const current = readFileSync(join(feedDir, "CURRENT"), "utf8").trim();
      const path = join(feedDir, current, "state.json");
      const state = JSON.parse(readFileSync(path, "utf8"));
      state.verified_at = new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString();
      // Keep the poll recent so the install sees the old snapshot before
      // the normal short retry interval for stale data has elapsed.
      state.checked_at = new Date().toISOString();
      writeFileSync(path, JSON.stringify(state));
    }
    if (c.db === "stale") {
      const wait = 1100 - (Date.now() - publishedAt);
      if (wait > 0) await Bun.sleep(wait);
    }
    const caseEnv = {
      ...env,
      FASTVULN_CACHE_DIR: cache,
      FASTVULN_OCI_REPO: c.stream === "up" ? STREAM : DOWN,
      ...(m.name === "poetry" ? { PYTHONPATH: [pythonGuard, POETRY_PLUGIN].join(delimiter) } : {}),
      ...(c.feed === "off" ? { FASTVULN_SOURCES: "osv" } : {}),
      ...(c.db === "stale" ? { FASTVULN_MAX_AGE: "1s" } : {}),
      ...c.env,
    };
    const pkg = PACKAGES[c.pkg];
    const before = server.feedRequests();
    server.feedDown(c.feed === "down");
    const r = await run(m.install(pkg), { cwd: dir, env: caseEnv }).finally(() => server.feedDown(false));
    const installed = m.installed(dir, pkg);
    const got = r.code === 0 && installed ? "installed" : r.code !== 0 && !installed ? "refused" : `exit ${r.code}, ${installed ? "" : "not "}installed`;
    const contacted = server.feedRequests() > before;
    const feedOK = c.feed === "off" ? !contacted && !/aikido/i.test(r.out) : c.feed !== "down" || contacted;
    const ok = got === c.want && (c.why?.every((why) => why.test(r.out)) ?? true) && feedOK && !r.out.includes("osv.dev/vulnerability/AIKIDO-MALWARE");
    if (!ok) failed = true;
    results.push({ manager: m.name, case: c.name, ok, detail: ok ? got : `want ${c.want}, got ${got}; feed requests: ${server.feedRequests() - before}\n${indent(r.out)}`, ms: r.ms, code: r.code, out: r.out });
  }
}

// --- the install proxy: FASTVULN_PROXY=1 ---
//
// The wrapper starts a proxy for the command and the tool downloads through
// it. Each case has caches of its own, so "cold" means the tool has to ask
// the registry for the file. A case passes on three things: the exit code,
// what the output says, and whether the registry handed the file out.

// The proxy a user already had, for the cases that configure one: a plain
// HTTP forward proxy that remembers what went through it.
const userProxySeen: string[] = [];
const userProxy = createServer((req, res) => {
  userProxySeen.push(req.url ?? "");
  if (!req.url?.startsWith(`${server.url}/`)) {
    writeFileSync(networkViolation, "test network guard blocked a non-loopback request\n");
    res.writeHead(403).end();
    return;
  }
  const out = httpRequest(req.url ?? "", { method: req.method, headers: req.headers }, (r) => {
    res.writeHead(r.statusCode ?? 502, r.headers);
    r.pipe(res);
  });
  out.on("error", () => {
    res.writeHead(502);
    res.end();
  });
  req.pipe(out);
});
await new Promise<void>((ready) => userProxy.listen(0, "127.0.0.1", ready));
const userProxyURL = `http://127.0.0.1:${(userProxy.address() as AddressInfo).port}`;

type ProxyCase = {
  tool: "npm" | "npx" | "pip" | "uv" | "uvx";
  name: string;
  pkg: keyof typeof PACKAGES;
  project?: (dir: string) => void;
  // env adds to the environment of cmd (and of warm), given the case directory.
  env?: (dir: string) => Record<string, string>;
  // warm runs first, the real tool with no fastvuln in front and the same
  // caches: afterwards the package is in the tool's cache.
  warm?: (pkg: string) => string[];
  cmd: (pkg: string) => string[];
  want: "ok" | "refused";
  // says must match the output, and silent must not.
  says: (pkg: string) => RegExp;
  silent?: RegExp;
  // served: whether the registry hands the package file out during cmd.
  served: boolean;
  // via: the requests of cmd must leave through the proxy of the user.
  via?: boolean;
};

const proxyAllowed = (pkg: string) => new RegExp(`fastvuln proxy: allow GET \\S*${pkg.replaceAll("-", "[-_]")}-`);
const proxyRefused = /fastvuln proxy: refuse/;
const blockedBy = (id: string) => () => new RegExp(`fastvuln blocked the install:[\\s\\S]*${id}`);
const itRan = (pkg: string) => new RegExp(`^ran ${pkg}$`, "m");

const proxyCases: ProxyCase[] = [
  {
    tool: "npx", name: "proxy still refuses downloads with the pre-check off", pkg: "evil",
    env: () => ({ FASTVULN_HOOK: "0" }), cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`],
    want: "refused", says: () => proxyRefused, served: false,
  },
  // npm: exec is not an install command, so only the proxy stands in its way.
  { tool: "npm", name: "proxy, cold cache: npm exec of malware refused at the download", pkg: "evil", project: packageJSON,
    cmd: (pkg) => ["fastvuln", "npm", "exec", "--yes", "--", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), served: false },
  { tool: "npm", name: "proxy, cold cache: a clean package installs through it", pkg: "clean", project: packageJSON,
    cmd: (pkg) => ["fastvuln", "npm", "install", `${pkg}@${VERSION}`], want: "ok", says: proxyAllowed, served: true },
  { tool: "npm", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil", project: packageJSON,
    warm: (pkg) => ["npm", "install", "--prefix", "warm", `${pkg}@${VERSION}`],
    cmd: (pkg) => ["fastvuln", "npm", "install", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  { tool: "npx", name: "proxy, cold cache: malware refused at the download", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  { tool: "npx", name: "proxy, cold cache: a high vulnerability refused at the download", pkg: "vuln",
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("GHSA-e2e-vuln"), silent: /^ran /m, served: false },
  { tool: "npx", name: "proxy, cold cache: a clean package runs", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "ok", says: itRan, served: true },
  // A proxy and a noproxy of the user in .npmrc must not send npm around the proxy.
  { tool: "npx", name: "proxy, cold cache: a proxy and noproxy in .npmrc do not bypass it", pkg: "evil",
    project: (dir) => writeFileSync(join(dir, "user.npmrc"), "proxy=http://127.0.0.1:1\nhttps-proxy=http://127.0.0.1:1\nnoproxy=127.0.0.1\n"),
    env: (dir) => ({ npm_config_userconfig: join(dir, "user.npmrc") }),
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  // The documented gap: npx has no pre-install check, and a cached package
  // makes no request for the proxy to refuse.
  { tool: "npx", name: "proxy, warm cache: not seen, the package runs (documented gap)", pkg: "evil",
    warm: (pkg) => ["npx", "--yes", `${pkg}@${VERSION}`],
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "ok", says: itRan, silent: proxyRefused, served: false },

  // pip: download is not an install command either.
  { tool: "pip", name: "proxy, cold cache: pip download of malware refused", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), served: false },
  // A proxy of the user in pip.conf wins over the environment for pip. It
  // must not send pip around the install proxy, and it stays the way out:
  // the install proxy sends its own requests through it.
  { tool: "pip", name: "proxy, cold cache: a proxy in pip.conf does not bypass it", pkg: "evil",
    project: (dir) => writeFileSync(join(dir, "pip.conf"), `[global]\nproxy = ${userProxyURL}\n`),
    env: (dir) => ({ PIP_CONFIG_FILE: join(dir, "pip.conf") }),
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), served: false, via: true },
  { tool: "pip", name: "proxy, cold cache: a proxy in pip.conf stays the way out", pkg: "clean",
    project: (dir) => writeFileSync(join(dir, "pip.conf"), `[global]\nproxy = ${userProxyURL}\n`),
    env: (dir) => ({ PIP_CONFIG_FILE: join(dir, "pip.conf") }),
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`], want: "ok", says: proxyAllowed, served: true, via: true },
  { tool: "pip", name: "proxy, cold cache: a clean package installs through it", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "pip", "install", "--target", "site", `${pkg}==${VERSION}`], want: "ok", says: proxyAllowed, served: true },
  { tool: "pip", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil",
    warm: (pkg) => ["pip", "download", "--no-deps", "-d", "warm", `${pkg}==${VERSION}`],
    cmd: (pkg) => ["fastvuln", "pip", "install", "--target", "site", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  // uv: --with adds a package no lockfile names.
  { tool: "uv", name: "proxy, cold cache: uv run --with malware refused at the download", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "uv", "run", "--no-project", "--with", `${pkg}==${VERSION}`, "python", "-c", "print('ran python')"], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  { tool: "uv", name: "proxy, cold cache: a clean package installs through it", pkg: "clean", project: (dir) => pyproject(dir),
    cmd: (pkg) => ["fastvuln", "uv", "add", `${pkg}==${VERSION}`], want: "ok", says: proxyAllowed, served: true },
  { tool: "uv", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil", project: (dir) => pyproject(dir),
    warm: (pkg) => ["uv", "run", "--no-project", "--with", `${pkg}==${VERSION}`, "python", "-c", "pass"],
    cmd: (pkg) => ["fastvuln", "uv", "add", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  { tool: "uvx", name: "proxy, cold cache: malware refused at the download", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  { tool: "uvx", name: "proxy, cold cache: a clean package runs", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "ok", says: itRan, served: true },
  { tool: "uvx", name: "proxy, warm cache: not seen, the package runs (documented gap)", pkg: "evil",
    warm: (pkg) => ["uvx", "--from", `${pkg}==${VERSION}`, pkg],
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "ok", says: itRan, silent: proxyRefused, served: false },
];

const proxyNeeds: Record<ProxyCase["tool"], string[]> = { npm: ["npm"], npx: ["npx"], pip: ["python3"], uv: ["uv"], uvx: ["uvx"] };
// The wrapper checks pip, uv and npm; npx and uvx go with the tool they ship with.
const proxyGroup: Record<ProxyCase["tool"], string> = { npm: "npm", npx: "npm", pip: "pip", uv: "uv", uvx: "uv" };

for (const tool of ["npm", "npx", "pip", "uv", "uvx"] as const) {
  if (only && !only.includes(tool) && !only.includes(proxyGroup[tool])) continue;
  const missing = proxyNeeds[tool].filter((t) => !which(t));
  if (tool === "pip" && !missing.length && !existsSync(join(WORK, "pip-bin"))) await managers.find((m) => m.name === "pip")!.setup!();
  if (missing.length) {
    results.push({ manager: tool, case: "-", ok: !process.env.E2E_REQUIRE, detail: `skipped: needs ${missing.join(", ")}`, ms: 0 });
    if (process.env.E2E_REQUIRE) failed = true;
    continue;
  }
  const mine = proxyCases.filter((c) => c.tool === tool);
  for (const c of mine) {
    const dir = join(WORK, "cases", `proxy-${tool}-${mine.indexOf(c)}`);
    mkdirSync(dir, { recursive: true });
    c.project?.(dir);
    const cache = join(dir, ".fastvuln-cache");
    cpSync(FRESH, cache, { recursive: true });
    const pkg = PACKAGES[c.pkg];
    const toolEnv = {
      ...env,
      FASTVULN_CACHE_DIR: cache,
      npm_config_cache: join(dir, ".npm-cache"),
      PIP_CACHE_DIR: join(dir, ".pip-cache"),
      // pip keeps nothing from a plain-HTTP origin in its cache unless the
      // host is trusted; PyPI is HTTPS, so there it caches as these cases do.
      PIP_TRUSTED_HOST: "127.0.0.1",
      UV_CACHE_DIR: join(dir, ".uv-cache"),
      ...c.env?.(dir),
    };
    if (c.warm) await must(`${tool}: warm the cache with ${pkg}`, run(c.warm(pkg), { cwd: dir, env: toolEnv }));
    const before = server.served().length;
    const beforeVia = userProxySeen.length;
    const r = await run(c.cmd(pkg), {
      cwd: dir,
      env: { ...toolEnv, FASTVULN_PROXY: "1", FASTVULN_PROXY_HOSTS: `${proxyGroup[tool] === "npm" ? "npm" : "pypi"}=${new URL(server.url).host}`, FASTVULN_PROXY_DEBUG: "1" },
    });
    const file = new RegExp(`^${pkg.replaceAll("-", "[-_]")}-`);
    const served = server.served().slice(before).some((f) => file.test(f));
    const problems = [
      (r.code === 0) === (c.want === "ok") ? "" : `want ${c.want}, got exit ${r.code}`,
      c.says(pkg).test(r.out) ? "" : `the output does not match ${c.says(pkg)}`,
      c.silent && c.silent.test(r.out) ? `the output matches ${c.silent}` : "",
      served === c.served ? "" : c.served ? "the registry was not asked for the file" : "the registry handed the file out",
      !c.via || userProxySeen.length > beforeVia ? "" : "nothing went through the proxy of the user",
    ].filter(Boolean);
    const ok = problems.length === 0;
    if (!ok) failed = true;
    results.push({ manager: tool, case: c.name, ok, detail: ok ? (c.want === "ok" ? "ran" : "refused") : `${problems.join("; ")}\n${indent(r.out)}`, ms: r.ms, code: r.code, out: r.out });
  }
}

server.stop();
userProxy.close();
console.log(`      ${"Manager".padEnd(7)} ${"Case".padEnd(66)} ${"Time".padStart(8)} Exit Result`);
for (const r of results) {
  console.log(`${r.ok ? "ok  " : "FAIL"} ${r.manager.padEnd(7)} ${r.case.padEnd(66)} ${r.ms ? `${Math.round(r.ms)} ms`.padStart(8) : "".padStart(8)} ${String(r.code ?? "-").padStart(4)} ${r.ok ? r.detail : ""}`);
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
