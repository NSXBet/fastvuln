// End-to-end run: real package managers installing from a local registry and
// index, checked by fastvuln against a database built and published on the
// spot. See README.md.
//
//   bun e2e/run.ts                 every manager on PATH
//   E2E_ONLY=npm,uv bun e2e/run.ts some of them
//   E2E_SHOW=1 bun e2e/run.ts      print what each tool printed
//   E2E_REQUIRE=1                  a manager missing from PATH fails the run (CI)
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { childEnvironment } from "./child-env";
import { checkBlock, checkDefaults, primaryLayers, primaryScenarios, proxyScenarios, recordRows, render, replaceBlock, requiredRows, unproven, type Row } from "./contract";
import { contractProbes } from "./contract-probes";
import { installGitNetworkGuard } from "./git-network";
import { POETRY_VERSION, startWheelIndex } from "./poetry";
import { proxyCoverage } from "./proxy-coverage";
import { runcheck, runcheckBenchmark } from "./runcheck";
import { BUILD_MARKER, DEFERRED_BUILD, EDITABLE, editableProject, HASH_PIN, MARKER_ENV, PACKAGES, PRIVATE_WHEEL, ROLLOVER, SOURCE_ONLY, startPipTLS, startServer, SUBPROJECT, VERSION } from "./server";

const ROOT = resolve(import.meta.dir, "..");
const WORK = mkdtempSync(join(tmpdir(), "fastvuln-e2e-"));
const BIN = join(WORK, "bin");
const exe = process.platform === "win32" ? ".exe" : "";
const keep = process.env.E2E_KEEP === "1";
const show = process.env.E2E_SHOW === "1";
const childBase = childEnvironment(process.env);
const pythonGuard = join(import.meta.dir, "poetry-network");
const networkViolation = join(WORK, "network-violation");
const contractMode = process.env.E2E_CONTRACT;
if (contractMode && contractMode !== "check" && contractMode !== "update") throw new Error("E2E_CONTRACT must be check or update");
if (contractMode && (process.env.E2E_ONLY || !process.env.E2E_REQUIRE)) {
  throw new Error("the protection contract requires the full E2E run (E2E_REQUIRE=1, no E2E_ONLY)");
}
if (contractMode === "update" && process.env.CI === "true") throw new Error("CI cannot update the protection contract");
const contractRows: Row[] = [];
const available = new Set<string>();
const observe = (id: string, argv: string[], layer: string, scenario: string, observed: string, ok: boolean) =>
  contractRows.push({ id, argv, layer, scenario, observed, failed: !ok });

type Run = { code: number; out: string; stdout: string; ms: number };

// run is async: the fixture server lives in this process and must keep
// answering while a child runs.
async function run(cmd: string[], opts: { cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number; input?: string } = {}): Promise<Run> {
  const start = performance.now();
  const p = Bun.spawn(cmd, { cwd: opts.cwd ?? WORK, env: opts.env ?? childBase, stdout: "pipe", stderr: "pipe", stdin: opts.input ? Buffer.from(opts.input) : "ignore", timeout: opts.timeoutMs ?? 180_000 });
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
// pip runs `rustc --version` for its User-Agent. On hosted runners rustc
// is a rustup proxy that can go online (macOS reached static.rust-lang.org
// through the install proxy). No fixture builds Rust, so children get a
// rustc that fails without starting rustup.
if (process.platform !== "win32") writeFileSync(join(BIN, "rustc"), "#!/bin/sh\nexit 127\n", { mode: 0o755 });
const gitPath = await must("locate Git helpers", run(["git", "--exec-path"]));
const gitNetwork = installGitNetworkGuard(WORK, gitPath.stdout.trim(), networkViolation);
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
  ...gitNetwork,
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
  FASTVULN_ALLOW_SOURCE_BUILD: undefined,
  FASTVULN_FATAL_SEVERITY: undefined,
  FASTVULN_HOOK: undefined,
  FASTVULN_TRIGGER: undefined,
  // The metrics log lives in the user state directory, not the cache.
  FASTVULN_LOG_DIR: join(WORK, "logs"),
  FASTVULN_NO_EVENTS: undefined,
  FASTVULN_PROXY: undefined,
  FASTVULN_PROXY_HOSTS: undefined,
  FASTVULN_PROXY_DEBUG: undefined,
  FASTVULN_PROXY_ACTIVE: undefined,
  FASTVULN_E2E_RUNNER_PHASE_FILE: undefined,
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
const pyproject = (dir: string, extra = "", dependencies: string[] = []) =>
  writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "e2e"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ${JSON.stringify(dependencies)}\n${extra}`);

const BUN_TEMPLATE = join(WORK, "bun-template");
const POETRY_PLUGIN = join(WORK, "poetry-plugin");
const poetryPythonPath = [pythonGuard, POETRY_PLUGIN].join(delimiter);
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
      const argv = [process.execPath, "install"];
      await must("bun: install the scanner", run(argv, { cwd: BUN_TEMPLATE, env: { ...env, FASTVULN_CACHE_DIR: FRESH } }));
      observe("bun-bootstrap", argv, "Scanner not configured", "Install the packed scanner", "Scanner installed before activation", existsSync(join(BUN_TEMPLATE, "node_modules/@nsxbet/fastvuln-bun-scanner")));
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
        // Fail here, with Poetry's own interpreter in the message, if the
        // Poetry the matrix runs does not find the plugin on PYTHONPATH.
        const probeEnv = { ...env, PYTHONPATH: poetryPythonPath, POETRY_CONFIG_DIR: join(WORK, "poetry-probe-config") };
        const plugins = await run(["poetry", "self", "show", "plugins"], { env: probeEnv });
        if (plugins.code !== 0 || !plugins.stdout.includes("fastvuln-poetry")) {
          // Poetry's own interpreter sits beside the real launcher (pipx and
          // venv layouts). Ask it what it sees with the same environment.
          const launcher = which("poetry");
          const python = launcher ? join(dirname(realpathSync(launcher)), "python" + exe) : "python3";
          const script = [
            "import os, sys, importlib.metadata as m",
            "print('executable', sys.executable, sys.version.split()[0])",
            "print('flags isolated', sys.flags.isolated, 'ignore_env', sys.flags.ignore_environment, 'safe_path', getattr(sys.flags, 'safe_path', None))",
            "print('PYTHON env', {k: v for k, v in os.environ.items() if k.startswith('PYTHON')})",
            "print('sys.path', sys.path)",
            "print('poetry.application.plugin', [e.name for e in m.entry_points(group='poetry.application.plugin')])",
            "print('poetry.plugin', [e.name for e in m.entry_points(group='poetry.plugin')])",
          ].join("\n");
          const probe = await run([python, "-c", script], { env: probeEnv });
          const head = existsSync(launcher ?? "") ? readFileSync(realpathSync(launcher!), "utf8").split("\n").slice(0, 3).join(" | ") : "";
          throw new Error(
            `the Poetry on PATH (${launcher}) does not list the plugin on PYTHONPATH (exit ${plugins.code}):\n` +
              `${plugins.out}\nlauncher: ${head}\nprobe with ${python} (exit ${probe.code}):\n${probe.out}`,
          );
        }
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
    tools: ["python3", "openssl"],
    async setup() {
      // pip comes from a venv: python -m venv bundles it, no download.
      const venv = join(WORK, "pip-venv");
      await must("pip: venv", run(["python3", "-m", "venv", venv], { env }));
      const pipBin = join(WORK, "pip-bin");
      mkdirSync(pipBin);
      for (const name of ["pip", "pip3"]) symlinkSync(join(venv, "bin", name), join(pipBin, name));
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
  available.add(m.name);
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
      ...(m.name === "poetry" ? { PYTHONPATH: poetryPythonPath } : {}),
      ...(c.feed === "off" ? { FASTVULN_SOURCES: "osv" } : {}),
      ...(c.db === "stale" ? { FASTVULN_MAX_AGE: "1s" } : {}),
      ...c.env,
    };
    const pkg = PACKAGES[c.pkg];
    const before = server.feedRequests();
    server.feedDown(c.feed === "down");
    const argv = m.install(pkg);
    const r = await run(argv, { cwd: dir, env: caseEnv }).finally(() => server.feedDown(false));
    const installed = m.installed(dir, pkg);
    const got = r.code === 0 && installed ? "installed" : r.code !== 0 && !installed ? "refused" : `exit ${r.code}, ${installed ? "" : "not "}installed`;
    const contacted = server.feedRequests() > before;
    const feedOK = c.feed === "off" ? !contacted && !/aikido/i.test(r.out) : c.feed !== "down" || contacted;
    const ok = got === c.want && (c.why?.every((why) => why.test(r.out)) ?? true) && feedOK && !r.out.includes("osv.dev/vulnerability/AIKIDO-MALWARE");
    if (!ok) failed = true;
    const scenario = primaryScenarios[c.name as keyof typeof primaryScenarios];
    const layer = primaryLayers[m.name as keyof typeof primaryLayers];
    if (scenario) observe(`install-${m.name}-${scenario}`, argv, layer, c.name,
      got === "refused" ? "Fastvuln refused" : c.feed === "down" ? "Feed warning, package installed" : "Package installed", ok);
    results.push({ manager: m.name, case: c.name, ok, detail: ok ? got : `want ${c.want}, got ${got}; feed requests: ${server.feedRequests() - before}\n${indent(r.out)}`, ms: r.ms, code: r.code, out: r.out });
  }
  if (m.name === "pip" || m.name === "uv") {
    const installers: { name: string; install: Manager["install"]; installed: Manager["installed"]; project?: (dir: string, pkg: string) => void }[] = [
      { name: m.name === "uv" ? "uv add" : "pip", install: m.install, installed: m.installed },
    ];
    if (m.name === "uv") {
      installers.push({
        name: "uv pip",
        install: (pkg) => ["fastvuln", "uv", "pip", "install", "--quiet", "--target", "site", `${pkg}==${VERSION}`],
        installed: (dir, pkg) => existsSync(join(dir, "site", pyMod(pkg))),
      }, {
        name: "uv sync",
        install: () => ["fastvuln", "uv", "sync"],
        installed: m.installed,
        project: (dir, pkg) => pyproject(dir, "", [`${pkg}==${VERSION}`]),
      });
    }
    for (const installer of installers) {
      for (const optIn of [false, true]) {
        const pkg = optIn ? PACKAGES.clean : SOURCE_ONLY;
        const name = optIn ? "wheel install with source opt-in warns" : "source-only package refused";
        const dir = join(WORK, "cases", `${installer.name}-source-${optIn}`);
        mkdirSync(dir, { recursive: true });
        (installer.project ?? m.project)(dir, pkg);
        const before = server.sourceRequests();
        const r = await run(installer.install(pkg), { cwd: dir, env: {
          ...env,
          FASTVULN_CACHE_DIR: FRESH,
          FASTVULN_ALLOW_SOURCE_BUILD: optIn ? "1" : undefined,
        } });
        const installed = installer.installed(dir, pkg);
        const expected = optIn ? /warning: FASTVULN_ALLOW_SOURCE_BUILD is set/ : /package code before the check.*FASTVULN_ALLOW_SOURCE_BUILD=1/;
        const after = server.sourceRequests();
        const checkRequests = m.name === "pip" && !optIn;
        // pip rejects the index candidate before it needs the archive.
        const requestsOK = !checkRequests || (after.index > before.index && after.archive === before.archive);
        const requests = checkRequests ? `, source index requests ${after.index - before.index}, archive requests ${after.archive - before.archive}` : "";
        const ok = r.code === (optIn ? 0 : 2) && installed === optIn && expected.test(r.out) && requestsOK;
        if (!ok) failed = true;
        results.push({
          manager: m.name, case: `${installer.name}: ${name}`, ok, ms: r.ms, out: r.out,
          detail: `exit ${r.code}, ${installed ? "installed" : "not installed"}${requests}${ok ? "" : `\n${indent(r.out)}`}`,
        });
      }
      // BUILD_MARKER's build backend writes MARKER_ENV's file from every
      // hook: without the opt-in no hook may run; with it the build runs
      // (the positive control that the fixture really executes code).
      for (const optIn of [false, true]) {
        const dir = join(WORK, "cases", `${installer.name}-marker-${optIn}`);
        mkdirSync(dir, { recursive: true });
        (installer.project ?? m.project)(dir, BUILD_MARKER);
        const marker = join(WORK, "markers", `${installer.name.replace(" ", "-")}-${optIn}`);
        mkdirSync(join(WORK, "markers"), { recursive: true });
        const argv = installer.install(BUILD_MARKER);
        const r = await run(argv, { cwd: dir, env: {
          ...env,
          FASTVULN_CACHE_DIR: FRESH,
          FASTVULN_ALLOW_SOURCE_BUILD: optIn ? "1" : undefined,
          UV_CACHE_DIR: join(dir, "uv-cache"),
          PIP_CACHE_DIR: join(dir, "pip-cache"),
          [MARKER_ENV]: marker,
        } });
        const installed = installer.installed(dir, BUILD_MARKER);
        const hooks = existsSync(marker) ? readFileSync(marker, "utf8").trim().split("\n") : [];
        const ok = optIn
          ? r.code === 0 && installed && hooks.includes("build_wheel")
          : r.code === 2 && !installed && !existsSync(marker) && /FASTVULN_ALLOW_SOURCE_BUILD=1/.test(r.out);
        if (!ok) failed = true;
        if (!optIn && (installer.name === "uv sync" || installer.name === "uv pip")) {
          observe(installer.name === "uv sync" ? "uv-sync" : "uv-pip-install", argv, "CLI wrapper",
            "Source-only dependency", "Refused. No build backend marker", ok);
        }
        results.push({
          manager: m.name, case: `${installer.name}: build backend ${optIn ? "runs with source opt-in" : "never runs"}`, ok, ms: r.ms, out: r.out,
          detail: `exit ${r.code}, ${installed ? "installed" : "not installed"}, hooks run: ${hooks.join(" ") || "none"}${ok ? "" : `\n${indent(r.out)}`}`,
        });
      }
    }
    if (m.name === "pip") {
      const pipEnv = { ...env, FASTVULN_CACHE_DIR: FRESH, PIP_NO_INPUT: "1" };
      const tlsDir = join(WORK, "cases", "pip-install-tls-config");
      mkdirSync(tlsDir, { recursive: true });
      // pip trusts "fixture CA.pem"; the server presents a separate leaf.
      // macOS (pip's truststore uses Security.framework) refuses a CA:TRUE
      // certificate without serverAuth as a TLS server certificate.
      const cert = join(tlsDir, "fixture CA.pem");
      const caKey = join(tlsDir, "fixture-ca-key.pem");
      const leaf = join(tlsDir, "fixture-leaf.pem");
      const csr = join(tlsDir, "fixture-leaf.csr");
      const key = join(tlsDir, "fixture-key.pem");
      const opensslConfig = join(tlsDir, "openssl.cnf");
      writeFileSync(opensslConfig, [
        "[req]", "prompt = no", "distinguished_name = subject", "x509_extensions = ca_ext",
        "[subject]", "CN = fastvuln loopback",
        "[ca_ext]", "basicConstraints = critical,CA:TRUE", "keyUsage = critical,keyCertSign", "subjectKeyIdentifier = hash",
        "[leaf_ext]", "basicConstraints = critical,CA:FALSE", "subjectAltName = IP:127.0.0.1",
        "authorityKeyIdentifier = keyid:always", "subjectKeyIdentifier = hash",
        "keyUsage = critical,digitalSignature,keyEncipherment", "extendedKeyUsage = serverAuth", "",
      ].join("\n"));
      for (const [step, args] of [
        ["CA", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", opensslConfig,
          "-subj", "/CN=fastvuln loopback CA", "-keyout", caKey, "-out", cert]],
        ["leaf request", ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", opensslConfig, "-keyout", key, "-out", csr]],
        ["leaf", ["x509", "-req", "-days", "1", "-in", csr, "-CA", cert, "-CAkey", caKey, "-set_serial", "1",
          "-extfile", opensslConfig, "-extensions", "leaf_ext", "-out", leaf]],
      ] as const) {
        await must(`pip: generate the temporary loopback TLS ${step}`, run(["openssl", ...args], { cwd: tlsDir, env: pipEnv }));
      }
      const tls = startPipTLS(readFileSync(leaf), readFileSync(key));
      try {
        const config = join(tlsDir, "pip.conf");
        writeFileSync(config, `[install]\ncert = ${cert}\nindex-url = ${tls.index}\n[download]\ncert = ${join(tlsDir, "wrong.pem")}\n`);
        const tlsEnv = { ...pipEnv, PIP_CONFIG_FILE: config, PIP_INDEX_URL: undefined, PIP_EXTRA_INDEX_URL: undefined,
          PIP_TRUSTED_HOST: undefined, PIP_CERT: undefined, PIP_CLIENT_CERT: undefined, REQUESTS_CA_BUNDLE: undefined, CURL_CA_BUNDLE: undefined };
        const args = ["install", "--no-cache-dir", "--disable-pip-version-check", "--no-input", "--target", "site", `${PRIVATE_WHEEL}==${VERSION}`];
        const native = await run(["pip", "--isolated", ...args, "--dry-run"], { cwd: tlsDir, env: tlsEnv });
        const wrapped = await run(["fastvuln", "pip", "--isolated", ...args], { cwd: tlsDir, env: tlsEnv });
        const ok = native.code === 0 && wrapped.code === 0 && m.installed(tlsDir, PRIVATE_WHEEL);
        if (!ok) failed = true;
        results.push({ manager: m.name, case: "pip: install-scoped TLS and index settings reach staging", ok,
          ms: native.ms + wrapped.ms, out: wrapped.out,
          detail: `preview exit ${native.code}, wrapper exit ${wrapped.code}${ok ? "" : `\n${indent(native.out + wrapped.out)}`}` });
      } finally {
        tls.stop();
      }
      const srcDir = join(WORK, "cases", "pip-source-subproject");
      mkdirSync(srcDir, { recursive: true });
      const src = await run(["fastvuln", "pip", "install", "--target", "site", `${SUBPROJECT} @ ${server.subprojectLink}`], {
        cwd: srcDir, env: { ...pipEnv, FASTVULN_ALLOW_SOURCE_BUILD: "1", [MARKER_ENV]: join(srcDir, "build-hooks") },
      });
      const module = join(srcDir, "site", pyMod(SUBPROJECT), "__init__.py");
      const selected = existsSync(module) ? readFileSync(module, "utf8").trim() : "not installed";
      const srcOK = src.code === 0 && selected === "BUILT = 'subproject'";
      if (!srcOK) failed = true;
      results.push({ manager: m.name, case: "pip: source archive installs the requested subproject", ok: srcOK, ms: src.ms, out: src.out,
        detail: `exit ${src.code}, ${selected}${srcOK ? "" : `\n${indent(src.out)}`}` });

      for (const [label, name, inputs] of [
        ["user hash overrides incorrect index metadata", HASH_PIN, `${HASH_PIN}==${VERSION} --hash=sha256:${server.userHash}\n`],
        ["requirements-file index credentials", PRIVATE_WHEEL, `--index-url ${server.url.replace("http://", "http://fixture:local-only@")}/private/simple/\n${PRIVATE_WHEEL}==${VERSION}\n`],
      ] as const) {
        const dir = join(WORK, "cases", name);
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, "requirements.txt"), "-r inputs.txt\n");
        writeFileSync(join(dir, "inputs.txt"), inputs);
        const native = await run(["pip", "install", "--dry-run", "-r", "requirements.txt"], { cwd: dir, env: pipEnv });
        const argv = ["fastvuln", "pip", "install", "--target", "site", "-r", "requirements.txt"];
        const wrapped = await run(argv, { cwd: dir, env: pipEnv });
        const ok = native.code === 0 && wrapped.code === 0 && m.installed(dir, name);
        if (!ok) failed = true;
        if (name === HASH_PIN) observe("pip-requirements", argv, "CLI wrapper", "Requirements with a user hash", "Pinned wheel installed", ok);
        results.push({ manager: m.name, case: `pip: ${label}`, ok, ms: native.ms + wrapped.ms, out: wrapped.out,
          detail: `preview exit ${native.code}, wrapper exit ${wrapped.code}${ok ? "" : `\n${indent(native.out + wrapped.out)}`}` });
      }
      for (const dependency of [PACKAGES.clean, PACKAGES.vuln]) {
        const dir = join(WORK, "cases", `pip-editable-${dependency}`);
        const checkout = join(dir, "checkout");
        mkdirSync(checkout, { recursive: true });
        for (const [name, contents] of Object.entries(editableProject(dependency))) writeFileSync(join(checkout, name), contents);
        const wrapped = await run(["fastvuln", "pip", "install", "--target", "site", "-e", "./checkout"], {
          cwd: dir, env: { ...pipEnv, FASTVULN_ALLOW_SOURCE_BUILD: "1" },
        });
        const info = join(dir, "site", `${pyMod(EDITABLE)}-${VERSION}.dist-info`, "direct_url.json");
        const edited = existsSync(info) && JSON.parse(readFileSync(info, "utf8")).dir_info?.editable === true;
        // pip writes the real path: Python's getcwd resolves symlinks
        // (macOS /var/folders is /private/var/folders).
        const pth = join(dir, "site", "fv_editable.pth");
        const linked = existsSync(pth) && readFileSync(pth, "utf8").trim() === realpathSync(checkout);
        const ok = dependency === PACKAGES.clean
          ? wrapped.code === 0 && edited && m.installed(dir, dependency) && linked
          : wrapped.code === 1 && !edited && !m.installed(dir, dependency) && wrapped.out.includes(`high vulnerability in ${dependency}@${VERSION}`);
        if (!ok) failed = true;
        results.push({ manager: m.name, case: `pip: local editable with ${dependency}`, ok, ms: wrapped.ms, out: wrapped.out,
          detail: `exit ${wrapped.code}, editable ${edited}${ok ? "" : `\n${indent(wrapped.out)}`}` });
      }

      const dir = join(WORK, "cases", "pip-index-rollover");
      mkdirSync(dir, { recursive: true });
      const r = await run(["fastvuln", "pip", "install", "--no-cache-dir", "--target", "site", ROLLOVER], {
        cwd: dir, env: { ...env, FASTVULN_CACHE_DIR: FRESH },
      });
      const info = `${pyMod(ROLLOVER)}-${VERSION}.dist-info`;
      const ok = r.code === 0 && existsSync(join(dir, "site", info)) &&
        !existsSync(join(dir, "site", `${pyMod(ROLLOVER)}-2.0.0.dist-info`)) && m.installed(dir, PACKAGES.clean);
      if (!ok) failed = true;
      results.push({ manager: m.name, case: "pip: index changes after preview", ok, ms: r.ms, out: r.out,
        detail: `exit ${r.code}${ok ? "" : `\n${indent(r.out)}`}` });

      for (const [i, args, file, contents] of [
        [0, ["-rrequirements.txt"], "requirements.txt", `${PACKAGES.clean}==${VERSION}`],
        [1, ["-r=requirements.txt"], "=requirements.txt", `${PACKAGES.clean}==${VERSION}`],
        [2, ["-c=constraints.txt", PACKAGES.clean], "=constraints.txt", `${PACKAGES.clean}==${VERSION}`],
        [3, ["-cconstraints.txt", PACKAGES.clean], "constraints.txt", `${PACKAGES.clean}==${VERSION}`],
      ] as const) {
        const attachedDir = join(WORK, "cases", `pip-attached-${i}`);
        mkdirSync(attachedDir, { recursive: true });
        writeFileSync(join(attachedDir, file), contents + "\n");
        const pipEnv = { ...env, FASTVULN_CACHE_DIR: FRESH };
        const native = await run(["pip", "install", "--dry-run", ...args], { cwd: attachedDir, env: pipEnv });
        const wrapped = await run(["fastvuln", "pip", "install", "--target", "site", ...args], { cwd: attachedDir, env: pipEnv });
        const ok = native.code === 0 && native.out.includes(`Would install ${PACKAGES.clean}-${VERSION}`) &&
          wrapped.code === 0 && m.installed(attachedDir, PACKAGES.clean);
        if (!ok) failed = true;
        results.push({ manager: m.name, case: `pip: native attached option ${args[0]}`, ok,
          ms: native.ms + wrapped.ms, out: wrapped.out,
          detail: `pip exit ${native.code}, wrapper exit ${wrapped.code}${ok ? "" : `\n${indent(native.out + wrapped.out)}`}` });
      }
    }
    if (m.name === "uv") {
      for (const [name, args] of [
        ["add --no-sync", ["add", "--no-sync", BUILD_MARKER]],
        ["tool run", ["tool", "run", "--from", BUILD_MARKER, "fixture-command", "--no-build"]],
      ] as const) {
        const resolveDir = join(WORK, "cases", `uv-build-${args[0]}`);
        mkdirSync(resolveDir, { recursive: true });
        pyproject(resolveDir);
        const markerPath = join(resolveDir, "build-hooks");
        const argv = ["fastvuln", "uv", ...args];
        const resolve = await run(argv, {
          cwd: resolveDir, env: { ...env, UV_CACHE_DIR: join(resolveDir, "cache"), UV_NO_BUILD: "0",
            [MARKER_ENV]: markerPath, FASTVULN_CACHE_DIR: FRESH },
        });
        const hooksRan = existsSync(markerPath);
        const safe = resolve.code !== 0 && !hooksRan;
        if (!safe) failed = true;
        if (args[0] === "add") observe("uv-edit-only", argv, "Build restriction only", "Source metadata would build", "Failed with no build backend marker", safe);
        results.push({ manager: m.name, case: `uv ${name}: no source metadata build`, ok: safe, ms: resolve.ms, out: resolve.out,
          detail: `exit ${resolve.code}, hooks ran: ${hooksRan}${safe ? "" : `\n${indent(resolve.out)}`}` });
      }

      const syncDir = join(WORK, "cases", "uv-unchanged-sync");
      mkdirSync(syncDir, { recursive: true });
      pyproject(syncDir, "", [`${PACKAGES.vuln}==${VERSION}`]);
      const uvEnv = { ...env, FASTVULN_CACHE_DIR: FRESH };
      await must("uv: seed an installed vulnerable dependency", run(["uv", "sync"], { cwd: syncDir, env: uvEnv }));
      const lockedArgv = ["fastvuln", "uv", "sync", "--locked"];
      const unchanged = await run(lockedArgv, { cwd: syncDir, env: uvEnv });
      const blocked = unchanged.code === 1 && unchanged.out.includes(`high vulnerability in ${PACKAGES.vuln}@${VERSION}`);
      if (!blocked) failed = true;
      observe("uv-sync-locked", lockedArgv, "CLI wrapper", "Blocked version already installed", "Fastvuln refused", blocked);
      results.push({
        manager: m.name, case: "uv sync: already-installed vulnerable dependency", ok: blocked,
        ms: unchanged.ms, out: unchanged.out, detail: `exit ${unchanged.code}${blocked ? "" : `\n${indent(unchanged.out)}`}`,
      });

      for (const [label, remove, remaining, proxy] of [
        ["cached vulnerability refused without proxy", PACKAGES.clean, PACKAGES.vuln, false],
        ["cached vulnerability refused with proxy", PACKAGES.clean, PACKAGES.vuln, true],
        ["removing the vulnerability leaves a clean environment", PACKAGES.vuln, PACKAGES.clean, false],
      ] as const) {
        const dir = join(WORK, "cases", `uv-remove-${label.replaceAll(" ", "-")}`);
        mkdirSync(dir, { recursive: true });
        pyproject(dir, "", [`${remove}==${VERSION}`, `${remaining}==${VERSION}`]);
        const removeEnv = { ...uvEnv, UV_CACHE_DIR: join(dir, "cache") };
        await must("uv: seed the remove case cache", run(["uv", "sync"], { cwd: dir, env: removeEnv }));
        rmSync(join(dir, ".venv"), { recursive: true });
        const snapshot = (file: string) => readFileSync(join(dir, file), "utf8");
        const manifest = snapshot("pyproject.toml"), lock = snapshot("uv.lock");
        const before = server.served().length;
        const argv = ["fastvuln", "uv", "remove", "--offline", remove];
        const r = await run(argv, {
          cwd: dir, env: { ...removeEnv, FASTVULN_PROXY: proxy ? "1" : "0",
            FASTVULN_PROXY_HOSTS: `pypi=${new URL(server.url).host}` },
        });
        const ok = server.served().length === before && (remaining === PACKAGES.vuln
          ? r.code === 1 && r.out.includes(`high vulnerability in ${remaining}@${VERSION}`) &&
            !m.installed(dir, remaining) && manifest === snapshot("pyproject.toml") && lock === snapshot("uv.lock")
          : r.code === 0 && m.installed(dir, remaining) && !m.installed(dir, remove) &&
            !snapshot("pyproject.toml").includes(remove) && !snapshot("uv.lock").includes(remove));
        if (!ok) failed = true;
        if (!proxy && remaining === PACKAGES.vuln) observe("uv-remove-offline", argv, "CLI wrapper",
          "Offline, blocked dependency remains", "Refused with no package transfer. Files restored", ok);
        results.push({ manager: m.name, case: `uv remove: ${label}`, ok, ms: r.ms, out: r.out,
          detail: `exit ${r.code}${ok ? "" : `\n${indent(r.out)}`}` });
      }

      const workspace = join(WORK, "cases", "uv-remove-workspace");
      const member = join(workspace, "members", "member");
      mkdirSync(member, { recursive: true });
      pyproject(workspace, '\n[tool.uv.workspace]\nmembers = ["members/*"]\n');
      const memberManifest = join(member, "pyproject.toml");
      writeFileSync(memberManifest, `[project]\nname = "member"\nversion = "0.1.0"\nrequires-python = ">=3.10"\ndependencies = ["${PACKAGES.clean}==${VERSION}", "${PACKAGES.vuln}==${VERSION}"]\n`);
      await must("uv: seed the workspace remove lock", run(["uv", "lock"], { cwd: workspace, env: uvEnv }));
      const workspaceLock = join(workspace, "uv.lock");
      const manifestBefore = readFileSync(memberManifest, "utf8"), lockBefore = readFileSync(workspaceLock, "utf8");
      const memberRemove = await run(["fastvuln", "uv", "remove", "--package", "member", PACKAGES.clean], { cwd: workspace, env: uvEnv });
      const memberOK = memberRemove.code === 1 && memberRemove.out.includes(`high vulnerability in ${PACKAGES.vuln}@${VERSION}`) &&
        !m.installed(workspace, PACKAGES.vuln) && readFileSync(memberManifest, "utf8") === manifestBefore &&
        readFileSync(workspaceLock, "utf8") === lockBefore;
      if (!memberOK) failed = true;
      results.push({ manager: m.name, case: "uv remove: refusal restores the selected workspace member",
        ok: memberOK, ms: memberRemove.ms, out: memberRemove.out,
        detail: `exit ${memberRemove.code}${memberOK ? "" : `\n${indent(memberRemove.out)}`}` });

      for (const proxy of [true, false]) {
        const dir = join(WORK, "cases", `uv-remove-final-failure-${proxy}`);
        mkdirSync(dir, { recursive: true });
        pyproject(dir, "", [`${PACKAGES.clean}==${VERSION}`, `${DEFERRED_BUILD}==${VERSION}`]);
        const manifestPath = join(dir, "pyproject.toml"), lockPath = join(dir, "uv.lock");
        const removeEnv = { ...uvEnv, UV_CACHE_DIR: join(dir, "cache"), FASTVULN_ALLOW_SOURCE_BUILD: "1" };
        if (proxy) await must("uv: seed the final sync rollback lock", run(["uv", "lock"], { cwd: dir, env: removeEnv }));
        const before = readFileSync(manifestPath, "utf8");
        const lockBefore = proxy ? readFileSync(lockPath, "utf8") : undefined;
        const r = await run(["fastvuln", "uv", "remove", PACKAGES.clean], { cwd: dir, env: {
          ...removeEnv, FASTVULN_PROXY: proxy ? "1" : "0", FASTVULN_PROXY_DEBUG: proxy ? "1" : "0",
          FASTVULN_PROXY_HOSTS: `pypi=${new URL(server.url).host}`,
        } });
        const finalFailure = r.out.includes(`Building ${DEFERRED_BUILD}==${VERSION}`) && (proxy
          ? /fastvuln proxy: refuse.*fv_evil.*MAL-2026-e2e/s.test(r.out)
          : r.out.includes("fixture_backend"));
        const manifestRestored = readFileSync(manifestPath, "utf8") === before;
        const lockRestored = lockBefore === undefined ? !existsSync(lockPath) : readFileSync(lockPath, "utf8") === lockBefore;
        const ok = r.code !== 0 && finalFailure && manifestRestored && lockRestored;
        if (!ok) failed = true;
        results.push({ manager: m.name, case: `uv remove: rollback after final sync ${proxy ? "proxy refusal" : "failure"}`,
          ok, ms: r.ms, out: r.out,
          detail: `exit ${r.code}, final failure ${finalFailure}, manifest restored ${manifestRestored}, lock restored ${lockRestored}${ok ? "" : `\n${indent(r.out)}`}` });
      }

      const runDir = join(WORK, "cases", "uv-stale-run");
      mkdirSync(runDir, { recursive: true });
      pyproject(runDir);
      await must("uv: seed a current lock", run(["uv", "lock"], { cwd: runDir, env: uvEnv }));
      const runArgs = ["fastvuln", "uv", "run", "python", "-c", "print('ran-user-command')"];
      const current = await run(runArgs, { cwd: runDir, env: uvEnv });
      for (const inline of [false, true]) {
        const header = inline ? "# /// script\n# dependencies = []\n# ///\n" : "";
        writeFileSync(join(runDir, "task.py"), header + "print('ran-script')\n");
        const script = await run(["fastvuln", "uv", "run", "task.py"], { cwd: runDir, env: uvEnv });
        const ok = inline ? script.code === 2 && !script.out.includes("ran-script") : script.code === 0 && script.out.includes("ran-script");
        if (!ok) failed = true;
        results.push({ manager: m.name, case: `uv run: ${inline ? "inline metadata refused" : "plain script runs"}`, ok,
          ms: script.ms, out: script.out, detail: `exit ${script.code}${ok ? "" : `\n${indent(script.out)}`}` });
      }
      const originalLock = readFileSync(join(runDir, "uv.lock"), "utf8");
      pyproject(runDir, "", [`${PACKAGES.clean}==${VERSION}`]);
      // Freshness depends on manifest contents, not file timestamps.
      utimesSync(join(runDir, "pyproject.toml"), 1, 1);
      const stale = await run(runArgs, { cwd: runDir, env: uvEnv });
      const refused = current.code === 0 && current.out.includes("ran-user-command") &&
        stale.code === 2 && !stale.out.includes("ran-user-command") && stale.out.includes("fastvuln uv sync") &&
        readFileSync(join(runDir, "uv.lock"), "utf8") === originalLock && !m.installed(runDir, PACKAGES.clean);
      if (!refused) failed = true;
      observe("uv-run", runArgs, "CLI wrapper", "Stale project lock", "Refused. User command did not run", refused);
      results.push({
        manager: m.name, case: "uv run: stale lock after editing dependencies", ok: refused,
        ms: current.ms + stale.ms, out: stale.out,
        detail: `current exit ${current.code}, stale exit ${stale.code}${refused ? "" : `\n${indent(current.out + stale.out)}`}`,
      });

      const runExtraDir = join(WORK, "cases", "uv-run-source-extra");
      mkdirSync(runExtraDir, { recursive: true });
      pyproject(runExtraDir, `\n[project.optional-dependencies]\nsource = ["${BUILD_MARKER}==${VERSION}"]\n`, [`${PACKAGES.clean}==${VERSION}`]);
      await must("uv: lock a project with a source-only extra", run(["uv", "lock"], {
        cwd: runExtraDir, env: { ...uvEnv, [MARKER_ENV]: join(runExtraDir, "seed-build-hooks") },
      }));
      for (const extra of [false, true]) {
        const opts = extra ? ["--extra", "source"] : [];
        const r = await run(["fastvuln", "uv", "run", ...opts, "python", "-c", "print('ran-user-command')"], {
          cwd: runExtraDir, env: uvEnv,
        });
        const ran = r.out.includes("ran-user-command");
        const ok = extra ? r.code === 2 && !ran && /source build/.test(r.out) : r.code === 0 && ran;
        if (!ok) failed = true;
        results.push({ manager: m.name, case: `uv run: source extra ${extra ? "selected" : "not selected"}`, ok,
          ms: r.ms, out: r.out, detail: `exit ${r.code}${ok ? "" : `\n${indent(r.out)}`}` });
      }

      for (const extra of [false, true]) {
        const dir = join(WORK, "cases", `uv-frozen-extra-${extra}`);
        mkdirSync(dir, { recursive: true });
        pyproject(dir, `\n[project.optional-dependencies]\nsource = ["${SOURCE_ONLY}==${VERSION}"]\n`, [`${PACKAGES.clean}==${VERSION}`]);
        const index = `${server.url}/simple/`;
        const wheel = `${server.url}/files/${pyMod(PACKAGES.clean)}-${VERSION}-py3-none-any.whl`;
        const source = `${server.url}/files/${pyMod(SOURCE_ONLY)}-${VERSION}.tar.gz`;
        writeFileSync(join(dir, "uv.lock"), `version = 1
revision = 5
requires-python = ">=3.9"

[[package]]
name = "e2e"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "${PACKAGES.clean}" }]
[package.optional-dependencies]
source = [{ name = "${SOURCE_ONLY}" }]

[[package]]
name = "${PACKAGES.clean}"
version = "${VERSION}"
source = { registry = "${index}" }
wheels = [{ url = "${wheel}" }]

[[package]]
name = "${SOURCE_ONLY}"
version = "${VERSION}"
source = { registry = "${index}" }
sdist = { url = "${source}" }
`);
        const argv = ["fastvuln", "uv", "sync", "--frozen", ...(extra ? ["--extra", "source"] : [])];
        const r = await run(argv, {
          cwd: dir,
          env: { ...env, FASTVULN_CACHE_DIR: FRESH },
        });
        const clean = m.installed(dir, PACKAGES.clean);
        const ok = extra ? r.code === 2 && !clean && /source build/.test(r.out) : r.code === 0 && clean;
        if (!ok) failed = true;
        if (!extra) observe("uv-sync-frozen", argv, "CLI wrapper", "Unselected source-only extra", "Selected wheel installed", ok);
        results.push({
          manager: m.name, case: `uv sync: source extra ${extra ? "selected" : "not selected"}`, ok, ms: r.ms, out: r.out,
          detail: `exit ${r.code}${ok ? "" : `\n${indent(r.out)}`}`,
        });
      }
    }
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
const proxyAllowedTwice = (pkg: string) => new RegExp(`${proxyAllowed(pkg).source}[^\\n]*\\n[\\s\\S]*${proxyAllowed(pkg).source}`);
const proxyRefused = /fastvuln proxy: refuse/;
const blockedBy = (id: string) => () => new RegExp(`fastvuln blocked the install:[\\s\\S]*${id}`);
const itRan = (pkg: string) => new RegExp(`^ran ${pkg}$`, "m");

const proxyCases: ProxyCase[] = [
  {
    tool: "npx", name: "proxy still refuses downloads with the pre-check off", pkg: "evil",
    env: () => ({ FASTVULN_HOOK: "0" }), cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`],
    want: "refused", says: () => proxyRefused, served: false,
  },
  { tool: "npm", name: "proxy, cold cache: npm exec of malware refused at the download", pkg: "evil", project: packageJSON,
    env: () => ({ FASTVULN_HOOK: "0" }), cmd: (pkg) => ["fastvuln", "npm", "exec", "--yes", "--", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), served: false },
  { tool: "npm", name: "proxy, cold cache: a clean package installs through it", pkg: "clean", project: packageJSON,
    cmd: (pkg) => ["fastvuln", "npm", "install", `${pkg}@${VERSION}`], want: "ok", says: proxyAllowed, served: true },
  { tool: "npm", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil", project: packageJSON,
    warm: (pkg) => ["npm", "install", "--prefix", "warm", `${pkg}@${VERSION}`],
    cmd: (pkg) => ["fastvuln", "npm", "install", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  { tool: "npx", name: "proxy, cold cache: malware refused before the command", pkg: "evil",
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
  { tool: "npx", name: "proxy, warm cache: pre-check refuses before the command", pkg: "evil",
    warm: (pkg) => ["npx", "--yes", `${pkg}@${VERSION}`],
    cmd: (pkg) => ["fastvuln", "npx", "--yes", `${pkg}@${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },

  // pip: download is not an install command either.
  { tool: "pip", name: "proxy, cold cache: pip download of malware refused", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), served: false },
  { tool: "pip", name: "proxy: pip download refuses explicit --proxy", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "pip", "download", "--proxy", userProxyURL, "--no-deps", "-d", "out", `${pkg}==${VERSION}`],
    want: "refused", says: () => /pip --proxy would override the install proxy.*PIP_PROXY/, served: false },
  { tool: "pip", name: "proxy-only: pip install refuses explicit --proxy", pkg: "clean",
    env: () => ({ FASTVULN_HOOK: "0" }),
    cmd: (pkg) => ["fastvuln", "pip", `--proxy=${userProxyURL}`, "install", "--target", "site", `${pkg}==${VERSION}`],
    want: "refused", says: () => /pip --proxy would override the install proxy.*PIP_PROXY/, served: false },
  { tool: "pip", name: "proxy: pip download refuses abbreviated --proxy", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "pip", "download", `--prox=${userProxyURL}`, "--no-deps", "-d", "out", `${pkg}==${VERSION}`],
    want: "refused", says: () => /pip --proxy would override the install proxy.*PIP_PROXY/, served: false },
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
  { tool: "pip", name: "proxy: pip preview and staging each download through it", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "pip", "install", "--no-cache-dir", "--target", "site", `${pkg}==${VERSION}`],
    want: "ok", says: proxyAllowedTwice, served: true },
  { tool: "pip", name: "proxy: pip install uses its own upstream through staging", pkg: "clean",
    project: (dir) => writeFileSync(join(dir, "pip.conf"), `[global]\nproxy = http://127.0.0.1:1\n[install]\nproxy = ${userProxyURL}\n[download]\nproxy = http://127.0.0.1:1\n`),
    env: (dir) => ({ PIP_CONFIG_FILE: join(dir, "pip.conf") }),
    cmd: (pkg) => ["fastvuln", "pip", "install", "--no-cache-dir", "--target", "site", `${pkg}==${VERSION}`],
    want: "ok", says: proxyAllowedTwice, served: true, via: true },
  { tool: "pip", name: "proxy: pip download uses its own upstream", pkg: "clean",
    project: (dir) => writeFileSync(join(dir, "pip.conf"), `[install]\nproxy = http://127.0.0.1:1\n[download]\nproxy = ${userProxyURL}\n`),
    env: (dir) => ({ PIP_CONFIG_FILE: join(dir, "pip.conf") }),
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`],
    want: "ok", says: proxyAllowed, served: true, via: true },
  { tool: "pip", name: "proxy: explicit pip upstream wins over NO_PROXY", pkg: "clean",
    env: () => ({ PIP_PROXY: userProxyURL, NO_PROXY: "127.0.0.1" }),
    cmd: (pkg) => ["fastvuln", "pip", "download", "--no-deps", "-d", "out", `${pkg}==${VERSION}`],
    want: "ok", says: proxyAllowed, served: true, via: true },
  { tool: "pip", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil",
    warm: (pkg) => ["pip", "download", "--no-deps", "-d", "warm", `${pkg}==${VERSION}`],
    cmd: (pkg) => ["fastvuln", "pip", "install", "--target", "site", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  // Proxy-only mode still sees --with downloads if the precheck is disabled.
  { tool: "uv", name: "proxy-only: uv run --with malware refused at the download", pkg: "evil",
    env: () => ({ FASTVULN_HOOK: "0" }),
    cmd: (pkg) => ["fastvuln", "uv", "run", "--no-project", "--with", `${pkg}==${VERSION}`, "python", "-c", "print('ran python')"], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  { tool: "uv", name: "proxy: uv pip preview refuses malware before a download", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "uv", "pip", "install", "--target", "site", `${pkg}==${VERSION}`],
    want: "refused", says: () => /fastvuln proxy: refuse[\s\S]*MAL-2026-e2e/, served: false },
  { tool: "uv", name: "proxy: checked uv run still refuses --with", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "uv", "run", "--with", `${pkg}==${VERSION}`, "python", "-c", "print('ran python')"],
    want: "refused", says: () => /uv run extra requirements are not checked/, silent: /^ran /m, served: false },
  { tool: "uv", name: "proxy, cold cache: a clean package installs through it", pkg: "clean", project: (dir) => pyproject(dir),
    cmd: (pkg) => ["fastvuln", "uv", "add", `${pkg}==${VERSION}`], want: "ok", says: proxyAllowed, served: true },
  { tool: "uv", name: "proxy, warm cache: the pre-install check still refuses", pkg: "evil", project: (dir) => pyproject(dir),
    warm: (pkg) => ["uv", "run", "--no-project", "--with", `${pkg}==${VERSION}`, "python", "-c", "pass"],
    cmd: (pkg) => ["fastvuln", "uv", "add", `${pkg}==${VERSION}`], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: proxyRefused, served: false },

  { tool: "uvx", name: "proxy, cold cache: malware refused before the command", pkg: "evil",
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
  { tool: "uvx", name: "proxy, cold cache: a clean package runs", pkg: "clean",
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "ok", says: itRan, served: true },
  { tool: "uvx", name: "proxy, warm cache: pre-check refuses before the command", pkg: "evil",
    warm: (pkg) => ["uvx", "--from", `${pkg}==${VERSION}`, pkg],
    cmd: (pkg) => ["fastvuln", "uvx", "--from", `${pkg}==${VERSION}`, pkg], want: "refused", says: blockedBy("MAL-2026-e2e"), silent: /^ran /m, served: false },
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
    const argv = c.cmd(pkg);
    const r = await run(argv, {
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
    const scenario = proxyScenarios[c.name];
    if (scenario) {
      const runnerCombined = (tool === "npx" || tool === "uvx") && (scenario === "cold" || scenario === "warm-check");
      const layer = runnerCombined || scenario === "warm-check" ? "CLI wrapper, proxy enabled" : "Opt-in proxy";
      const observed = runnerCombined ? "Refused before the command ran or the fixture delivered the package" :
        scenario === "warm-check" ? "Wrapper refused without an artifact transfer" :
          scenario === "pip-stage" ? "Preview and staging transfers seen by proxy" : "Refusal before artifact transfer";
      observe(`proxy-${tool}-${scenario}`, argv, layer, c.name, observed, ok);
    }
    results.push({ manager: tool, case: c.name, ok, detail: ok ? (c.want === "ok" ? "ran" : "refused") : `${problems.join("; ")}\n${indent(r.out)}`, ms: r.ms, code: r.code, out: r.out });
  }
}

try {
  const runnerOptions = { server, work: WORK, db: FRESH, env, only, run };
  const runs = await runcheck({ ...runnerOptions, observe: (row) => contractRows.push(row) });
  results.push(...runs);
  failed ||= runs.some((r) => !r.ok);
  if (process.env.E2E_RUNCHECK_BENCH === "1") await runcheckBenchmark(runnerOptions);
} catch (err) {
  failed = true;
  console.error(err);
}

try {
  await contractProbes({
    root: ROOT, work: WORK, env: { ...env, FASTVULN_CACHE_DIR: FRESH, FASTVULN_SYNC: "0" }, run, rows: contractRows,
    available, bunTemplate: BUN_TEMPLATE, poetryPath: [pythonGuard, POETRY_PLUGIN].join(delimiter),
    index: `${server.url}/simple/`, installedPython: sitePackages,
  });
  await proxyCoverage({
    root: ROOT, work: WORK, env, db: FRESH, bunTemplate: BUN_TEMPLATE,
    only, poetryPythonPath: existsSync(POETRY_PLUGIN) ? poetryPythonPath : undefined, extraNpm, run,
    observeProxyCommand: (id, argv, scenario, observed) =>
      observe(id, argv, "PATH shim and opt-in proxy", scenario, observed, true),
  });
  if (contractMode && !failed) {
    const rendered = render(recordRows(requiredRows, contractRows), unproven);
    const path = join(ROOT, "apps/docs-web/content/protection-contract.md");
    const previous = readFileSync(path, "utf8");
    const adrDir = join(ROOT, "docs/adr");
    checkDefaults(previous, (number) => {
      const files = readdirSync(adrDir).filter((f) => f.startsWith(number + "-") && f.endsWith(".md"));
      return files.length === 1 ? readFileSync(join(adrDir, files[0]!), "utf8") : undefined;
    });
    if (contractMode === "update") writeFileSync(path, replaceBlock(previous, rendered));
    else checkBlock(previous, rendered);
    console.log(`ok   protection contract: ${contractRows.length} verified checkout observations`);
  }
} catch (err) {
  failed = true;
  console.error(err);
} finally {
  server.stop();
  userProxy.close();
}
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
