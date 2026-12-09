import { appendFileSync, mkdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { isAbsolute, join } from "node:path";
import { BUILD_MARKER, MARKER_ENV, PACKAGES, RUNNER_GIT, RUNNER_LIFECYCLE, RUNNER_MARKER, RUNNER_NPM_ROLLOVER, RUNNER_PROJECT_TOOL, RUNNER_TRANSITIVE, RUNNER_UPGRADE, startServer, VERSION, type Server } from "./server";

import type { Row } from "./contract";

type Env = Record<string, string | undefined>;
type Run = { code: number; out: string; stdout: string; ms: number };
type Runner = (args: string[], opts: { cwd: string; env: Env }) => Promise<Run>;
type Result = { manager: string; case: string; ok: boolean; detail: string; ms: number; code: number; out: string };

export async function probeRunnerPython(run: Runner, options: Parameters<Runner>[1], minor: string, interpreter: string | null | undefined, required: boolean) {
  if (interpreter) {
    try {
      const python = await run([interpreter, "-c",
        'import sys; print(sys.executable); print(".".join(map(str, sys.version_info[:2])))'], options);
      const [path, version] = python.stdout.trim().split(/\r?\n/);
      if (python.code === 0 && path && isAbsolute(path) && version === minor) return path;
    } catch (error) {
      if (!(error && typeof error === "object" && "code" in error &&
        ["ENOENT", "EACCES", "ENOEXEC"].includes(String(error.code)))) throw error;
    }
  }
  const message = `runner marker test needs a working preinstalled Python ${minor}`;
  if (required) throw new Error(message);
  console.warn(`skip: ${message}`);
}

const npm = (pkg: string) => `${pkg}@${VERSION}`;
const uv = (pkg: string) => `${pkg}==${VERSION}`;
const runnerCases = [
  { tool: "npx", label: "cold positional", args: (p: string) => ["npx", "--yes", npm(p), "--package", "child"] },
  { tool: "npx", label: "warm positional", args: (p: string) => ["npx", "--yes", npm(p)], warm: true },
  { tool: "npx", label: "warm bare name", args: (p: string) => ["npx", "--yes", p], warm: true },
  { tool: "npx", label: "explicit package and different binary", args: (p: string) => ["npx", "--yes", "-p", npm(p), `${p}-alternate`] },
  { tool: "npm", label: "exec positional", args: (p: string) => ["npm", "exec", "--yes", "--", npm(p), "child"] },
  { tool: "npm", label: "exec after parseable shorthand", args: (p: string) => ["npm", "-p", "exec", "--yes", "--", npm(p)] },
  { tool: "npm", label: "exec with different binary", args: (p: string) => ["npm", "exec", "--yes", `--package=${npm(p)}`, "--", `${p}-alternate`] },
  { tool: "npm", label: "create initializer", args: (p: string) => ["npm", "create", "--yes", npm(p)], init: true },
  { tool: "npm", label: "init initializer", args: (p: string) => ["npm", "init", "--yes", npm(p)], init: true },
  { tool: "uvx", label: "cold", args: (p: string) => ["uvx", "--from", uv(p), p] },
  { tool: "uvx", label: "warm", args: (p: string) => ["uvx", "--from", uv(p), p], warm: true },
  { tool: "uvx", label: "harmless project config", args: (p: string) => ["uvx", "--from", uv(p), p], harmlessConfig: true },
  { tool: "uvx", label: "ignores project sources", args: (p: string) => ["uvx", "--from", uv(p), p], projectSources: true },
  { tool: "uv", label: "tool run", args: (p: string) => ["uv", "tool", "run", `${p}@${VERSION}`] },
  { tool: "uv", label: "tool run ignores project sources", args: (p: string) => ["uv", "tool", "run", `${p}@${VERSION}`], projectSources: true },
  { tool: "uv", label: "run with overlay", args: (p: string) => ["uv", "run", "--no-project", "--with", uv(p), "python", "-c", `import ${p.replaceAll("-", "_")}; print("ran ${p}")`] },
];

const runnerCaseID = (tool: string, label: string, blocked: boolean) =>
  `runner-${tool}-${label.replaceAll(" ", "-")}-${blocked ? "blocked" : "clean"}`;

export const runnerContractIDs = runnerCases.flatMap((c) =>
  [runnerCaseID(c.tool, c.label, false), runnerCaseID(c.tool, c.label, true)]);

export async function runcheck(opts: { server: Server; work: string; db: string; env: Env; only?: string[]; run: Runner; observe?: (row: Row) => void }): Promise<Result[]> {
  const { server, work, db, env, only, run } = opts;
  const results: Result[] = [];
  const use = (tool: string) => (!only || only.includes(tool) || only.includes(tool === "npx" ? "npm" : "uv") && ["npx", "uvx"].includes(tool)) && Bun.which(tool);
  const state = (dir: string): Env => ({
    ...env, FASTVULN_CACHE_DIR: db, FASTVULN_SYNC: "0", FASTVULN_PROXY: "0", FASTVULN_HOOK: undefined,
    npm_config_cache: join(dir, "npm-cache"),
    UV_CACHE_DIR: join(dir, "uv-cache"), UV_TOOL_DIR: join(dir, "uv-tools"), UV_TOOL_BIN_DIR: join(dir, "uv-bin"),
  });
  const append = (tool: string, verb: string, r: Run, ok: boolean, detail: string) =>
    results.push({ manager: tool, case: `runner: ${verb}`, ok, detail: ok ? detail : `${detail}\n${r.out}`, code: r.code, ms: r.ms, out: r.out });
  for (const [i, c] of runnerCases.entries()) {
    if (!use(c.tool)) continue;
    for (const blocked of [false, true]) {
      const pkg = PACKAGES[blocked ? "evil" : "clean"];
      const dir = join(work, "runcheck", `${i}-${pkg}`);
      mkdirSync(dir, { recursive: true });
      const pkgEnv = state(dir);
      if (c.harmlessConfig) {
        writeFileSync(join(dir, "pyproject.toml"), '[project]\nname = "runner-project"\nversion = "0.0.0"\n[tool.uv]\npackage = false\nconcurrent-downloads = 2\n');
        pkgEnv.UV_NO_CONFIG = "0";
      }
      if (c.projectSources) {
        writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "runner-project"\nversion = "0.0.0"\n[tool.uv.sources]\n${pkg} = { path = "./not-used" }\n`);
        pkgEnv.UV_NO_CONFIG = "0";
      }
      const marker = join(dir, "marker");
      const npmTool = c.tool === "npm" || c.tool === "npx";
      const name = c.init ? `create-${pkg}` : pkg;
      const args = c.args(pkg);
      if (c.warm) {
        const w = await run(args, { cwd: dir, env: pkgEnv });
        if (w.code !== 0 || !w.stdout.includes(`ran ${name}`)) throw new Error(`seed ${c.tool} ${c.label} exit ${w.code}:\n${w.out}`);
      }
      const argv = ["fastvuln", ...args];
      const r = await run(argv, { cwd: dir, env: { ...pkgEnv, [RUNNER_LIFECYCLE]: marker } });
      const stages = existsSync(marker) ? readFileSync(marker, "utf8") : "";
      const ran = r.stdout.includes(`ran ${name}\n`);
      const checked = r.code === 1 && /fastvuln blocked the install:[\s\S]*MAL-2026-e2e/.test(r.out) && !ran && stages === "";
      const forwarded = c.label !== "cold positional" || r.out.includes('["--package","child"]');
      const didNotWriteProject = !existsSync(join(dir, "package.json")) && !existsSync(join(dir, "package-lock.json")) && !existsSync(join(dir, "node_modules"));
      const allowed = r.code === 0 && ran && forwarded && (!npmTool || stages === (c.warm ? "command\n" : "install\ncommand\n"));
      const ok = didNotWriteProject && (blocked ? checked : allowed);
      append(c.tool, `${c.label} ${blocked ? "blocked" : "clean"}`, r, ok,
        `exit ${r.code}, lifecycle ${JSON.stringify(stages)}`);
      opts.observe?.({
        id: runnerCaseID(c.tool, c.label, blocked), argv,
        layer: "CLI wrapper, proxy off", failed: !ok,
        scenario: `${c.label}, ${blocked ? "blocked package" : "clean package"}`,
        observed: blocked ? npmTool
          ? "Refused before lifecycle or executable markers"
          : "Refused before the command ran"
          : npmTool && !c.warm ? "Install lifecycle and executable ran after the check"
            : "Executable ran after the check",
      });
    }
  }

  if (use("npx")) {
    let traffic = 0;
    const other = createServer((sock) => {
      traffic++;
      sock.on("data", () => { traffic++; });
      sock.end();
    });
    await new Promise<void>((ready) => other.listen(0, "127.0.0.1", ready));
    const url = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
    try {
      for (const source of [`git+${url.replace("http:", "https:")}/repo.git`, `${url}/package.tgz`]) {
        server.runnerGit(source);
        const dir = join(work, "runcheck", source.startsWith("git+") ? "git" : "url");
        mkdirSync(dir, { recursive: true });
        const r = await run(["fastvuln", "npx", "--yes", npm(RUNNER_GIT)], { cwd: dir, env: state(dir) });
        append("npx", source.startsWith("git+") ? "transitive Git HTTPS refused" : "transitive URL refused", r,
          r.code === 2 && !r.stdout.includes("ran ") && traffic === 0, `exit ${r.code}, foreign connections/reads ${traffic}`);
      }
    } finally {
      other.close();
    }
    for (const pkg of [PACKAGES.clean, PACKAGES.evil]) {
      const dir = join(work, "runcheck", `project-${pkg}`);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "package.json"), '{"name":"local-runner"}\n');
      const seed = await run(["npm", "install", npm(pkg)], { cwd: dir, env: state(dir) });
      if (seed.code !== 0) throw new Error(`project runner seed exit ${seed.code}:\n${seed.out}`);
      const before = readFileSync(join(dir, "package-lock.json"), "utf8");
      const r = await run(["fastvuln", "npx", "--yes", pkg], { cwd: dir, env: state(dir) });
      const status = pkg === PACKAGES.evil ? r.code === 1 && /MAL-2026-e2e/.test(r.out) : r.code === 0 && r.out.includes(`ran ${pkg}`);
      append("npx", `project-installed ${pkg}`, r, status && readFileSync(join(dir, "package-lock.json"), "utf8") === before, `exit ${r.code}`);
    }
    const dir = join(work, "runcheck", "npm-registry-rollover");
    mkdirSync(dir, { recursive: true });
    const before = server.served().length;
    const r = await run(["fastvuln", "npx", "--yes", RUNNER_NPM_ROLLOVER], { cwd: dir, env: state(dir) });
    const sent = server.served().slice(before);
    append("npx", "registry rollover cannot change the handoff", r,
      r.code === 0 && r.stdout.includes(`ran ${RUNNER_NPM_ROLLOVER}\n${VERSION}\n`) &&
      sent.includes(`${RUNNER_NPM_ROLLOVER}-${VERSION}.tgz`) && !sent.includes(`${RUNNER_NPM_ROLLOVER}-2.0.0.tgz`),
      `exit ${r.code}, sent ${sent.join(", ")}`);
    const project = join(work, "runcheck", "npm-installed-rollover");
    mkdirSync(project, { recursive: true });
    writeFileSync(join(project, "package.json"), '{"name":"local-runner"}\n');
    const installed = await run(["npm", "install", npm(RUNNER_NPM_ROLLOVER)], { cwd: project, env: state(project) });
    if (installed.code !== 0) throw new Error(`project rollover seed exit ${installed.code}:\n${installed.out}`);
    const local = await run(["fastvuln", "npx", "--yes", RUNNER_NPM_ROLLOVER], { cwd: project, env: state(project) });
    append("npx", "uses installed version after registry rollover", local,
      local.code === 0 && local.stdout.includes(`ran ${RUNNER_NPM_ROLLOVER}\n${VERSION}\n`), `exit ${local.code}`);

    const warm = join(work, "runcheck", "npm-warm-transitive");
    const cold = join(work, "runcheck", "npm-cold-transitive");
    mkdirSync(warm, { recursive: true });
    mkdirSync(cold, { recursive: true });
    const args = ["npx", "--yes", npm(RUNNER_TRANSITIVE)];
    const seed = await run(args, { cwd: warm, env: state(warm) });
    if (seed.code !== 0) throw new Error(`transitive cache seed exit ${seed.code}:\n${seed.out}`);
    server.runnerTransitiveUpgrade();
    const cached = await run(["fastvuln", ...args], { cwd: warm, env: state(warm) });
    append("npx", "refuses warm transitive after registry upgrade", cached,
      cached.code === 1 && /MAL-2026-e2e-transitive/.test(cached.out) && !cached.stdout.includes("ran "),
      `exit ${cached.code}`);
    const fresh = await run(["fastvuln", ...args], { cwd: cold, env: state(cold) });
    append("npx", "clean cold transitive after registry upgrade", fresh,
      fresh.code === 0 && fresh.stdout.includes(`ran ${RUNNER_TRANSITIVE}`), `exit ${fresh.code}`);
  }

  if (use("uvx")) {
    const dir = join(work, "runcheck", "uv-upgrade");
    mkdirSync(dir, { recursive: true });
    const seed = await run(["uv", "tool", "install", uv(RUNNER_UPGRADE)], { cwd: dir, env: state(dir) });
    if (seed.code !== 0) throw new Error(`uv installed tool seed exit ${seed.code}:\n${seed.out}`);
    for (const [spec, want] of [[uv(RUNNER_UPGRADE), 0], [`${RUNNER_UPGRADE}>=2`, 1]] as const) {
      const r = await run(["fastvuln", "uvx", "--from", spec, RUNNER_UPGRADE], { cwd: dir, env: state(dir) });
      append("uvx", want === 0 ? "reuse a satisfied installed tool" : "upgrade an unsatisfied installed tool",
        r, r.code === want && (want === 0 ? r.stdout.includes(`ran ${RUNNER_UPGRADE}`) : /MAL-2026-e2e/.test(r.out)),
        `exit ${r.code}`);
    }
    appendFileSync(join(dir, "uv-tools", RUNNER_UPGRADE, "bin", RUNNER_UPGRADE), "\n# changed fixture launcher\n");
    const changed = await run(["fastvuln", "uvx", "--from", uv(RUNNER_UPGRADE), RUNNER_UPGRADE], { cwd: dir, env: state(dir) });
    append("uvx", "refuses an installed launcher that differs from RECORD", changed,
      changed.code === 2 && /does not match its owner's RECORD/.test(changed.out) && !changed.stdout.includes("ran "),
      `exit ${changed.code}`);
    const cross = join(work, "runcheck", "uv-cross-index");
    mkdirSync(cross, { recursive: true });
    const cachedArgs = ["uvx", "--from", uv(PACKAGES.clean), PACKAGES.clean];
    const cached = await run(cachedArgs, { cwd: cross, env: state(cross) });
    if (cached.code !== 0) throw new Error(`uv ephemeral cache seed exit ${cached.code}:\n${cached.out}`);
    const index = startServer();
    try {
      const fresh = await run(["fastvuln", ...cachedArgs],
        { cwd: cross, env: { ...state(cross), UV_DEFAULT_INDEX: index.url + "/simple/" } });
      append("uvx", "resolves against a new index instead of guessing cache identity", fresh,
        fresh.code === 0 && fresh.stdout.includes(`ran ${PACKAGES.clean}`) && index.requests() > 0,
        `exit ${fresh.code}, new index requests ${index.requests()}`);
    } finally {
      index.stop();
    }
    const missing = await run(["fastvuln", "uvx", "--python", "97.0", "--from", uv(PACKAGES.clean), PACKAGES.clean],
      { cwd: dir, env: { ...state(dir), UV_PYTHON_DOWNLOADS: "automatic" } });
    append("uvx", "unavailable interpreter refused", missing,
      missing.code === 2 && /cannot select an installed Python interpreter/.test(missing.out), `exit ${missing.code}`);
    for (const [minor, blocked] of [["3.13", true], ["3.14", false]] as const) {
      const dir = join(work, "runcheck", `python-${minor}`);
      mkdirSync(dir, { recursive: true });
      const interpreter = process.env[`E2E_RUNCHECK_PYTHON_${minor.replace(".", "")}`] ?? Bun.which(`python${minor}`);
      const python = await probeRunnerPython(run, { cwd: dir, env: state(dir) }, minor, interpreter, process.env.E2E_REQUIRE === "1");
      if (!python) continue;
      const args = ["uvx", "--python", python, "--from", uv(RUNNER_MARKER), RUNNER_MARKER];
      const r = await run(["fastvuln", ...args], { cwd: dir, env: state(dir) });
      const valid = blocked ? r.code === 1 && /MAL-2026-e2e/.test(r.out) : r.code === 0 && r.out.includes(`ran ${RUNNER_MARKER}`);
      append("uvx", `Python ${minor} marker closure`, r, valid, `exit ${r.code}`);
    }
  }
  if (use("uv")) {
    for (const optIn of [false, true]) {
      const dir = join(work, "runcheck", `uv-source-${optIn}`);
      mkdirSync(dir, { recursive: true });
      const marker = join(dir, "build-marker");
      const argv = ["fastvuln", "uv", "run", "--no-project", "--with", uv(BUILD_MARKER),
        "python", "-c", "import fv_build_marker; assert fv_build_marker.BUILT; print('ran source')"];
      const r = await run(argv, { cwd: dir, env: { ...state(dir), FASTVULN_ALLOW_SOURCE_BUILD: optIn ? "1" : "0", [MARKER_ENV]: marker } });
      const built = existsSync(marker);
      append("uv", optIn ? "explicit source build opt-in" : "no build before the verdict", r,
        optIn ? r.code === 0 && r.stdout.includes("ran source") && built && /source builds can run package code/.test(r.out)
          : r.code === 2 && !built, `exit ${r.code}, backend ran ${built}`);
    }
    for (const blocked of [false, true]) {
      const dir = join(work, "runcheck", `uv-project-${blocked}`);
      mkdirSync(dir, { recursive: true });
      const base = blocked ? PACKAGES.evil : PACKAGES.low;
      writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "runner-project"\nversion = "0.0.0"\nrequires-python = ">=3.12"\ndependencies = ["${uv(base)}"]\n`);
      const seed = await run(["uv", blocked ? "sync" : "lock"], { cwd: dir, env: state(dir) });
      if (seed.code !== 0) throw new Error(`uv project seed exit ${seed.code}:\n${seed.out}`);
      const overlay = ["uv", "run", ...(blocked ? ["--no-sync"] : []), "--with", uv(PACKAGES.clean),
        "python", "-c", `import ${base.replaceAll("-", "_")}, fv_clean; print("ran project")`];
      const r = await run(["fastvuln", ...overlay], { cwd: dir, env: state(dir) });
      append("uv", blocked ? "refuse blocked base with --no-sync" : "run with checked project and overlay",
        r, blocked ? r.code === 1 && /MAL-2026-e2e/.test(r.out) && !r.stdout.includes("ran project")
          : r.code === 0 && r.stdout.includes("ran project"), `exit ${r.code}`);
    }
    const dir = join(work, "runcheck", "uv-project-executable");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "runner-project"\nversion = "0.0.0"\nrequires-python = ">=3.12"\ndependencies = ["${uv(RUNNER_PROJECT_TOOL)}"]\n`);
    const seed = await run(["uv", "lock"], { cwd: dir, env: state(dir) });
    if (seed.code !== 0) throw new Error(`uv project executable seed exit ${seed.code}:\n${seed.out}`);
    const r = await run(["fastvuln", "uv", "run", "--with", uv(PACKAGES.clean), RUNNER_PROJECT_TOOL], { cwd: dir, env: state(dir) });
    append("uv", "verified base executable can import from the overlay", r,
      r.code === 0 && r.stdout.includes(`ran ${RUNNER_PROJECT_TOOL} with ${PACKAGES.clean}`), `exit ${r.code}`);
  }
  return results;
}

function median(xs: number[]): number {
  const ordered = xs.toSorted((a, b) => a - b);
  const middle = Math.floor(ordered.length / 2);
  return ordered.length % 2 ? ordered[middle]! : (ordered[middle - 1]! + ordered[middle]!) / 2;
}

export async function runcheckBenchmark(opts: { server: Server; work: string; db: string; env: Env; run: Runner }) {
  const { server, work, db, env, run } = opts;
  const versions = [];
  for (const tool of ["node", "npm", "uv"]) {
    const version = await run([tool, "--version"], { cwd: work, env });
    if (version.code !== 0) throw new Error(`benchmark version probe ${tool} exit ${version.code}`);
    versions.push(`${tool}=${version.stdout.trim().replace(/^(uv )/, "")}`);
  }
  console.log(`runcheck-bench versions ${versions.join(" ")} bun=${Bun.version} host=${process.platform}/${process.arch}`);
  for (const tool of ["npx", "uvx"]) {
    const pkg = PACKAGES.clean;
    const args = tool === "npx" ? [tool, "--yes", pkg] : [tool, "--from", `${pkg}==${VERSION}`, pkg];
    for (const warm of [false, true]) {
      const checked: number[] = [], unchecked: number[] = [];
      const requests = [0, 0], files = [0, 0];
      const phases = { preview: [0, 0], staging: [0, 0], execution: [0, 0], native: [0, 0] };
      for (let pair = 0; pair < 30; pair++) {
        for (const enabled of pair % 2 ? [false, true] : [true, false]) {
          const dir = join(work, "bench-runcheck", tool, warm ? "warm" : "cold", `${pair}-${enabled}`);
          mkdirSync(dir, { recursive: true });
          const local = {
            ...env, FASTVULN_CACHE_DIR: db, FASTVULN_SYNC: "0", FASTVULN_PROXY: "0", FASTVULN_NO_EVENTS: "1",
            npm_config_cache: join(dir, "npm-cache"), UV_CACHE_DIR: join(dir, "uv-cache"),
            UV_TOOL_DIR: join(dir, "uv-tools"), UV_TOOL_BIN_DIR: join(dir, "uv-bin"),
          };
          if (warm) {
            const seeded = await run(args, { cwd: dir, env: local });
            if (seeded.code !== 0) throw new Error(`warm seed exit ${seeded.code}:\n${seeded.out}`);
          }
          const before = server.requests(), servedBefore = server.served().length;
          const phaseFile = join(dir, "phase");
          server.observeRequests(() => {
            const phase = !enabled ? "native" : existsSync(phaseFile) ? readFileSync(phaseFile, "utf8") : "preview";
            if (!Object.hasOwn(phases, phase)) throw new Error("unknown runner benchmark phase");
            const counts = phases[phase as keyof typeof phases];
            return (artifact) => { counts[artifact ? 1 : 0]!++; };
          });
          let r: Run;
          try {
            r = await run(["fastvuln", ...args], { cwd: dir, env: {
              ...local, FASTVULN_HOOK: enabled ? undefined : "0",
              FASTVULN_E2E_RUNNER_PHASE_FILE: enabled ? phaseFile : undefined,
            } });
          } finally {
            server.observeRequests();
          }
          if (r.code !== 0 || !r.stdout.includes(`ran ${pkg}\n`)) throw new Error(`benchmark ${tool} exit ${r.code}:\n${r.out}`);
          if (enabled && readFileSync(phaseFile, "utf8") !== "execution") throw new Error("missing checked runner execution phase");
          (enabled ? checked : unchecked).push(r.ms);
          requests[enabled ? 0 : 1]! += server.requests() - before;
          files[enabled ? 0 : 1]! += server.served().length - servedBefore;
        }
      }
      const delta = median(checked.map((x, i) => x - unchecked[i]!));
      const traffic = Object.entries(phases).map(([key, counts]) => `${key}=${counts.join("/")}`).join(" ");
      console.log(`runcheck-bench ${tool} ${warm ? "warm" : "cold"} n=30 checked=${median(checked).toFixed(1)}ms hook-off=${median(unchecked).toFixed(1)}ms paired-delta=${delta.toFixed(1)}ms total-requests=${requests.join("/")} total-artifact-responses=${files.join("/")} ${traffic}`);
    }
  }
}
