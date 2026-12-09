// Generate the two published tables from real loopback installs. A failure
// without a fastvuln refusal is a broken test, not evidence of coverage.
import { createHash } from "node:crypto";
import { closeSync, cpSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PACKAGES, startServer, VERSION, wheel } from "./server";

type Env = Record<string, string | undefined>;
type Run = { code: number; out: string; stdout: string; ms: number };
type Runner = (args: string[], opts?: {
  cwd?: string;
  env?: Env;
  timeoutMs?: number;
  input?: string;
}) => Promise<Run>;

const tools = ["npm", "npx", "pip", "uv", "uvx", "pnpm", "yarn", "bun", "poetry"] as const;
type Tool = (typeof tools)[number];
const cases = [
  "Warm cache", "Redirect", "Private registry declared", "Private registry not declared",
  "Direct tarball / wheel URL", "Registry by IP", "Git dependency", "Lockfile install",
  "NO_PROXY bypass",
] as const;
type Case = (typeof cases)[number];
type Observation = "checked" | "input refused" | "not checked";
type Mode = "proxy" | "hook" | "combined";

type Row = {
  tool: Tool;
  scenario: Case;
  proxy: boolean;
  native: Observation;
  notChecked: boolean;
  note?: string;
};

const pkg = PACKAGES.evil;
const finding = /MAL-2026-e2e/;
const refused = /fastvuln proxy: refuse .*(?:fv-evil|fv_evil)/;
const python = (tool: Tool) => tool === "pip" || tool === "uv" || tool === "uvx" || tool === "poetry";
function wrapperRefusesExplicitSource(tool: Tool, scenario: Case): boolean {
  return (tool === "pip" || tool === "uv" || tool === "uvx" || tool === "npx") &&
    (scenario === "Direct tarball / wheel URL" || scenario === "Git dependency");
}

export function coverageModes(tool: Tool, scenario: Case): Mode[] {
  const modes: Mode[] = ["proxy"];
  if (tool !== "yarn") modes.push("hook");
  if (wrapperRefusesExplicitSource(tool, scenario)) modes.push("combined");
  return modes;
}

function assertion(r: Run, what: string, cond: boolean): void {
  if (!cond) throw new Error(`${what} (exit ${r.code}):\n${r.out}`);
}

type InstallEvent = { trigger: string; proxy_verdict?: string };

export function hasInstallProxyVerdict(records: InstallEvent[], tool: Tool, verdict: "no_refusal" | "refused"): boolean {
  return records.length === 1 && records[0]?.trigger === `install:${tool}` && records[0]?.proxy_verdict === verdict;
}

function installEvents(logs: string): InstallEvent[] {
  if (!existsSync(logs)) return [];
  return readdirSync(logs).filter((f) => f.endsWith(".jsonl"))
    .flatMap((f) => readFileSync(join(logs, f), "utf8").trim().split("\n").map((l) => JSON.parse(l)));
}

export function coverageNote(tool: Tool, scenario: Case): string | undefined {
  if (scenario === "Lockfile install" && (tool === "npx" || tool === "uvx")) {
    return "No lockfile install command";
  }
  if (tool === "yarn" && scenario === "NO_PROXY bypass") {
    return "Not applicable (Yarn ignores NO_PROXY)";
  }
}

function proxyCaseID(tool: Tool, scenario: Case): string {
  return `proxy-matrix-${tool}-${scenario.toLowerCase().replaceAll(/[^a-z]+/g, "-")}`;
}

// Not-applicable cells have no command and must not become observations.
export const proxyCommandIDs = tools.flatMap((tool) =>
  cases.filter((scenario) => !coverageNote(tool, scenario)).map((scenario) => proxyCaseID(tool, scenario)));

export async function verifyInstalledYarn(bin: string, cwd: string, env: Env, run: Runner): Promise<void> {
  // Reject the Corepack shims themselves, including ones from releases
  // that may predate COREPACK_ENABLE_NETWORK. Also disable downloads as
  // a backstop for custom launchers.
  const head = Buffer.alloc(4096);
  const fd = openSync(bin, "r");
  let n: number;
  try {
    n = readSync(fd, head, 0, head.length, 0);
  } finally {
    closeSync(fd);
  }
  if (/COREPACK_ENABLE_DOWNLOAD_PROMPT|corepack\.(?:js|cjs)|\bexec\s+corepack\b/i.test(head.subarray(0, n).toString())) {
    throw new Error("preinstall Yarn 4 before the E2E; a Corepack launcher is not a Yarn binary");
  }
  const r = await run([bin, "--version"], { cwd, env: { ...env, COREPACK_ENABLE_NETWORK: "0" }, timeoutMs: 5_000 });
  if (r.code !== 0 || !/^4\.\d+\.\d+/.test(r.stdout.trim())) {
    throw new Error("preinstall Yarn 4 before the E2E; Corepack downloads are disabled");
  }
}

export function coverageDocument(path: string, previous: string, table: string, update: boolean): string {
  const marker = /(<!-- proxy-coverage:start -->\n)[\s\S]*?(<!-- proxy-coverage:end -->)/;
  if (!marker.test(previous)) throw new Error(`missing coverage markers in ${path}`);
  const expected = previous.replace(marker, (_, start: string, end: string) => start + "\n" + table + "\n" + end);
  if (!update && previous !== expected) {
    throw new Error(`stale proxy coverage in ${path}; regenerate with E2E_UPDATE_COVERAGE=1`);
  }
  return expected;
}

export async function proxyCoverage(opts: {
  root: string;
  work: string;
  env: Env;
  db: string;
  bunTemplate: string;
  only?: string[];
  poetryPythonPath?: string;
  extraNpm: Parameters<typeof startServer>[0];
  run: Runner;
  observeProxyCommand?: (id: string, argv: string[], scenario: string, observed: string) => void;
}): Promise<void> {
  const { work, env, run } = opts;
  const stage = join(work, "coverage");
  mkdirSync(stage);
  const ca = join(stage, "ca.crt");
  const caKey = join(stage, "ca.key");
  const csr = join(stage, "fixture.csr");
  const cert = join(stage, "fixture.crt");
  const key = join(stage, "fixture.key");
  const config = join(stage, "openssl.cnf");
  writeFileSync(config, [
    "[req]", "prompt = no", "distinguished_name = dn", "x509_extensions = ext",
    "[dn]", "CN = localhost", "[ext]", "subjectAltName = DNS:localhost,IP:127.0.0.1",
    "basicConstraints = critical,CA:TRUE", "keyUsage = critical,keyCertSign", "subjectKeyIdentifier = hash",
    "[leaf]", "basicConstraints = critical,CA:FALSE", "subjectAltName = DNS:localhost,IP:127.0.0.1",
    "authorityKeyIdentifier = keyid:always", "subjectKeyIdentifier = hash",
    "keyUsage = critical,digitalSignature,keyEncipherment", "extendedKeyUsage = serverAuth",
  ].join("\n"));
  const setup = async (args: string[], input?: string) => {
    const r = await run(args, { cwd: stage, env, input });
    assertion(r, args.join(" "), r.code === 0);
  };
  await setup(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
    "-days", "1", "-config", config, "-subj", "/CN=fastvuln-e2e-root", "-keyout", caKey, "-out", ca]);
  await setup(["openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
    "-config", config, "-keyout", key, "-out", csr]);
  await setup(["openssl", "x509", "-req", "-days", "1", "-in", csr, "-CA", ca,
    "-CAkey", caKey, "-set_serial", "1", "-extfile", config, "-extensions", "leaf", "-out", cert]);
  const shims = join(stage, "shims");
  const shimInstall = await run(["fastvuln", "shims", "install", "--dir", shims], { env });
  assertion(shimInstall, "install temporary coverage shims", shimInstall.code === 0);

  const repo = join(stage, "dependency.git");
  const git = ["git", "--git-dir", repo];
  await setup(["git", "init", "--bare", "--object-format=sha1", "-q", repo]);
  const data = (s: string) => `data ${Buffer.byteLength(s)}\n${s}\n`;
  const wheelFixture = wheel(pkg);
  const files = {
    "package.json": JSON.stringify({ name: pkg, version: VERSION, bin: { [pkg]: "cli.js" } }),
    "cli.js": "#!/usr/bin/env node\nconsole.log('ran local fixture');\n",
    "pyproject.toml": `[project]
name = "${pkg}"
version = "${VERSION}"

[build-system]
requires = []
build-backend = "backend"
backend-path = ["."]
`,
    "backend.py": `import base64, pathlib\ndef build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    file = "${wheelFixture.file}"
    pathlib.Path(wheel_directory, file).write_bytes(base64.b64decode("${Buffer.from(wheelFixture.data).toString("base64")}"))
    return file\n`,
  };
  await setup([...git, "fast-import", "--quiet"],
    "commit refs/heads/main\ncommitter Fixture <fixture@localhost> 1 +0000\n" +
    data("fixture") + Object.entries(files).map(([file, body]) =>
      `M ${file === "cli.js" ? "100755" : "100644"} inline ${file}\n${data(body)}`).join("") + "\ndone\n");
  await setup([...git, "symbolic-ref", "HEAD", "refs/heads/main"]);
  await setup([...git, "update-server-info"]);
  const server = startServer(opts.extraNpm, { cert, key, git: repo });
  const host = server.url.replace("127.0.0.1", "localhost");
  const gitURL = "git+" + pathToFileURL(repo).href;
  const rows: Row[] = [];
  const failures: string[] = [];

  try {
    for (const tool of tools) {
      if (opts.only && !opts.only.includes(tool)) continue;
      const raw = tool === "bun" ? process.execPath : Bun.which(tool === "pip" ? "python3" : tool);
      if (!raw || tool === "poetry" && !opts.poetryPythonPath) {
        if (process.env.E2E_REQUIRE) throw new Error(`proxy coverage needs ${tool}`);
        continue;
      }
      if (tool === "yarn") await verifyInstalledYarn(raw, stage, env, run);
      for (const scenario of cases) {
        const note = coverageNote(tool, scenario);
        if (note) {
          rows.push({ tool, scenario, proxy: false, native: "not checked", notChecked: false, note });
          continue;
        }
        const pypi = python(tool);
        const install = async (mode: Mode): Promise<Observation> => {
          const label = `${tool} / ${scenario} / ${mode}`;
          const dir = join(stage, `${tool}-${cases.indexOf(scenario)}-${mode}`);
          mkdirSync(dir);
          const cache = join(dir, "cache");
          const base = scenario === "Registry by IP" ? server.url : host;
          const npm = base + "/npm/";
          const simple = base + "/simple/";
          const direct = pypi ? base + "/files/" + wheelFixture.file : `${base}/${pkg}/-/${pkg}-${VERSION}.tgz`;
          const declared = scenario !== "Private registry not declared" && scenario !== "Registry by IP";
          const child: Env = {
            ...env, ...(tool === "poetry" ? { PYTHONPATH: opts.poetryPythonPath } : {}),
            FASTVULN_CACHE_DIR: opts.db, FASTVULN_SYNC: "0", FASTVULN_HOOK: "0",
            FASTVULN_PROXY: undefined, FASTVULN_PROXY_DEBUG: "1",
            FASTVULN_PROXY_HOSTS: declared ? `${pypi ? "pypi" : "npm"}=${new URL(host).host}` : undefined,
            NODE_EXTRA_CA_CERTS: scenario === "Private registry declared" &&
              (tool === "pnpm" || tool === "yarn") ? undefined : ca,
            REQUESTS_CA_BUNDLE: ca, SSL_CERT_FILE: tool === "bun" ? undefined : ca,
            GIT_SSL_CAINFO: ca,
            NO_PROXY: scenario === "NO_PROXY bypass" ? "localhost" : undefined,
            no_proxy: scenario === "NO_PROXY bypass" ? "localhost" : undefined,
            HTTPS_PROXY: scenario === "NO_PROXY bypass" ? "http://127.0.0.1:1" : undefined,
            npm_config_cache: join(cache, "npm"),
            npm_config_registry: npm, pnpm_config_registry: npm,
            npm_config_store_dir: join(cache, "pnpm"), pnpm_config_store_dir: join(cache, "pnpm"),
            XDG_CACHE_HOME: join(cache, "xdg"),
            npm_config_fetch_retries: "0", npm_config_manage_package_manager_versions: "false",
            npm_config_ignore_scripts: "true", PIP_INDEX_URL: simple, PIP_CACHE_DIR: join(cache, "pip"),
            PIP_RETRIES: "0", UV_DEFAULT_INDEX: simple, UV_CACHE_DIR: join(cache, "uv"), UV_HTTP_RETRIES: "0",
            YARN_GLOBAL_FOLDER: join(cache, "yarn"), YARN_ENABLE_TELEMETRY: "0", YARN_HTTP_RETRY: "0",
            YARN_NPM_REGISTRY_SERVER: npm, YARN_NODE_LINKER: "node-modules", YARN_ENABLE_SCRIPTS: "0",
            YARN_HTTPS_CA_FILE_PATH: tool === "yarn" && scenario === "Private registry declared" ? ca : undefined,
            BUN_INSTALL_CACHE_DIR: join(cache, "bun"), POETRY_CACHE_DIR: join(cache, "poetry"),
            POETRY_KEYRING_ENABLED: "false", POETRY_SYSTEM_GIT_CLIENT: "true",
          };
          const isLock = scenario === "Lockfile install";
          const isGit = scenario === "Git dependency";
          const isURL = scenario === "Direct tarball / wheel URL";
          const gitRemote = tool === "poetry" || tool === "yarn"
            ? "git+" + server.url + "/git/dependency.git" : gitURL;
          const req = isGit ? gitRemote : isURL ? direct : pypi ? `${pkg}==${VERSION}` : `${pkg}@${VERSION}`;
          const configure = (project: string, hook: boolean) => {
            mkdirSync(project, { recursive: true });
            if (pypi) {
              writeFileSync(join(project, "pyproject.toml"), `[project]
name = "coverage"
version = "1.0.0"
requires-python = ">=3.9"
dependencies = []
${tool === "poetry" ? `
[tool.poetry]
package-mode = false

[[tool.poetry.source]]
name = "fixture"
url = "${simple}"
priority = "primary"
` : ""}`);
            } else {
              if (tool === "bun" && hook) cpSync(opts.bunTemplate, project, { recursive: true });
              else writeFileSync(join(project, "package.json"), JSON.stringify({ name: "coverage", private: true }));
              if (tool === "yarn") writeFileSync(join(project, "yarn.lock"), "");
              if (tool === "pnpm") {
                writeFileSync(join(project, ".npmrc"), `cafile=${ca}\n`);
              }
              if (tool === "bun") writeFileSync(join(project, "bunfig.toml"), `[install]
registry = "${npm}"
${hook ? '\n[install.security]\nscanner = "@nsxbet/fastvuln-bun-scanner"\n' : ""}`);
            }
          };

          const add = (warm = false, dep = req): string[] => {
            const target = warm ? "warm-site" : "site";
            switch (tool) {
              case "npm": return ["install", dep];
              case "npx": return ["--yes", "--package", dep, pkg];
              case "bun": case "uv": return ["add", dep];
              case "poetry": return ["-v", "add", dep];
              case "pnpm": return ["add", isURL ? `${pkg}@${dep}` : dep];
              case "yarn": return ["add", isURL || isGit ? `${pkg}@${dep}` : dep];
              case "pip": return ["install", "--target", target, dep];
              case "uvx": return ["--from", dep, pkg];
            }
          };
          const via = (args: string[], at: string, e: Env, shim: boolean) =>
            run([shim ? tool : tool === "pip" ? "pip" : raw, ...args], { cwd: at, env: e, timeoutMs: 35_000 });

          configure(dir, tool === "bun" && mode === "hook" && !isLock);
          if (scenario === "Warm cache") {
            const warm = tool === "npx" || tool === "uvx" ? dir : join(dir, "warm");
            if (warm !== dir) configure(warm, false);
            const r = await via(add(true), warm, child, false);
            assertion(r, label + " seed warm cache", r.code === 0);
          }
          let args = add();
          if (isLock) {
            if (tool === "pip") {
              const hash = createHash("sha256").update(wheelFixture.data).digest("hex");
              writeFileSync(join(dir, "requirements.txt"), `${req} --hash=sha256:${hash}\n`);
              args = ["install", "--target", "site", "--require-hashes", "-r", "requirements.txt"];
            } else {
              const seed = await via(add(), dir, tool === "poetry"
                ? { ...child, POETRY_CACHE_DIR: join(dir, "seed-poetry-cache") }
                : child, false);
              assertion(seed, label + " seed lockfile", seed.code === 0);
              if (tool !== "poetry") rmSync(cache, { recursive: true, force: true });
              for (const folder of ["node_modules", ".venv", ".yarn"]) rmSync(join(dir, folder), { recursive: true, force: true });
              if (tool === "bun" && mode === "hook") {
                // Keep the tested lockfile while adding the scanner to
                // node_modules. The lockfile remains the install input.
                cpSync(join(opts.bunTemplate, "node_modules"), join(dir, "node_modules"), { recursive: true });
                writeFileSync(join(dir, "bunfig.toml"), `[install]\nregistry = "${npm}"\n\n[install.security]\nscanner = "@nsxbet/fastvuln-bun-scanner"\n`);
              }
              args = {
                npm: ["ci"], pnpm: ["install", "--frozen-lockfile"], yarn: ["install", "--immutable"],
                bun: ["install", "--frozen-lockfile"], uv: ["sync", "--locked"], poetry: ["install"],
              }[tool as "npm" | "pnpm" | "yarn" | "bun" | "uv" | "poetry"];
            }
          }
          const before = server.served().length;
          const requests = server.requests();
          const redirects = server.redirects();
          const logs = join(dir, "logs");
          server.redirectMetadata(scenario === "Redirect");
          const wrapped: Env = {
            ...child, PATH: shims + (process.platform === "win32" ? ";" : ":") + child.PATH,
            FASTVULN_HOOK: mode === "proxy" ? "0" : undefined,
            FASTVULN_PROXY: mode === "hook" ? undefined : "1",
            FASTVULN_LOG_DIR: logs,
          };
          const r = await via(args, dir, wrapped, true);
          server.redirectMetadata(false);
          const served = server.served().slice(before).some((f) => /^fv[-_]evil-/.test(f));
          if (mode !== "proxy" && wrapperRefusesExplicitSource(tool, scenario)) {
            // The default wrappers stop explicit sources before
            // resolution. That is an input refusal, not a version verdict.
            assertion(r, label + " must refuse the input before any fixture request",
              r.code === 2 && /direct or unsupported (?:npm )?requirement refused/.test(r.out) &&
              server.requests() === requests);
            if (mode === "combined") {
              assertion(r, label + " must record a started proxy with no download refused",
                hasInstallProxyVerdict(installEvents(logs), tool, "no_refusal"));
            }
            console.log(`ok   coverage ${label}: exit ${r.code}, input refused (no fixture requests)`);
            return "input refused";
          }
          const checked = mode === "proxy" ? refused.test(r.out) && finding.test(r.out) : finding.test(r.out);
          assertion(r, label, checked ? r.code !== 0 : r.code === 0);
          if (mode === "proxy" && (scenario === "Private registry declared" ||
              scenario === "Redirect" || scenario === "NO_PROXY bypass")) {
            assertion(r, label + " must refuse the declared package", checked);
          }
          if (mode === "proxy" && checked) {
            assertion(r, label + " refused package bytes before delivery", !served);
          } else if (!checked && scenario !== "Git dependency" && scenario !== "Warm cache") {
            assertion(r, label + " must observe package delivery", served);
          }
          if (mode === "proxy" && scenario === "Redirect") {
            assertion(r, label + " must exercise a redirect", server.redirects() > redirects);
          }
          // A warm cache that still fetched the target would be a cold test.
          if (mode === "proxy" && scenario === "Warm cache") {
            assertion(r, label + " must reuse package bytes",
              !checked && !served);
          }
          if (scenario === "Private registry declared" &&
              (tool === "pnpm" || tool === "yarn" || tool === "bun" || tool === "poetry") &&
              mode === "proxy") {
            assertion(r, label + " must record exactly one proxy result",
              hasInstallProxyVerdict(installEvents(logs), tool, "refused"));
            const controlArgs = add(false, pypi ? `${PACKAGES.clean}==${VERSION}` : `${PACKAGES.clean}@${VERSION}`);
            const controlLog = join(dir, "control-logs");
            const clean = await via(controlArgs, dir, { ...wrapped, FASTVULN_LOG_DIR: controlLog }, true);
            assertion(clean, label + " must allow a clean artifact",
              clean.code === 0 && /fastvuln proxy: allow .*(?:fv-clean|fv_clean)/.test(clean.out));
            const unknown = await via(add(), dir, {
              ...wrapped, FASTVULN_CACHE_DIR: join(dir, "missing-db"), FASTVULN_LOG_DIR: controlLog,
            }, true);
            assertion(unknown, label + " must fail closed with no database",
              unknown.code === 2 && refused.test(unknown.out) && /no local (vulnerability )?database/i.test(unknown.out));

          }
          console.log(`ok   coverage ${label}: exit ${r.code}, ${checked ? "checked" : "not checked"}`);
          if (mode === "proxy") {
            const observed = checked ? "Proxy refused before the fixture delivered the package file" :
              scenario === "Warm cache" ? "Command succeeded without a target transfer or proxy verdict" :
                scenario === "Git dependency" ? "Command succeeded without a proxy finding. Package code not measured" :
                  "Fixture delivered the package file without a proxy refusal";
            opts.observeProxyCommand?.(proxyCaseID(tool, scenario), [tool, ...args], scenario, observed);
          }
          return checked ? "checked" : "not checked";
        };
        try {
          let proxy = false;
          let precheck: Observation = "not checked";
          for (const mode of coverageModes(tool, scenario)) {
            const result = await install(mode);
            if (mode === "proxy") proxy = result === "checked";
            if (mode === "hook") precheck = result;
          }
          rows.push({ tool, scenario, proxy, native: precheck, notChecked: !proxy && precheck !== "checked" });
        } catch (err) {
          server.redirectMetadata(false);
          failures.push(`${tool} / ${scenario}`);
          console.error(String(err));
        }
      }
    }
  } finally {
    server.stop();
  }

  if (failures.length) throw new Error(`coverage failures: ${failures.join(", ")}`);
  const table = render(rows);
  if (process.env.E2E_COVERAGE_OUT) writeFileSync(process.env.E2E_COVERAGE_OUT, table);
  const update = process.env.E2E_UPDATE_COVERAGE === "1";
  const full = rows.length === tools.length * cases.length;
  if (update && !full) throw new Error("a partial run cannot update published coverage");
  if (full) {
    for (const doc of ["apps/docs-web/content/install-hooks.md", "docs/adr/0017-install-proxy.md"]) {
      const path = join(opts.root, doc);
      const expected = coverageDocument(doc, readFileSync(path, "utf8"), table, update);
      if (update) writeFileSync(path, expected);
    }
  }
}

function render(rows: Row[]): string {
  return [
    "| Manager | Case | Checked by proxy | Checked by pre-check or hook | Not checked |",
    "| --- | --- | --- | --- | --- |",
    ...rows.map((r) => `| ${r.tool} | ${r.scenario} | ${r.proxy ? "Yes" : "—"} | ${r.native === "checked" ? "Yes" : r.native === "input refused" ? "Input refused" : "—"} | ${r.note ?? (r.notChecked ? "Yes" : "—")} |`),
    "",
  ].join("\n");
}
