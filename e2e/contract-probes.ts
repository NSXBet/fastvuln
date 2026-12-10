import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import type { Row } from "./contract";
import {
  ACTION_PARENT, MARKER_ENV, NPM_DEP_MARKER, PACKAGES, PREVIEW_BLOCKED, PREVIEW_CLEAN, PREVIEW_PARENT, PREVIEW_SAFE_VERSION, VERSION, wheel,
} from "./server";

type Env = Record<string, string | undefined>;
type Run = { code: number; out: string; stdout: string };
type Runner = (args: string[], opts: { cwd: string; env: Env }) => Promise<Run>;

type Context = {
  root: string; work: string; env: Env; run: Runner; rows: Row[];
  available: ReadonlySet<string>; bunTemplate: string; poetryPath: string;
  index: string; installedPython: (venv: string, pkg: string) => boolean;
};

export async function contractProbes(ctx: Context) {
  const { root, work, env, run, rows, available, installedPython } = ctx;
  const dir = (id: string) => {
    const cwd = join(work, "contract", id);
    mkdirSync(cwd, { recursive: true });
    return cwd;
  };
  const execute = (argv: string[], cwd: string, extra?: Env) => run(argv, { cwd, env: { ...env, ...extra } });
  const expect = (ok: boolean, what: string, r: Run) => {
    if (!ok) throw new Error(`contract ${what}: exit ${r.code}\n${r.out}`);
  };
  const record = (id: string, argv: string[], layer: string, scenario: string, observed: string) => {
    rows.push({ id, argv, layer, scenario, observed });
    console.log(`ok   contract ${id}: ${observed}`);
  };
  const npmLayer = "CLI wrapper";
  const npmJSON = (cwd: string, fields: Record<string, unknown> = {}) => {
    writeFileSync(join(cwd, "package.json"), JSON.stringify({ name: "contract-test", version: VERSION, private: true, ...fields }));
  };
  const npmInstalled = (cwd: string, pkg: string) => existsSync(join(cwd, "node_modules", pkg, "package.json"));
  const showProject = (cwd: string) => {
    writeFileSync(join(cwd, "project-mark.cjs"),
      "require('node:fs').appendFileSync(process.argv[2], 'project script\\n')\n");
    return { postinstall: "node project-mark.cjs project-install", test: "node project-mark.cjs project-test" };
  };
  const lockNpm = async (cwd: string) => {
    const seed = await execute(["npm", "install", "--package-lock-only", "--ignore-scripts"], cwd);
    expect(seed.code === 0 && existsSync(join(cwd, "package-lock.json")), "seed npm lock", seed);
    utimesSync(join(cwd, "package.json"), 1, 1);
  };

  if (available.has("npm")) {
    const noSave = dir("npm-no-save-rollover");
    npmJSON(noSave, { dependencies: { [PREVIEW_BLOCKED]: VERSION } });
    await lockNpm(noSave);
    const noSaveInputs = ["package.json", "package-lock.json"].map((name) => {
      const path = join(noSave, name);
      return [path, readFileSync(path, "utf8")] as const;
    });
    const noSaveEnv = {
      npm_config_registry: new URL("/npm-rollover/", env.npm_config_registry).href,
      npm_config_cache: join(noSave, "cache"),
      npm_config_prefer_online: "true",
    };
    const noSaveArgv = ["fastvuln", "npm", "install", "--no-save", `${PREVIEW_BLOCKED}@latest`];
    const noSaveRun = await execute(noSaveArgv, noSave, noSaveEnv);
    const installedPath = join(noSave, "node_modules", PREVIEW_BLOCKED, "package.json");
    const installed = existsSync(installedPath) ? JSON.parse(readFileSync(installedPath, "utf8")).version : "not installed";
    expect(noSaveRun.code === 0 && installed === PREVIEW_SAFE_VERSION &&
      noSaveInputs.every(([path, body]) => readFileSync(path, "utf8") === body),
      `no-save must install the judged release after the registry tag moves (installed ${installed})`, noSaveRun);
    const originalReplay = dir("npm-no-save-original-control");
    for (const [path, body] of noSaveInputs) {
      writeFileSync(join(originalReplay, path.endsWith("package.json") ? "package.json" : "package-lock.json"), body);
    }
    const originalRun = await execute(["npm", "install", "--no-save", `${PREVIEW_BLOCKED}@latest`, "--ignore-scripts"],
      originalReplay, { ...noSaveEnv, npm_config_cache: join(originalReplay, "cache") });
    const originalInstalled = join(originalReplay, "node_modules", PREVIEW_BLOCKED, "package.json");
    expect(originalRun.code === 0 && existsSync(originalInstalled) &&
      JSON.parse(readFileSync(originalInstalled, "utf8")).version === VERSION,
      "plain npm with the original inputs resolves the changed tag", originalRun);
    record("npm-no-save-rollover", noSaveArgv, npmLayer, "Original lock and new tag point to a different release than the preview",
      "Installed the judged release. Restored the original manifest and lock byte for byte");

    const transitive = dir("npm-missing-lock-transitive");
    npmJSON(transitive, { dependencies: { [PREVIEW_PARENT]: VERSION },
      scripts: showProject(transitive), allowScripts: { [PREVIEW_BLOCKED]: true } });
    await lockNpm(transitive);
    const transitiveLockPath = join(transitive, "package-lock.json");
    const transitiveLock = JSON.parse(readFileSync(transitiveLockPath, "utf8"));
    if (transitiveLock.packages[`node_modules/${PREVIEW_BLOCKED}`]?.version !== VERSION) {
      throw new Error("the seed lock must record the blocked transitive version");
    }
    delete transitiveLock.packages[`node_modules/${PREVIEW_BLOCKED}`];
    const incomplete = JSON.stringify(transitiveLock);
    writeFileSync(transitiveLockPath, incomplete);
    const transitiveArgv = ["fastvuln", "npm", "install"];
    const transitiveMarker = join(transitive, "dependency-install");
    const transitiveRun = await execute(transitiveArgv, transitive, { [NPM_DEP_MARKER]: transitiveMarker });
    expect(transitiveRun.code === 1 && transitiveRun.out.includes("GHSA-e2e-preview") &&
      !npmInstalled(transitive, PREVIEW_BLOCKED) && !existsSync(transitiveMarker) &&
      !existsSync(join(transitive, "project-install")) && readFileSync(transitiveLockPath, "utf8") === incomplete,
      "matching root cannot hide a missing transitive dependency", transitiveRun);
    record("npm-missing-lock-transitive", transitiveArgv, npmLayer, "Matching root lock omits a blocked transitive dependency",
      "Preview found the blocked dependency. No lifecycle markers and original lock restored");

    const mismatch = dir("npm-newer-unsatisfied-lock");
    npmJSON(mismatch, { scripts: showProject(mismatch), allowScripts: { [PREVIEW_BLOCKED]: true },
      dependencies: { [PREVIEW_BLOCKED]: PREVIEW_SAFE_VERSION } });
    await lockNpm(mismatch);
    const manifestPath = join(mismatch, "package.json");
    const lockPath = join(mismatch, "package-lock.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const lock = JSON.parse(readFileSync(lockPath, "utf8"));
    manifest.dependencies[PREVIEW_BLOCKED] = `^${VERSION}`;
    lock.packages[""].dependencies[PREVIEW_BLOCKED] = `^${VERSION}`;
    if (lock.packages[`node_modules/${PREVIEW_BLOCKED}`].version !== PREVIEW_SAFE_VERSION) {
      throw new Error("the incompatible lock must record the safe version");
    }
    writeFileSync(manifestPath, JSON.stringify(manifest));
    writeFileSync(lockPath, JSON.stringify(lock));
    utimesSync(manifestPath, 1, 1);
    utimesSync(lockPath, 2, 2);
    const mismatchInputs = [manifestPath, lockPath].map((path) => [path, readFileSync(path, "utf8")] as const);
    const mismatchArgv = ["fastvuln", "npm", "install"];
    const mismatchRun = await execute(mismatchArgv, mismatch, { [NPM_DEP_MARKER]: join(mismatch, "dependency-install") });
    expect(mismatchRun.code === 1 && mismatchRun.out.includes("GHSA-e2e-preview") &&
      !npmInstalled(mismatch, PREVIEW_BLOCKED) && !existsSync(join(mismatch, "project-install")) &&
      !existsSync(join(mismatch, "dependency-install")) &&
      mismatchInputs.every(([path, body]) => readFileSync(path, "utf8") === body), "newer lock cannot hide the blocked resolution", mismatchRun);
    record("npm-newer-unsatisfied-lock", mismatchArgv, npmLayer, "Newer lock records a version outside the root range",
      "Fastvuln refused after preview. No lifecycle marker and original inputs restored");

    const matching = dir("npm-matching-lock-preview");
    npmJSON(matching, { dependencies: { [PREVIEW_CLEAN]: `^${VERSION}` } });
    await lockNpm(matching);
    utimesSync(join(matching, "package-lock.json"), 2, 2);
    utimesSync(join(matching, "package.json"), 3, 3);
    const traceCache = join(matching, "trace-cache");
    const matchingArgv = ["fastvuln", "npm", "install"];
    const matchingRun = await execute(matchingArgv, matching, {
      npm_config_cache: traceCache, npm_config_logs_max: "10",
    });
    const traceDir = join(traceCache, "_logs");
    const trace = existsSync(traceDir) ? readdirSync(traceDir)
      .map((name) => readFileSync(join(traceDir, name), "utf8")).join("\n") : "";
    expect(matchingRun.code === 0 && npmInstalled(matching, PREVIEW_CLEAN) &&
      /verbose argv "install" .*"--package-lock-only"/.test(trace) && /verbose argv "ci"/.test(trace),
      "matching lock still requires a preview and a frozen replay", matchingRun);
    record("npm-matching-lock-preview", matchingArgv, npmLayer, "Matching root range with a newer manifest timestamp",
      "Clean package installed. npm logs show a preview followed by frozen replay");

    const lockOnly = dir("npm-lock-only-preview");
    npmJSON(lockOnly, { scripts: showProject(lockOnly), dependencies: { [PREVIEW_CLEAN]: VERSION } });
    const lockOnlyArgv = ["fastvuln", "npm", "install", "--package-lock-only"];
    const lockOnlyRun = await execute(lockOnlyArgv, lockOnly);
    expect(lockOnlyRun.code === 0 && existsSync(join(lockOnly, "package-lock.json")) &&
      !existsSync(join(lockOnly, "node_modules")) && !existsSync(join(lockOnly, "project-install")),
      "lockfile-only install stops after the judged preview", lockOnlyRun);
    record("npm-lock-only-preview", lockOnlyArgv, npmLayer, "Lockfile-only request",
      "Wrote and checked the lockfile. No package or project lifecycle ran");

    const globalDestination = async (cwd: string) => {
      // DESTDIR relocates the tool's built-in global path without asking
      // the wrapper to route via an explicit npm prefix.
      const npmEnv = { PREFIX: undefined, DESTDIR: join(cwd, "global") };
      const result = await execute(["npm", "prefix", "-g"], cwd, npmEnv);
      const prefix = result.stdout.trim();
      expect(result.code === 0 && prefix.startsWith(npmEnv.DESTDIR + "/"), "npm global destination inside fixture", result);
      return { npmEnv, lib: join(prefix, "lib") };
    };
    const preview = [
      ["npm-preview-clean", "install", PREVIEW_CLEAN, "manifest", false],
      ["npm-preview-blocked", "install", PREVIEW_BLOCKED, "manifest", false],
      ["npm-test-preview-clean", "install-test", PREVIEW_CLEAN, "manifest", true],
      ["npm-test-preview", "install-test", PREVIEW_BLOCKED, "args", false],
      ["npm-it-preview", "it", PREVIEW_BLOCKED, "args", false],
      ["npm-test-current", "install-test", PREVIEW_BLOCKED, "lock", false],
      ["npm-ci-test", "install-ci-test", PREVIEW_BLOCKED, "lock", false],
      ["npm-cit", "cit", PREVIEW_BLOCKED, "lock", false],
      ["npm-clean-install-test-alias", "clean-install-test", PREVIEW_BLOCKED, "lock", false],
      ["npm-install-test-camel-alias", "installTest", PREVIEW_BLOCKED, "args", false],
    ] as const;
    for (const [id, sub, pkg, use, ranTest] of preview) {
      const cwd = dir(id);
      npmJSON(cwd, { scripts: showProject(cwd), allowScripts: { [pkg]: true },
        ...(use !== "args" ? { dependencies: { [pkg]: VERSION } } : {}) });
      if (use === "lock") await lockNpm(cwd);
      const argv = ["fastvuln", "npm", sub, ...(use === "args" ? [`${pkg}@${VERSION}`] : [])];
      const depMarker = join(cwd, "dependency-install");
      const r = await execute(argv, cwd, { [NPM_DEP_MARKER]: depMarker });
      const clean = pkg === PREVIEW_CLEAN;
      const marks = (file: string) => existsSync(file) ? readFileSync(file, "utf8").trim().split("\n").length : 0;
      expect((clean ? r.code === 0 : r.code === 1 && r.out.includes("GHSA-e2e-preview")) &&
        npmInstalled(cwd, pkg) === clean &&
        marks(join(cwd, "project-install")) === Number(clean) &&
        marks(depMarker) === Number(clean) &&
        marks(join(cwd, "project-test")) === Number(ranTest), id, r);
      record(id, argv, npmLayer,
        use === "lock" ? "Blocked version in existing lock" : clean ? "Clean registry version" : "Blocked version, preview needed",
        clean
          ? ranTest ? "Install lifecycle ran. Project test ran once" : "Dependency and project lifecycle ran on install"
          : "Fastvuln refused. No lifecycle or project test marker");
    }

    // The link entry has no version, even though the linked package does.
    // Prove this is a skipped lock entry before exercising npm's strict wrapper.
    const cwd = dir("npm-strict-skip");
    const local = join(cwd, "local-dep");
    mkdirSync(local);
    npmJSON(local, { name: "local-dep" });
    npmJSON(cwd, { dependencies: { "local-dep": "file:./local-dep", [PACKAGES.clean]: VERSION } });
    await lockNpm(cwd);
    const scan = await execute(["fastvuln", "scan", "--strict", "--json", "--lockfile", "package-lock.json"], cwd);
    expect(scan.code === 2 && JSON.parse(scan.stdout).skipped?.some((s: { entry: string }) => s.entry === "local-dep"), "strict scan sees skipped npm lock entry", scan);
    const argv = ["fastvuln", "npm", "ci"];
    const wrapped = await execute(argv, cwd, { FASTVULN_STRICT: "1" });
    expect(wrapped.code === 0 && npmInstalled(cwd, "local-dep") &&
      npmInstalled(cwd, PACKAGES.clean) && !/unknown verdict|skipped/i.test(wrapped.out), "npm strict skips local entry", wrapped);
    record("npm-strict-skip", argv, npmLayer, "Strict mode, no-version lock entry", "Local dependency installed without a skip warning");

    for (const [id, sub] of [["npm-i", "i"], ["npm-add", "add"], ["npm-ci", "ci"], ["npm-global", "install"]] as const) {
      const cwd = dir(id);
      npmJSON(cwd, { dependencies: sub === "ci" ? { [PACKAGES.vuln]: VERSION } : {} });
      if (sub === "ci") await lockNpm(cwd);
      const argv = ["fastvuln", "npm", sub, ...(sub === "ci" ? [] : id === "npm-global" ? ["-g", `${PACKAGES.vuln}@${VERSION}`] : [`${PACKAGES.vuln}@${VERSION}`])];
      const globalTarget = id === "npm-global" ? await globalDestination(cwd) : undefined;
      const r = await execute(argv, cwd, globalTarget?.npmEnv);
      expect(r.code === 1 && r.out.includes("GHSA-e2e-vuln") &&
        !npmInstalled(globalTarget?.lib ?? cwd, PACKAGES.vuln), id, r);
      record(id, argv, npmLayer, "Blocked registry version", "Fastvuln refused");
    }

    for (const [id, option, value, scenario] of [
      ["npm-leading-depth", "--depth", "1", "Unmodeled value-taking option before install"],
      ["npm-leading-unknown", "--fastvuln-test-unknown", "value", "Unknown option before install"],
    ] as const) {
      const cwd = dir(id);
      npmJSON(cwd);
      const argv = ["fastvuln", "npm", option, value, "install", `${PACKAGES.vuln}@${VERSION}`];
      const r = await execute(argv, cwd);
      expect(r.code === 2 && r.out.includes(option) && r.out.includes("before the npm subcommand") &&
        !npmInstalled(cwd, PACKAGES.vuln) && !existsSync(join(cwd, "package-lock.json")), id, r);
      record(id, argv, npmLayer, scenario, "Fastvuln refused before install");
    }
    const trailingDepth = dir("npm-trailing-depth");
    npmJSON(trailingDepth);
    const trailingArgv = ["fastvuln", "npm", "install", "--depth", "1", `${PACKAGES.vuln}@${VERSION}`];
    const trailingRun = await execute(trailingArgv, trailingDepth);
    expect(trailingRun.code === 1 && trailingRun.out.includes("GHSA-e2e-vuln") &&
      !npmInstalled(trailingDepth, PACKAGES.vuln), "npm pre-check handles a depth option after install", trailingRun);
    record("npm-trailing-depth", trailingArgv, npmLayer, "Depth option after install",
      "Fastvuln checked the plan and refused the blocked package");

    const parent = dir("npm-manifestless-child");
    npmJSON(parent);
    const child = join(parent, "child");
    mkdirSync(join(child, "node_modules"), { recursive: true });
    const childPrefix = await execute(["npm", "prefix"], child);
    expect(childPrefix.code === 0 && childPrefix.stdout.trim() === realpathSync(child),
      "npm selects the child with node_modules, even without a manifest", childPrefix);
    const childArgv = ["fastvuln", "npm", "install", `${PACKAGES.vuln}@${VERSION}`];
    const childRun = await execute(childArgv, child);
    expect(childRun.code === 2 && childRun.out.includes("has no package.json") &&
      childRun.out.includes(realpathSync(child)) && !npmInstalled(child, PACKAGES.vuln) &&
      !npmInstalled(parent, PACKAGES.vuln) && !existsSync(join(child, "package-lock.json")),
      "npm refuses a manifestless child selected ahead of its parent project", childRun);
    record("npm-manifestless-child", childArgv, npmLayer, "Child node_modules selects a root without a manifest",
      "Fastvuln refused before install. No package or lockfile created in the child");

    const empty = dir("npm-no-manifest");
    const emptyArgv = ["fastvuln", "npm", "install", `${PACKAGES.vuln}@${VERSION}`];
    const emptyRun = await execute(emptyArgv, empty);
    expect(emptyRun.code === 2 && emptyRun.out.includes("has no package.json") &&
      !npmInstalled(empty, PACKAGES.vuln) && !existsSync(join(empty, "package-lock.json")), "npm refuses an empty root", emptyRun);
    record("npm-no-manifest", emptyArgv, npmLayer, "No package.json in directory or ancestors", "Fastvuln refused before install");

    const global = dir("npm-bare-global");
    npmJSON(global, { private: false, scripts: showProject(global) });
    const globalArgv = ["fastvuln", "npm", "install", "-g"];
    const bareTarget = await globalDestination(global);
    const globalRun = await execute(globalArgv, global, bareTarget.npmEnv);
    expect(globalRun.code === 2 && globalRun.out.includes("requires an explicit package") &&
      !npmInstalled(bareTarget.lib, "contract-test"), "npm refuses the bare global install", globalRun);
    record("npm-bare-global", globalArgv, npmLayer, "Bare global install from a project", "Fastvuln refused before install");

    const emptyPreviewArgv = [...globalArgv, "--depth", "0"];
    const emptyPreview = await execute(emptyPreviewArgv, global, bareTarget.npmEnv);
    expect(emptyPreview.code === 2 && emptyPreview.out.includes("resolved no checkable package") &&
      !npmInstalled(bareTarget.lib, "contract-test"), "npm refuses an empty global preview", emptyPreview);
    record("npm-empty-global-preview", emptyPreviewArgv, npmLayer, "Global install with an option value and no package",
      "Fastvuln found no package to check. Global install did not start");

    const caller = dir("npm-prefix-ci");
    const target = join(caller, "target");
    mkdirSync(target);
    npmJSON(caller, { dependencies: { [PACKAGES.clean]: VERSION } });
    npmJSON(target, { dependencies: { [PACKAGES.vuln]: VERSION } });
    await lockNpm(caller);
    await lockNpm(target);
    for (const [id, tail, route, extra] of [
      ["npm-prefix-ci", ["ci", "--prefix", "./target"], "Separate long prefix", {}],
      ["npm-prefix-preview", ["-C", "./target", "install", `${PACKAGES.vuln}@${VERSION}`], "Separate short prefix", {}],
      ["npm-prefix-inline", ["ci", "--prefix=./target"], "Inline long prefix", {}],
      ["npm-prefix-short-inline", ["ci", "-C=./target"], "Inline short prefix", {}],
      ["npm-prefix-attached", ["ci", "-C./target"], "Attached short prefix", {}],
      ["npm-prefix-abbrev", ["--pre", "./target", "ci"], "Abbreviated prefix", {}],
      ["npm-prefix-abbrev-inline", ["ci", "--prefi=./target"], "Inline abbreviated prefix", {}],
      ["npm-prefix-env", ["ci"], "Prefix from npm configuration environment", { NPM_CONFIG_PREFIX: target }],
    ] as const) {
      const argv = ["fastvuln", "npm", ...tail];
      const r = await execute(argv, caller, extra);
      expect(r.code === 2 && r.out.includes("npm prefix routing is not covered") &&
        r.out.includes("run from the target directory") && !npmInstalled(caller, PACKAGES.vuln) &&
        !npmInstalled(target, PACKAGES.vuln), id, r);
      record(id, argv, npmLayer, route, "Refused without starting the install");
    }

    for (const scope of ["project", "user"] as const) {
      const id = `npm-prefix-${scope}-config`;
      const cwd = dir(id);
      const target = join(cwd, "elsewhere");
      mkdirSync(target);
      npmJSON(cwd);
      npmJSON(target, { name: "other-project" });
      const config = join(cwd, scope === "user" ? "user.npmrc" : ".npmrc");
      writeFileSync(config, `prefix=${target}\n`);
      const extra = { npm_config_userconfig: scope === "user" ? config : undefined };
      const clean = `${PACKAGES.clean}@${VERSION}`;
      const plain = await execute(["npm", "install", clean], cwd, extra);
      expect(plain.code === 0 && npmInstalled(cwd, PACKAGES.clean) &&
        !npmInstalled(target, PACKAGES.clean) && !existsSync(join(target, "package-lock.json")), id + " plain npm target", plain);
      const control = await execute(["npm", "--prefix", target, "install", clean], cwd, extra);
      expect(control.code === 0 && npmInstalled(target, PACKAGES.clean), id + " CLI prefix control", control);
      const argv = ["fastvuln", "npm", "install", `${PACKAGES.vuln}@${VERSION}`];
      const r = await execute(argv, cwd, extra);
      expect(r.code === 1 && r.out.includes("GHSA-e2e-vuln") &&
        !npmInstalled(cwd, PACKAGES.vuln) && !npmInstalled(target, PACKAGES.vuln), id, r);
      record(id, argv, npmLayer, `${scope} .npmrc sets prefix in local mode`,
        "Plain npm stayed in the current project. Fastvuln refused the blocked dependency");
    }

    for (const scope of ["project", "user"] as const) {
      const id = `npm-${scope}-global-config`;
      const cwd = dir(id);
      npmJSON(cwd);
      const globalTarget = await globalDestination(cwd);
      const config = join(cwd, scope === "user" ? "user.npmrc" : ".npmrc");
      writeFileSync(config, "location=global\n");
      const extra = { ...globalTarget.npmEnv, npm_config_userconfig: scope === "user" ? config : undefined };
      const clean = await execute(["npm", "install", `${PACKAGES.clean}@${VERSION}`], cwd, extra);
      expect(clean.code === 0 && npmInstalled(globalTarget.lib, PACKAGES.clean) &&
        !npmInstalled(cwd, PACKAGES.clean), id + " plain npm global target", clean);
      const argv = ["fastvuln", "npm", "install", `${PACKAGES.vuln}@${VERSION}`];
      const r = await execute(argv, cwd, extra);
      expect(r.code === 1 && r.out.includes("GHSA-e2e-vuln") && !npmInstalled(globalTarget.lib, PACKAGES.vuln), id, r);
      record(id, argv, npmLayer, `${scope} .npmrc sets location=global`, "Fastvuln refused before global install");
    }

    for (const [id, command, scenario] of [
      ["npm-leading-global", ["-g", "install"], "Short global option before subcommand"],
      ["npm-global-location", ["--location", "global", "install"], "Separated global location before subcommand"],
      ["npm-global-location-inline", ["--location=global", "install"], "Inline global location before subcommand"],
      ["npm-global-location-after", ["install", "--location", "global"], "Separated global location after subcommand"],
      ["npm-global-location-inline-after", ["install", "--location=global"], "Inline global location after subcommand"],
    ] as const) {
      const location = dir(id);
      const locationArgv = ["fastvuln", "npm", ...command, `${PACKAGES.vuln}@${VERSION}`];
      const globalTarget = await globalDestination(location);
      const locationRun = await execute(locationArgv, location, globalTarget.npmEnv);
      expect(locationRun.code === 1 && locationRun.out.includes("GHSA-e2e-vuln") &&
        !npmInstalled(globalTarget.lib, PACKAGES.vuln) && !existsSync(join(location, "package-lock.json")), id, locationRun);
      record(id, locationArgv, npmLayer, scenario, "Fastvuln refused before global install");
    }

    for (const [id, flag, pkg] of [
      ["npm-no-save", "--no-save", PACKAGES.vuln],
      ["npm-save-false", "--save=false", PACKAGES.vuln],
      ["npm-no-save-clean", "--no-save", PACKAGES.low],
    ] as const) {
      const cwd = dir(id);
      npmJSON(cwd, { dependencies: { [PACKAGES.clean]: VERSION } });
      await lockNpm(cwd);
      const before = ["package.json", "package-lock.json"].map((f) => [join(cwd, f), readFileSync(join(cwd, f), "utf8")] as const);
      const argv = ["fastvuln", "npm", flag, "install", `${pkg}@${VERSION}`];
      const r = await execute(argv, cwd);
      const clean = id === "npm-no-save-clean";
      expect((clean ? r.code === 0 : r.code === 1 && r.out.includes("GHSA-e2e-vuln")) &&
        npmInstalled(cwd, pkg) === clean && before.every(([f, body]) => readFileSync(f, "utf8") === body), id, r);
      record(id, argv, npmLayer, clean ? "Allowed add with no-save" : "Old clean lock and blocked explicit add", clean
        ? "Package installed without saving changes" : "Fastvuln refused the preview. Files restored");
    }

    for (const [id, flag, scope] of [
      ["npm-no-package-lock", "--no-package-lock", "CLI"],
      ["npm-package-lock-false", "--package-lock=false", "CLI"],
      ["npm-package-lock-project-config", "", "project .npmrc"],
      ["npm-package-lock-user-config", "", "user .npmrc"],
    ] as const) {
      const cwd = dir(id);
      npmJSON(cwd, { dependencies: { [PACKAGES.clean]: VERSION } });
      await lockNpm(cwd);
      const env: Env = {};
      if (!flag) {
        const config = join(cwd, scope === "project .npmrc" ? ".npmrc" : "user.npmrc");
        writeFileSync(config, "package-lock=false\n");
        if (scope === "user .npmrc") env.npm_config_userconfig = config;
      }
      const argv = ["fastvuln", "npm", "install", ...(flag ? [flag] : []), `${PACKAGES.vuln}@${VERSION}`];
      const r = await execute(argv, cwd, env);
      expect(r.code === 2 && r.out.includes("npm package-lock=false is not covered") &&
        !npmInstalled(cwd, PACKAGES.vuln), id, r);
      record(id, argv, npmLayer, `Lock disabled in ${scope}`, "Refused without starting the install");
    }

    const braceProject = dir("npm-standalone-brace-ancestor");
    npmJSON(braceProject, { workspaces: ["packages/{web,api}"] });
    const braceMember = join(braceProject, "packages", "web");
    mkdirSync(braceMember, { recursive: true });
    npmJSON(braceMember, { name: "brace-member", dependencies: { [PACKAGES.clean]: VERSION } });
    const standalone = join(braceProject, "tools", "standalone");
    mkdirSync(standalone, { recursive: true });
    npmJSON(standalone, { dependencies: { [PACKAGES.clean]: VERSION } });
    await lockNpm(standalone);
    const standalonePrefix = await execute(["npm", "prefix"], standalone);
    expect(standalonePrefix.code === 0 && standalonePrefix.stdout.trim() === realpathSync(standalone),
      "npm selects the standalone project", standalonePrefix);
    const standaloneArgv = ["fastvuln", "npm", "ci"];
    const standaloneRun = await execute(standaloneArgv, standalone);
    expect(standaloneRun.code === 0 && npmInstalled(standalone, PACKAGES.clean), "standalone project under brace ancestor", standaloneRun);
    npmJSON(standalone, { dependencies: { [PACKAGES.vuln]: VERSION } });
    await lockNpm(standalone);
    const standaloneBlocked = await execute(standaloneArgv, standalone);
    expect(standaloneBlocked.code === 1 && standaloneBlocked.out.includes("GHSA-e2e-vuln") &&
      !npmInstalled(standalone, PACKAGES.vuln), "standalone child lock is checked", standaloneBlocked);
    record("npm-standalone-brace-ancestor", standaloneArgv, npmLayer,
      "Standalone child under a brace workspace declaration", "Checked the child lock and installed the package");

    const seedMember = await execute(["npm", "install", "--workspaces=false", "--package-lock-only", "--ignore-scripts"], braceMember);
    expect(seedMember.code === 0 && existsSync(join(braceMember, "package-lock.json")), "seed the clean member lock", seedMember);
    npmJSON(braceMember, { name: "brace-member", dependencies: { [PACKAGES.vuln]: VERSION } });
    await lockNpm(braceProject);
    const memberPrefix = await execute(["npm", "prefix"], braceMember);
    expect(memberPrefix.code === 0 && memberPrefix.stdout.trim() === realpathSync(braceProject),
      "npm selects the workspace root for the brace member", memberPrefix);
    const memberArgv = ["fastvuln", "npm", "ci"];
    const memberRun = await execute(memberArgv, braceMember);
    expect(memberRun.code === 2 && memberRun.out.includes("run from the workspace root") &&
      !npmInstalled(braceProject, PACKAGES.vuln) && !npmInstalled(braceMember, PACKAGES.vuln),
      "npm refuses a matched member with a mismatched lock", memberRun);
    const plainMember = await execute(["npm", "ci"], braceMember);
    expect(plainMember.code === 0 && (npmInstalled(braceProject, PACKAGES.vuln) || npmInstalled(braceMember, PACKAGES.vuln)),
      "plain npm uses the workspace lock from the matching member", plainMember);
    npmJSON(braceMember, { name: "brace-member", dependencies: { [PACKAGES.clean]: VERSION } });
    const disabled = await execute(["fastvuln", "npm", "ci", "--no-workspaces"], braceMember);
    expect(disabled.code === 0 && npmInstalled(braceMember, PACKAGES.clean),
      "disabling workspace resolution keeps npm and fastvuln on the child lock", disabled);
    record("npm-member-brace-ancestor", memberArgv, npmLayer,
      "Brace-matched member with clean child lock and blocked workspace lock",
      "Fastvuln refused from the member directory. Install did not start");

    const workspacePreview = dir("npm-workspace-preview");
    const previewMember = join(workspacePreview, "members", "member");
    mkdirSync(previewMember, { recursive: true });
    npmJSON(workspacePreview, { workspaces: ["members/*"] });
    npmJSON(previewMember, { name: "member", dependencies: { [PACKAGES.clean]: VERSION } });
    await lockNpm(workspacePreview);
    const inputs = [join(workspacePreview, "package.json"), join(workspacePreview, "package-lock.json"), join(previewMember, "package.json")]
      .map((file) => [file, readFileSync(file, "utf8")] as const);
    const workspacePreviewArgv = ["fastvuln", "npm", "install", "-w", "member", `${PACKAGES.vuln}@${VERSION}`];
    const workspacePreviewRun = await execute(workspacePreviewArgv, workspacePreview);
    expect(workspacePreviewRun.code === 1 && workspacePreviewRun.out.includes("GHSA-e2e-vuln") &&
      inputs.every(([file, body]) => readFileSync(file, "utf8") === body) &&
      !npmInstalled(workspacePreview, PACKAGES.vuln), "npm restores the workspace member manifest", workspacePreviewRun);
    record("npm-workspace-preview", workspacePreviewArgv, npmLayer, "Blocked add in workspace member",
      "Fastvuln refused. Root and member files restored byte for byte");

    const workspace = dir("npm-workspace-lock");
    const member = join(workspace, "members", "member");
    mkdirSync(member, { recursive: true });
    npmJSON(workspace, { scripts: showProject(workspace), workspaces: ["members/*"] });
    npmJSON(member, { name: "member", dependencies: { [PREVIEW_BLOCKED]: PREVIEW_SAFE_VERSION } });
    await lockNpm(workspace);
    const workspaceLock = join(workspace, "package-lock.json");
    const memberManifest = join(member, "package.json");
    const locked = JSON.parse(readFileSync(workspaceLock, "utf8"));
    if (locked.packages[`node_modules/${PREVIEW_BLOCKED}`].version !== PREVIEW_SAFE_VERSION) {
      throw new Error("the workspace lock must record the safe version");
    }
    npmJSON(member, { name: "member", dependencies: { [PREVIEW_BLOCKED]: `^${VERSION}` } });
    utimesSync(memberManifest, 1, 1);
    utimesSync(workspaceLock, 2, 2);
    const workspaceInputs = [join(workspace, "package.json"), memberManifest, workspaceLock]
      .map((file) => [file, readFileSync(file, "utf8")] as const);
    const workspaceArgv = ["fastvuln", "npm", "install"];
    const workspaceRun = await execute(workspaceArgv, workspace);
    expect(workspaceRun.code === 1 && workspaceRun.out.includes("GHSA-e2e-preview") &&
      !npmInstalled(workspace, PREVIEW_BLOCKED) && !npmInstalled(member, PREVIEW_BLOCKED) &&
      !existsSync(join(workspace, "project-install")) &&
      workspaceInputs.every(([file, body]) => readFileSync(file, "utf8") === body), "newer workspace lock cannot hide a blocked member resolution", workspaceRun);
    record("npm-workspace-lock", workspaceArgv, npmLayer, "Newer workspace lock no longer satisfies the member range",
      "Fastvuln refused after preview. No install marker and original inputs restored");
  }

  if (available.has("pnpm")) {
    const cwd = dir("pnpm-local");
    const local = join(cwd, "local-dep");
    mkdirSync(local);
    npmJSON(local, { name: PACKAGES.vuln, description: "the local fixture" });
    npmJSON(cwd, { dependencies: { [PACKAGES.vuln]: "file:./local-dep" } });
    const argv = ["pnpm", "install"];
    const r = await execute(argv, cwd, { FASTVULN_STRICT: "1" });
    expect(r.code === 0 && npmInstalled(cwd, PACKAGES.vuln) &&
      readFileSync(join(cwd, "node_modules", PACKAGES.vuln, "package.json"), "utf8").includes("the local fixture") &&
      !/GHSA-e2e-vuln|unknown verdict|skipped.*fastvuln/i.test(r.out), "pnpm local skip", r);
    record("pnpm-local", argv, "pnpm hook", "Strict requested, local directory dependency", "Local dependency installed without a skip warning");

    for (const ignore of [false, true]) {
      const id = ignore ? "pnpm-ignore" : "pnpm-frozen";
      const cwd = dir(id);
      npmJSON(cwd, { dependencies: { [PACKAGES.vuln]: VERSION } });
      if (!ignore) {
        const seed = await execute(["pnpm", "install", "--lockfile-only"], cwd, { FASTVULN_HOOK: "0" });
        expect(seed.code === 0 && existsSync(join(cwd, "pnpm-lock.yaml")), "seed pnpm lock", seed);
      }
      const argv = ["pnpm", "install", ignore ? "--ignore-pnpmfile" : "--frozen-lockfile"];
      const r = await execute(argv, cwd);
      expect(ignore ? r.code === 0 && npmInstalled(cwd, PACKAGES.vuln) && !r.out.includes("GHSA-e2e-vuln") :
        r.code !== 0 && !npmInstalled(cwd, PACKAGES.vuln) && r.out.includes("GHSA-e2e-vuln"), id, r);
      record(id, argv, ignore ? "Hook bypass" : "pnpm hook", ignore ? "Manifest with blocked version" : "Frozen lock with blocked version",
        ignore ? "Blocked fixture installed" : "Hook refused. Package not linked into node_modules");
    }
  }

  const poetrySource = `\n[[tool.poetry.source]]\nname = "e2e"\nurl = "${ctx.index}"\npriority = "primary"\n`;
  if (available.has("poetry")) {
    for (const noRoot of [false, true]) {
      const id = noRoot ? "poetry-no-root" : "poetry-root";
      const cwd = dir(id);
      writeFileSync(join(cwd, "pyproject.toml"), `[project]
name = "fv-root"
version = "${VERSION}"
requires-python = ">=3.9"
[build-system]
requires = []
build-backend = "unused"
[tool.poetry.build]
script = "build.py"
generate-setup-file = false
${poetrySource}`);
      writeFileSync(join(cwd, "fv_root.py"), "VALUE = 1\n");
      writeFileSync(join(cwd, "build.py"), `import os, pathlib
pathlib.Path(os.environ[${JSON.stringify(MARKER_ENV)}]).write_text("root build ran")
`);
      const marker = join(cwd, "root-build");
      const argv = ["poetry", "install", ...(noRoot ? ["--no-root"] : [])];
      const logDir = join(cwd, "checks");
      const r = await execute(argv, cwd, { PYTHONPATH: ctx.poetryPath, [MARKER_ENV]: marker, FASTVULN_LOG_DIR: logDir });
      expect(r.code === 0 && existsSync(marker) === !noRoot &&
        (!existsSync(logDir) || !readdirSync(logDir).some((f) => f.endsWith(".jsonl"))), id, r);
      record(id, argv, "Poetry plugin", "No eligible dependency operations",
        noRoot ? "No dependency verdict and no root build marker" : "Root build ran without a dependency verdict");
    }

    const cwd = dir("poetry-local");
    const local = join(cwd, "local-dep");
    mkdirSync(local);
    writeFileSync(join(cwd, "pyproject.toml"), `[project]
name = "contract-test"
version = "${VERSION}"
requires-python = ">=3.9"
[tool.poetry]
package-mode = false
[tool.poetry.dependencies]
${PACKAGES.vuln} = { path = "local-dep" }
${poetrySource}`);
    writeFileSync(join(local, "pyproject.toml"), `[project]
name = "${PACKAGES.vuln}"
version = "${VERSION}"
requires-python = ">=3.9"
[build-system]
requires = []
build-backend = "backend"
backend-path = ["."]
`);
    const w = wheel(PACKAGES.vuln);
    writeFileSync(join(local, "backend.py"), `import base64, os, pathlib
def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    pathlib.Path(os.environ[${JSON.stringify(MARKER_ENV)}]).write_text("local build ran")
    pathlib.Path(wheel_directory, ${JSON.stringify(w.file)}).write_bytes(base64.b64decode(${JSON.stringify(Buffer.from(w.data).toString("base64"))}))
    return ${JSON.stringify(w.file)}
`);
    const marker = join(cwd, "local-build");
    const logDir = join(cwd, "checks");
    const argv = ["poetry", "install"];
    const r = await execute(argv, cwd, { PYTHONPATH: ctx.poetryPath, FASTVULN_STRICT: "1", [MARKER_ENV]: marker, FASTVULN_LOG_DIR: logDir });
    expect(r.code === 0 && existsSync(marker) && installedPython(join(cwd, ".venv"), PACKAGES.vuln) &&
      !/GHSA-e2e-vuln|unknown verdict/.test(r.out) &&
      (!existsSync(logDir) || !readdirSync(logDir).some((f) => f.endsWith(".jsonl"))), "poetry local skip", r);
    record("poetry-local", argv, "Poetry plugin", "Strict requested, local directory dependency", "Local dependency built and installed without a verdict");
  }

  if (available.has("bun")) {
    const v1 = dir("bun-v1");
    cpSync(ctx.bunTemplate, v1, { recursive: true });
    const v1Argv = [process.execPath, "add", `${PACKAGES.vuln}@${VERSION}`];
    const v1Run = await execute(v1Argv, v1, { FASTVULN_SCHEMA_VERSION: undefined });
    expect(v1Run.code !== 0 && v1Run.out.includes("GHSA-e2e-vuln") &&
      !npmInstalled(v1, PACKAGES.vuln), "Bun default report schema", v1Run);
    record("bun-v1", v1Argv, "Bun scanner", "Blocked version, default v1 report", "Scanner refused. Package not linked into node_modules");

    for (const sub of ["plain", "frozen"] as const) {
      const id = sub === "plain" ? "bun-install" : "bun-frozen";
      const cwd = dir(id);
      // Keep the scanner in the install tree and seed a frozen lock only
      // with the scanner disabled. Do not seed installed target packages.
      const template = readFileSync(join(ctx.bunTemplate, "package.json"), "utf8");
      const config = readFileSync(join(ctx.bunTemplate, "bunfig.toml"), "utf8");
      writeFileSync(join(cwd, "package.json"), JSON.stringify({ ...JSON.parse(template), dependencies: { [PACKAGES.vuln]: VERSION } }));
      writeFileSync(join(cwd, "bunfig.toml"), config.split("[install.security]")[0]!);
      if (sub === "frozen") {
        const seed = await execute([process.execPath, "install", "--lockfile-only"], cwd);
        expect(seed.code === 0 && existsSync(join(cwd, "bun.lock")), "seed Bun lock", seed);
      }
      cpSync(join(ctx.bunTemplate, "node_modules"), join(cwd, "node_modules"), { recursive: true });
      writeFileSync(join(cwd, "bunfig.toml"), config);
      const argv = [process.execPath, "install", ...(sub === "frozen" ? ["--frozen-lockfile"] : [])];
      const r = await execute(argv, cwd);
      expect(r.code !== 0 && r.out.includes("GHSA-e2e-vuln") && !npmInstalled(cwd, PACKAGES.vuln), id, r);
      record(id, argv, "Bun scanner", "Blocked registry version", "Scanner refused. Package not linked into node_modules");
    }
  }

  if (available.has("npm") || available.has("pip") || available.has("uv")) {
    const cwd = dir("shims");
    const shims = join(cwd, "bin");
    const setup = await execute(["fastvuln", "shims", "install", "--dir", shims], cwd);
    expect(setup.code === 0, "install temporary shims", setup);
    const path = { PATH: shims + delimiter + env.PATH };
    for (const tool of ["npm", "pip", "pip3", "uv"] as const) {
      if (!available.has(tool === "pip3" ? "pip" : tool)) continue;
      const id = `${tool}-shim`;
      const cwd = dir(id);
      if (tool === "npm") npmJSON(cwd);
      if (tool === "uv") writeFileSync(join(cwd, "pyproject.toml"), `[project]\nname = "contract-test"\nversion = "${VERSION}"\nrequires-python = ">=3.9"\n`);
      const argv = [tool, ...(tool === "npm" ? ["install", `${PACKAGES.vuln}@${VERSION}`] :
        tool === "uv" ? ["add", `${PACKAGES.vuln}==${VERSION}`] :
          ["install", "--target", "site", `${PACKAGES.vuln}==${VERSION}`])];
      const r = await execute(argv, cwd, path);
      expect(r.code === 1 && r.out.includes("fastvuln blocked the install") && r.out.includes("GHSA-e2e-vuln"), id, r);
      record(id, argv, "PATH shim and CLI wrapper", "Blocked registry version", "Fastvuln refused");
    }
  }

  if (available.has("uv")) {
    const cwd = dir("uv-pip-advisory");
    const argv = ["fastvuln", "uv", "pip", "install", "--target", "site", `${PACKAGES.vuln}==${VERSION}`];
    const r = await execute(argv, cwd, { FASTVULN_PROXY: "0" });
    expect(r.code === 1 && r.out.includes("GHSA-e2e-vuln") &&
      !existsSync(join(cwd, "site", "fv_vuln")), "uv pip advisory without proxy", r);
    record("uv-pip-advisory", argv, "CLI wrapper", "Blocked wheel with proxy off", "Fastvuln refused");
  }

  const actionGate = async (cwd: string, lockfile: string) => {
    const db = join(cwd, "db");
    const outputs = join(cwd, "outputs");
    const report = join(cwd, "report.json");
    const ci = { CACHE_DIR: db, FASTVULN_CACHE_DIR: db, RUNNER_TEMP: cwd, RESTORED: undefined,
      GITHUB_ENV: join(cwd, "ci-env"), GITHUB_OUTPUT: outputs, REPORT: report,
      INPUT_LOCKFILES: lockfile, INPUT_EXCEPTIONS: "off", INPUT_STRICT: undefined };
    const prep = await execute(["sh", join(root, "action/prepare-db.sh")], cwd, ci);
    expect(prep.code === 0 && readFileSync(outputs, "utf8").includes("synced=true"), "Action DB preparation", prep);
    const gate = await execute(["sh", join(root, "action/gate.sh")], cwd, ci);
    const text = readFileSync(report, "utf8");
    const queries = (JSON.parse(text).results as { name: string }[] | null)?.map((r) => r.name).sort() ?? [];
    return { gate, text, queries };
  };
  const rejectsShadow = (cwd: string, file: "npm-shrinkwrap.json" | "bun.lockb") =>
    execute(["sh", "-c", 'test ! -e "$1" && test ! -L "$1"', "lockfile-guard", file], cwd);

  if (available.has("npm")) {
    const cwd = dir("action-npm-shadow");
    npmJSON(cwd, { dependencies: { [PACKAGES.clean]: VERSION } });
    await lockNpm(cwd);
    const lock = join(cwd, "package-lock.json");
    const cleanLock = readFileSync(lock);
    npmJSON(cwd, { dependencies: { [PACKAGES.vuln]: VERSION } });
    await lockNpm(cwd);
    writeFileSync(join(cwd, "npm-shrinkwrap.json"), readFileSync(lock));
    writeFileSync(lock, cleanLock);
    const { gate, queries } = await actionGate(cwd, "package-lock.json");
    expect(gate.code === 0 && queries.length === 0, "Action npm package-lock is shadowed", gate);
    const argv = ["npm", "ci"];
    const r = await execute(argv, cwd);
    expect(r.code === 0 && npmInstalled(cwd, PACKAGES.vuln) && !npmInstalled(cwd, PACKAGES.clean), "npm ci consumes shrinkwrap", r);
    record("action-npm-shadow", argv, "Action scripts before npm", "Scan only package-lock.json with shrinkwrap present",
      "Scan passed with zero queries, npm installed the blocked version");
    rmSync(join(cwd, "node_modules"), { recursive: true });
    const guard = await rejectsShadow(cwd, "npm-shrinkwrap.json");
    expect(guard.code === 1 && !existsSync(join(cwd, "node_modules")), "no-shrinkwrap guard", guard);
    record("action-npm-shadow-guard", argv, "Action lockfile guard", "npm-shrinkwrap.json exists", "Guard refused. Install not invoked");
  }

  if (available.has("bun")) {
    const cwd = dir("action-bun-clean");
    npmJSON(cwd, { dependencies: { [PACKAGES.clean]: VERSION } });
    writeFileSync(join(cwd, "bunfig.toml"), `[install]
registry = "${ctx.index.replace(/simple\/$/, "npm/")}"
`);
    const seed = await execute([process.execPath, "install", "--lockfile-only"], cwd);
    expect(seed.code === 0 && existsSync(join(cwd, "bun.lock")), "seed clean Bun lock", seed);
    const { gate, queries } = await actionGate(cwd, "bun.lock");
    expect(gate.code === 0 && queries.join(",") === PACKAGES.clean, "Action scans the Bun lock", gate);
    const argv = [process.execPath, "install", "--frozen-lockfile"];
    const cleanGuard = await rejectsShadow(cwd, "bun.lockb");
    expect(cleanGuard.code === 0, "no-shadow guard allows text-only Bun project", cleanGuard);
    const r = await execute(argv, cwd);
    expect(r.code === 0 && npmInstalled(cwd, PACKAGES.clean), "Bun frozen install uses the scanned lock", r);
    record("action-bun-clean", argv, "Action scripts before Bun", "Clean text lock, no legacy lock",
      "Scan and guard passed, Bun installed the clean package");

    rmSync(join(cwd, "node_modules"), { recursive: true });
    symlinkSync("nonexistent-legacy-lock", join(cwd, "bun.lockb"));
    const guard = await rejectsShadow(cwd, "bun.lockb");
    expect(guard.code === 1 && !existsSync(join(cwd, "node_modules")), "Bun legacy-path guard refuses a symlink", guard);
    record("action-bun-shadow-guard", argv, "Action lockfile guard", "Text lock and a legacy-lock symlink",
      "Guard refused. Install not invoked. Legacy precedence not tested");
  }

  if (available.has("pip")) {
    for (const [id, pins, gateCode] of [
      ["action-pip-transitive", [ACTION_PARENT], 0],
      ["action-pip-full-pins", [ACTION_PARENT, PACKAGES.evil], 1],
      ["action-pip-clean", [PACKAGES.clean], 0],
    ] as const) {
      const cwd = dir(id);
      const requirements = join(cwd, "requirements.txt");
      writeFileSync(requirements, pins.map((pkg) => `${pkg}==${VERSION}\n`).join(""));
      const { gate, text, queries } = await actionGate(cwd, "requirements.txt");
      expect(gate.code === gateCode && queries.join(",") === [...pins].sort().join(",") &&
        (!gateCode || text.includes("MAL-2026-e2e")), id, gate);
      const argv = ["pip", "install", "--target", "site", "-r", "requirements.txt"];
      if (gate.code === 0) {
        const r = await execute(argv, cwd);
        const installed = (pkg: string) => existsSync(join(cwd, "site", pkg.replaceAll("-", "_")));
        expect(r.code === 0 && installed(pins[0]) && installed(PACKAGES.evil) === (id === "action-pip-transitive"), id, r);
      } else if (existsSync(join(cwd, "site"))) {
        throw new Error("contract gate refusal unexpectedly produced an install tree");
      }
      record(id, argv, "Action scripts before pip",
        id === "action-pip-transitive" ? "Pinned direct requirement, unlisted transitive dependency" :
          id === "action-pip-full-pins" ? "Direct and transitive versions both pinned" : "Clean pin",
        id === "action-pip-transitive" ? "Scan passed, pip installed the unscanned blocked dependency" :
          gateCode ? "Scan refused. Install not invoked" : "Scan passed, pip installed the clean package");
    }
  }
}
