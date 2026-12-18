// The scripts behind action.yml, run the way the runner runs them: a shell
// with the GITHUB_* files in the environment. Most tests use a fake fastvuln
// (a shell script that logs its arguments and prints what a test asks for);
// the last group builds the real CLI and runs the scripts against it.
//
// The release is local, the way the install script is pointed at a mirror:
// FASTVULN_RELEASES=file://<dir>, with the layout of a GitHub release
// (download/<tag>/<archive> and checksums.txt). The gh test double checks
// the Action's provenance policy against a digest outside the mirror.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = join(import.meta.dir, "..", "..");
const action = join(root, "action");
const work = mkdtempSync(join(tmpdir(), "fastvuln-action-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

const FAKE = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$1" in
  version) echo "fastvuln 1.2.3" ;;
  scan|shims) printf '%s|%s|%s|%s\\n' "\${FASTVULN_HOOK-unset}" "\${FASTVULN_ALLOW_STALE-unset}" "\${FASTVULN_FATAL_SEVERITY-unset}" "\${FASTVULN_MAX_AGE-unset}" > "$FAKE_POLICY";;
esac
case "$1" in
  sync)
    if [ "\${2:-}" = --verify ]; then
      [ -z "\${FAKE_VERIFY_FAIL:-}" ] || exit 1
    else
      [ -z "\${FAKE_SYNC_FAIL:-}" ] || exit 1
      mkdir -p "$FASTVULN_CACHE_DIR"
      printf '{"outcome":"%s","source":"%s"}\\n' "\${FAKE_SYNC_OUTCOME:-installed}" "\${FAKE_SYNC_SOURCE-osv}"
    fi ;;
  scan)
    printf '%s\n' "\${FASTVULN_POLICY-unset}" > "$FAKE_LOG.exception-env"
    while [ "$#" -gt 1 ]; do
      if [ "$1" = --policy ]; then
        cat "$2" > "$FAKE_LOG.exceptions" || exit 2
        break
      fi
      shift
    done
    [ -z "\${FAKE_REPORT:-}" ] || cat "$FAKE_REPORT"; exit "\${FAKE_EXIT:-0}" ;;
  shims) mkdir -p "$4" ;;
esac
`;

interface Run {
  code: number;
  stdout: string;
  stderr: string;
  files: Record<string, string>;
}

let n = 0;
/** Run one script with the GITHUB_* files in a fresh directory. */
function run(script: string, env: Record<string, string> = {}, bin?: string): Run {
  const dir = join(work, `run${++n}`);
  mkdirSync(dir, { recursive: true });
  const files = {
    GITHUB_OUTPUT: join(dir, "output"),
    GITHUB_PATH: join(dir, "path"),
    GITHUB_ENV: join(dir, "env"),
    GITHUB_STEP_SUMMARY: join(dir, "summary"),
    FAKE_LOG: join(dir, "log"),
    FAKE_POLICY: join(dir, "policy"),
  };
  for (const f of Object.values(files)) writeFileSync(f, "");
  const p = Bun.spawnSync(["sh", join(action, script)], {
    cwd: dir,
    env: {
      PATH: `${bin ?? ""}:${process.env.PATH}`,
      HOME: dir,
      RUNNER_TEMP: dir,
      ...files,
      ...env,
    },
  });
  const read = (f: string) => readFileSync(f, "utf8");
  return {
    code: p.exitCode ?? -1,
    stdout: p.stdout.toString(),
    stderr: p.stderr.toString(),
    files: {
      output: read(files.GITHUB_OUTPUT),
      path: read(files.GITHUB_PATH),
      env: read(files.GITHUB_ENV),
      summary: read(files.GITHUB_STEP_SUMMARY),
      log: read(files.FAKE_LOG),
      policy: read(files.FAKE_POLICY),
      exceptions: existsSync(`${files.FAKE_LOG}.exceptions`) ? read(`${files.FAKE_LOG}.exceptions`) : "no policy flag",
      exceptionEnv: existsSync(`${files.FAKE_LOG}.exception-env`) ? read(`${files.FAKE_LOG}.exception-env`) : "",
      dir,
    },
  };
}

const outputs = (r: Run) => Object.fromEntries(r.files.output!.split("\n").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

function fakeBin(name: string): string {
  const dir = join(work, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "fastvuln"), FAKE);
  chmodSync(join(dir, "fastvuln"), 0o755);
  return dir;
}

const sh = (cmd: string, args: string[], cwd: string, timeout?: number) => {
  const p = Bun.spawnSync([cmd, ...args], { cwd, timeout });
  if (p.exitCode !== 0) {
    const why = p.exitedDueToTimeout ? `did not finish within ${timeout} ms` : `exit ${p.exitCode ?? p.signalCode}`;
    throw new Error(`${cmd} ${args.join(" ")}: ${why}\n${p.stdout.toString()}${p.stderr.toString()}`);
  }
};

/** A local release of v1.2.3 whose fastvuln is the given script. */
function release(name: string, binary: string | Uint8Array, opts: { replaced?: boolean } = {}): Record<string, string> {
  const os = process.platform === "darwin" ? "darwin" : "linux";
  const arch = process.arch === "arm64" ? "arm64" : "amd64";
  const asset = `fastvuln_1.2.3_${os}_${arch}.tar.gz`;
  const root = join(work, name);
  const stage = join(root, "stage");
  const dl = join(root, "download", "v1.2.3");
  mkdirSync(stage, { recursive: true });
  mkdirSync(dl, { recursive: true });
  writeFileSync(join(stage, "fastvuln"), binary);
  chmodSync(join(stage, "fastvuln"), 0o755);
  sh("tar", ["-czf", join(dl, asset), "fastvuln"], stage);
  const sum = createHash("sha256").update(readFileSync(join(dl, asset))).digest("hex");
  writeFileSync(join(dl, "checksums.txt"), `${sum}  ${asset}\n`);
  const attested = join(root, "attested.txt");
  writeFileSync(attested, `${opts.replaced ? "0".repeat(64) : sum}  ${asset}\n`);
  return { INPUT_RELEASE_ORIGIN: `file://${root}`, FAKE_ATTESTATIONS: attested };
}

function installRelease(releases: Record<string, string>, version = "v1.2.3"): Run {
  return run("install-cli.sh", { ...releases, VERSION: version, ACTION_PATH: root },
    join(import.meta.dir, "fixtures", "action"));
}

describe("resolve.sh", () => {
  const resolve = (env: Record<string, string>) => run("resolve.sh", env);

  test("the cache key includes the OCI origin without writing it raw", () => {
    const key = (origin: string) => outputs(resolve({ INPUT_VERSION: "1.2.3", FASTVULN_OCI_REPO: origin }))["cache-scope"];
    const first = key("registry.example/a:current");
    expect(first).toMatch(/^[0-9a-f]{64}$/);
    expect(first).not.toBe(key("registry.example/a:other"));
    expect(first).not.toBe(key(""));
  });

  test("cache scopes hash workflow names rather than embedding free text", () => {
    const scope = (workflow: string, version: string) => resolve({
      INPUT_VERSION: version, GITHUB_WORKFLOW: workflow,
    });
    const first = scope("my,workflow\nmarker", "1.2.3");
    expect(outputs(first)["cache-scope"]).toMatch(/^[0-9a-f]{64}$/);
    expect(first.files.output).not.toContain("marker");
    expect(outputs(first)["cache-scope"]).not.toBe(outputs(scope("other", "1.2.3"))["cache-scope"]);
    expect(outputs(first)["cache-scope"]).not.toBe(outputs(scope("my,workflow\nmarker", "1.2.4"))["cache-scope"]);
  });

  test("PR cache eligibility compares branch names case-sensitively", () => {
    const origin = (base: string) =>
      outputs(resolve({ INPUT_VERSION: "v1.2.3", GITHUB_BASE_REF: base, DEFAULT_BRANCH: "main" }))["cache-scope"];
    expect(origin("")).toMatch(/^[0-9a-f]{64}$/);
    expect(origin("main")).toMatch(/^[0-9a-f]{64}$/);
    expect(origin("Main")).toBeUndefined();
    expect(origin("development")).toBeUndefined();
  });

  test("an explicit release is required even for a tag-shaped ref", () => {
    const r = resolve({ ACTION_REF: "v1.2.3", INPUT_VERSION: "v1.2.3" });
    expect(r.code).toBe(0);
    expect(outputs(r).version).toBe("v1.2.3");
    expect(outputs(r).day).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  test("the version input wins over the ref, and gets its v", () => {
    expect(outputs(resolve({ ACTION_REF: "v1.2.3", INPUT_VERSION: "1.4.0" })).version).toBe("v1.4.0");
    expect(outputs(resolve({ ACTION_REF: "0123456789abcdef0123456789abcdef01234567", INPUT_VERSION: "v2.0.0-rc.1" })).version).toBe("v2.0.0-rc.1");
  });

  test("a commit, a branch or a floating tag is not a release: it asks for the version", () => {
    for (const ref of ["0123456789abcdef0123456789abcdef01234567", "main", "v1", "v1.2.3", ""]) {
      const r = resolve({ ACTION_REF: ref });
      expect(r.code, ref).toBe(1);
      expect(r.stdout, ref).toContain("set the version input");
      expect(r.files.output, ref).toBe("");
    }
  });

  test("rejects line breaks in all inputs before emitting any value", () => {
    for (const name of ["INPUT_VERSION", "INPUT_PATH", "INPUT_LOCKFILES", "INPUT_STRICT", "INPUT_MAX_AGE",
      "INPUT_FATAL_SEVERITY", "INPUT_SCAN", "INPUT_SHIMS", "INPUT_CACHE", "INPUT_RELEASE_ORIGIN"]) {
      for (const newline of ["\r", "\n"]) {
        const r = resolve({ INPUT_VERSION: "v1.2.3", [name]: `v1.2.3${newline}injected=true` });
        expect(r.code, name).toBe(1);
        expect(r.stdout, name).toContain("must not contain CR or LF");
        expect(r.stdout, name).not.toContain("injected");
        expect(r.files.output, name).toBe("");
      }
    }
  });

  test("all four booleans require the exact strings true or false", () => {
    for (const name of ["INPUT_SCAN", "INPUT_STRICT", "INPUT_SHIMS", "INPUT_CACHE"]) {
      for (const invalid of ["", "True", "FALSE", "yes", " true"]) {
        const r = resolve({ INPUT_VERSION: "v1.2.3", [name]: invalid });
        expect(r.code, name).toBe(1);
        expect(r.stdout, name).toContain("must be true or false");
        expect(r.files.output, name).toBe("");
      }
    }
  });

  test("setup-only writes a summary without scan outputs", () => {
    const r = resolve({ INPUT_VERSION: "v1.2.3", INPUT_SCAN: "false" });
    expect(r.code).toBe(0);
    expect(r.files.summary).toContain("No verdict was produced");
    expect(outputs(r).report).toBeUndefined();
    expect(outputs(r)["exit-code"]).toBeUndefined();
    expect(outputs(r)["cache-scope"]).toBeUndefined();
    expect(r.files.summary).toContain("database sync and shims are skipped");
    const shims = resolve({ INPUT_VERSION: "v1.2.3", INPUT_SCAN: "false", INPUT_SHIMS: "true" });
    expect(outputs(shims)["cache-scope"]).toMatch(/^[0-9a-f]{64}$/);
    expect(shims.files.summary).toContain("database sync and shims are enabled");
  });

  test("rejects releases older than the gate and shim protocol", () => {
    for (const mode of [{ INPUT_SCAN: "true", INPUT_SHIMS: "false" }, { INPUT_SCAN: "false", INPUT_SHIMS: "true" }]) {
      const r = resolve({ INPUT_VERSION: "v0.0.9", ...mode });
      expect(r.code).toBe(1);
      expect(r.stdout).toContain("requires fastvuln v0.1.1 or newer");
      expect(r.files.output).toBe("");
    }
    // v0.1.0's attestation names main, not its tag, so the install check refuses it.
    expect(resolve({ INPUT_VERSION: "v0.1.0" }).code).toBe(1);
    expect(resolve({ INPUT_VERSION: "v0.1.1" }).code).toBe(0);
    expect(resolve({ INPUT_VERSION: "v0.1.1-rc.1" }).code).toBe(1);
    expect(resolve({ INPUT_VERSION: "v0.1.2-snapshot+abcdef" }).code).toBe(0);
    expect(resolve({ INPUT_VERSION: "v1.0.0" }).code).toBe(0);
  });

  test("refuses a version that is not a release tag", () => {
    for (const v of ["latest", "v1.2", "v1.2.3; rm -rf /", "../v1.2.3", "v1.2.3/x"]) {
      expect(resolve({ INPUT_VERSION: v }).code, v).toBe(1);
    }
  });
});

describe("install-cli.sh", () => {
  test("installs the local release through install.sh and puts it on the PATH", () => {
    const releases = release("rel-ok", FAKE);
    const r = installRelease(releases);
    expect(r.code, r.stderr).toBe(0);
    const bin = join(r.files.dir!, "fastvuln", "bin");
    expect(r.files.path).toBe(`${bin}\n`);
    expect(existsSync(join(bin, "fastvuln"))).toBe(true);
    expect(r.stdout).toContain("installed fastvuln 1.2.3");
  });

  test("refuses a replaced archive even when the release checksum matches", () => {
    const releases = release("rel-bad", FAKE, { replaced: true });
    const r = installRelease(releases);
    expect(r.code).not.toBe(0);
    expect(r.stderr).toContain("provenance verification failed");
    expect(r.files.path).toBe("");
  });

  test("ignores ambient release overrides without making a network request", () => {
    const bin = fakeBin("fake-curl");
    writeFileSync(join(bin, "curl"), '#!/bin/sh\nprintf "%s\\n" "$*" >> "$FAKE_LOG"\nexit 1\n', { mode: 0o755 });
    const r = run("install-cli.sh", {
      ACTION_PATH: root, VERSION: "v1.2.3", FASTVULN_RELEASES: "https://ignored.example",
    }, bin);
    expect(r.code).not.toBe(0);
    expect(r.files.log).toContain("https://github.com/NSXBet/fastvuln/releases/download/v1.2.3/");
    expect(r.files.log).not.toContain("ignored.example");
  });

  test("fails when the release does not exist", () => {
    const releases = release("rel-other", FAKE);
    const r = installRelease(releases, "v9.9.9");
    expect(r.code).not.toBe(0);
    expect(r.files.path).toBe("");
  });
});

describe("prepare-db.sh", () => {
  const bin = fakeBin("fake-db");
  const env = (dir: string, more: Record<string, string> = {}) => ({ CACHE_DIR: join(dir, "db"), ...more });

  test("syncs from the origin, always asking, and shares the directory with later steps", () => {
    const r = run("prepare-db.sh", { CACHE_DIR: join(work, "db1") }, bin);
    expect(r.code, r.stderr).toBe(0);
    expect(r.files.log).toBe("sync --revalidate --json --trigger ci\n");
    expect(outputs(r).synced).toBe("true");
    expect(r.files.env).toBe(`FASTVULN_CACHE_DIR=${join(work, "db1")}\n`);
  });

  test("a restored cache must revalidate its pointer and manifest at the origin", () => {
    mkdirSync(join(work, "db"), { recursive: true });
    const r = run("prepare-db.sh", env(work, { RESTORED: "true" }), bin);
    expect(r.files.log).toBe("sync --verify\nsync --revalidate --json --trigger ci\n");
    expect(outputs(r).synced).toBe("true");
  });

  test("a non-exact cache hit is discarded", () => {
    const db = join(work, "db-prefix");
    mkdirSync(db, { recursive: true });
    writeFileSync(join(db, "unmatched"), "x");
    const r = run("prepare-db.sh", { CACHE_DIR: db, RESTORED: "false" }, bin);
    expect(r.code).toBe(0);
    expect(existsSync(join(db, "unmatched"))).toBe(false);
  });

  test("a cold-cache sync cannot cache a non-OSV database", () => {
    const db = join(work, "db-non-osv");
    const r = run("prepare-db.sh", { CACHE_DIR: db, FAKE_SYNC_SOURCE: "aikido" }, bin);
    expect(r.code).toBe(2);
    expect(outputs(r).synced).toBe("false");
    expect(r.files.env).toBe("");
    expect(existsSync(db)).toBe(false);
  });

  test("a restored cache containing a symlink is discarded", () => {
    const db = join(work, "db-symlink");
    mkdirSync(db, { recursive: true });
    symlinkSync(work, join(db, "linked"));
    const r = run("prepare-db.sh", { CACHE_DIR: db, RESTORED: "true" }, bin);
    expect(r.code).toBe(2);
    expect(r.stdout).toContain("non-regular or unreadable entries");
    expect(existsSync(db)).toBe(false);
    expect(outputs(r).synced).toBe("false");
  });

  test("failed or inconclusive restores are removed and give no verdict", () => {
    for (const failure of [
      { FAKE_SYNC_FAIL: "1" }, { FAKE_VERIFY_FAIL: "1" },
      { FAKE_SYNC_OUTCOME: "skipped" }, { FAKE_SYNC_OUTCOME: "unexpected" },
    ] as Record<string, string>[]) {
      const db = mkdtempSync(join(work, "failed-db-"));
      writeFileSync(join(db, "cached"), "x");
      const r = run("prepare-db.sh", { CACHE_DIR: db, RESTORED: "true", ...failure }, bin);
      expect(r.code).toBe(2);
      expect(outputs(r).synced).toBe("false");
      expect(r.stdout).toContain("no verdict was produced");
      expect(r.files.env).toBe("");
      expect(existsSync(db)).toBe(false);
    }
  });

});

const FINDINGS = {
  schema_version: 1,
  database: { status: "fresh", source: "osv", age_seconds: 111, max_age_seconds: 7200 },
  results: [
    {
      ecosystem: "npm",
      name: "flatmap-stream",
      version: "0.1.1",
      verdict: "vulnerable",
      findings: [
        { ids: ["MAL-2025-20690"], kind: "malware", severity: "unknown" },
        { ids: ["GHSA-mh6f-8j2x-4483", "CVE-2018-0001"], kind: "vuln", severity: "critical" },
      ],
    },
    { ecosystem: "npm", name: "lodash", version: "4.17.20", verdict: "vulnerable", findings: [{ ids: ["GHSA-35jh-r3h4-6jhm"], kind: "vuln", severity: "high" }] },
    { ecosystem: "PyPI", name: "requests", version: "2.0.0", verdict: "not_vulnerable" },
  ],
  skipped: [{ source: "py/requirements.txt", entry: "flask>=2.0", reason: "not_pinned" }],
  summary: { queries: 3, vulnerable: 2, malware: 1, unknown: 0 },
  strict: true,
};

describe("gate.sh", () => {
  const bin = fakeBin("fake-gate");
  const args = (r: Run) => r.files.log!.replace(/--policy [^\n]*?\/fastvuln-policy\.[a-zA-Z0-9]+/, "--policy <file>");
  const reportFile = (name: string, body: unknown) => {
    const f = join(work, name);
    writeFileSync(f, typeof body === "string" ? body : JSON.stringify(body));
    return f;
  };

  test("a clean scan passes, with the report and the counts as outputs", () => {
    const clean = { ...FINDINGS, results: [], skipped: undefined, summary: { queries: 5, vulnerable: 0, malware: 0, unknown: 0 } };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("clean.json", clean) }, bin);
    expect(r.code, r.stderr).toBe(0);
    expect(args(r)).toBe("scan --json --schema-version 2 --trigger ci --no-project-policy --strict --policy <file> .\n");
    const o = outputs(r);
    expect(o["exit-code"]).toBe("0");
    expect(o.packages).toBe("5");
    expect(o.vulnerable).toBe("0");
    expect(readFileSync(o.report!, "utf8")).toContain('"queries":5');
    expect(r.files.summary).toContain("## fastvuln: clean");
    expect(r.files.summary).not.toContain("| Severity |");
    expect(r.files.summary).not.toContain("A malware report: do not");
  });

  test("the inputs become flags: path, strict off, max-age", () => {
    const clean = { ...FINDINGS, results: [], summary: { queries: 0, vulnerable: 0, malware: 0, unknown: 0 } };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("c2.json", clean), INPUT_PATH: "services/api", INPUT_STRICT: "false", INPUT_MAX_AGE: "1h" }, bin);
    expect(args(r)).toBe("scan --json --schema-version 2 --trigger ci --no-project-policy --max-age 1h --policy <file> services/api\n");
  });

  test("the scan does not inherit a bypass or different policy", () => {
    const r = run("gate.sh", {
      FASTVULN_HOOK: "0", FASTVULN_ALLOW_STALE: "1",
      FASTVULN_FATAL_SEVERITY: "none", FASTVULN_MAX_AGE: "99h", INPUT_MAX_AGE: "1h",
    }, bin);
    expect(r.code).toBe(0);
    expect(r.files.policy).toBe("unset|unset|high|1h\n");
  });

  test("the default gate applies no exceptions even when an environment policy is set", () => {
    for (const value of ["", "/explicit-but-untrusted.toml"]) {
      const r = run("gate.sh", { FASTVULN_POLICY: value }, bin);
      expect(r.code, r.stderr).toBe(0);
      expect(r.files.exceptionEnv).toBe("unset\n");
      expect(r.files.exceptions).toBe("");
      expect(args(r)).toContain("--no-project-policy");
    }
  });

  test("reads only the regular policy blob from the fetched base commit", () => {
    const repo = mkdtempSync(join(work, "base-"));
    sh("git", ["init", "-q", "--bare"], repo);
    const git = (args: string[], stdin?: string) => {
      const p = Bun.spawnSync(["git", ...args], { cwd: repo, stdin: stdin === undefined ? undefined : Buffer.from(stdin) });
      if (p.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${p.stderr.toString()}`);
      return p.stdout.toString().trim();
    };
    const readme = git(["hash-object", "-w", "--stdin"], "test\n");
    let tip = "";
    const commit = (subject: string, policy?: string, mode = "100644") => {
      let entries = `100644 blob ${readme}\tREADME\n`;
      if (policy !== undefined) {
        const blob = git(["hash-object", "-w", "--stdin"], policy);
        entries += `${mode} blob ${blob}\t.fastvuln.toml\n`;
      }
      const tree = git(["mktree"], entries);
      tip = git(["-c", "user.name=Test", "-c", "user.email=test@example.com", "commit-tree",
        tree, ...(tip ? ["-p", tip] : []), "-m", subject]);
      git(["update-ref", "HEAD", tip]);
      return tip;
    };
    const missing = commit("no policy");
    const linked = commit("linked policy", "README", "120000");
    const trusted = "# reviewed on the base\n";
    const base = commit("base policy", trusted);
    const changed = "# changed in checkout\n";
    const head = commit("checkout policy", changed);
    const shallow = join(work, "shallow-policy");
    sh("git", ["clone", "-q", "--no-checkout", "--depth=1", `file://${repo}`, shallow], work);
    writeFileSync(join(shallow, ".fastvuln.toml"), changed);
    expect(Bun.spawnSync(["git", "cat-file", "-e", base], { cwd: shallow, stderr: "ignore" }).exitCode).not.toBe(0);
    const event = join(repo, "event.json");
    const eventWith = (sha: string, ref = "main") => writeFileSync(event, JSON.stringify({
      repository: { default_branch: "main" }, pull_request: { base: { sha, ref }, head: { sha: head } }, before: sha, after: head,
    }));
    const env = { GITHUB_WORKSPACE: shallow, GITHUB_EVENT_PATH: event, INPUT_EXCEPTIONS: "base", GITHUB_EVENT_NAME: "pull_request" };
    eventWith(base);
    const pushEnv = { ...env, GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main" };
    const pushed = run("gate.sh", pushEnv, bin);
    const pushShims = run("shims.sh", pushEnv, bin);
    const r = run("gate.sh", { ...env, INPUT_POLICY_BASE_SHA: head }, bin);
    expect(r.code, r.stderr).toBe(0);
    expect(r.files.exceptions).toBe(trusted);
    expect(r.stderr).toContain(base);
    const shim = run("shims.sh", env, bin);
    expect(shim.code, shim.stderr).toBe(0);
    expect(readFileSync(join(shim.files.path!.trim(), ".fastvuln-policy.toml"), "utf8")).toBe(trusted);
    for (const override of [{ GITHUB_EVENT_NAME: "pull_request_target", GITHUB_REF: "" }, { GITHUB_EVENT_NAME: "schedule", GITHUB_REF: "" },
      { GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/Main" }]) {
      const skipped = run("gate.sh", { ...env, ...override }, bin);
      expect(skipped.code).toBe(0);
      expect(skipped.files.exceptions).toBe("");
      expect(skipped.files.summary).toContain("No exceptions applied");
    }
    expect(pushed.code, pushed.stderr).toBe(0);
    expect(pushed.files.exceptions).toBe(trusted);
    expect(pushed.files.summary).toContain(base);
    expect(pushShims.code, pushShims.stderr).toBe(0);
    expect(readFileSync(join(pushShims.files.path!.trim(), ".fastvuln-policy.toml"), "utf8")).toBe(trusted);
    eventWith(head, "feature");
    expect(run("gate.sh", env, bin).files.exceptions).toBe("");
    const oversized = commit("oversized policy", "#".repeat(65537));
    for (const sha of ["HEAD", "0".repeat(40), missing, linked, oversized]) {
      eventWith(sha);
      const rejected = run("gate.sh", { ...env, GITHUB_WORKSPACE: repo, GIT_TRACE: sha === oversized ? "1" : "0" }, bin);
      expect(rejected.code, sha).toBe(2);
      expect(outputs(rejected)["exit-code"]).toBe("2");
      expect(rejected.files.log).toBe("");
      if (sha === oversized) {
        expect(rejected.stderr).toContain("cat-file -s");
        expect(rejected.stderr).toContain("65536 bytes");
        expect(rejected.stderr).not.toContain("cat-file blob");
      }
    }
  }, 30_000); // several git subprocesses: slow under a parallel CI run

  for (const [label, before] of [["missing", undefined], ["all zeros", "0".repeat(40)]] as const) {
    test(`a default-branch push applies no exceptions when before is ${label}`, () => {
      const event = join(work, `push-${label}.json`);
      writeFileSync(event, JSON.stringify({
        repository: { default_branch: "main" }, before, after: "a".repeat(40),
      }));
      const env = { INPUT_EXCEPTIONS: "base", GITHUB_EVENT_PATH: event, GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main" };
      const expected = "No exceptions applied (push has no pre-push revision).";
      const r = run("gate.sh", env, bin);
      expect(r.code, r.stderr).toBe(0);
      expect(r.files.exceptions).toBe("");
      expect(r.files.summary).toContain(expected);
      const shim = run("shims.sh", { ...env, INPUT_SCAN: "false" }, bin);
      expect(shim.code, shim.stderr).toBe(0);
      expect(readFileSync(join(shim.files.path!.trim(), ".fastvuln-policy.toml"), "utf8")).toBe("");
      expect(shim.files.summary).toContain(expected);
    });
  }

  test("lists every applied suppression in the job summary without Markdown injection", () => {
    const report = {
      ...FINDINGS, schema_version: 2, summary: { ...FINDINGS.summary, suppressed: 2 },
      suppressed: ["GHSA-1", "GHSA-2"].map((id) => ({
        query: { ecosystem: "npm", name: "example", version: "1.0.0" },
        finding: { ids: [id], kind: "vuln", severity: "high" },
        exception: { id, ecosystem: "npm", package: "example", version: "1.0.0", expires: "2027-01-15",
          reason: "Reviewed | scope\n<script> ![example](https://example.com)", source: "/tmp/policy.toml" },
      })),
    };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("suppressed.json", report), FAKE_EXIT: "1" }, bin);
    expect(r.code, r.stderr).toBe(1);
    expect(r.files.summary).toContain("Applied exceptions (2)");
    for (const value of ["GHSA-1", "GHSA-2", "npm/example@1.0.0", "2027-01-15", "/tmp/policy.toml", "Reviewed &#124; scope\\n&lt;script&gt;"]) {
      expect(r.files.summary).toContain(value);
    }
    expect(r.files.summary).not.toContain("<script>");
    expect(r.files.summary).not.toContain("![example]");
  });

  test("an invalid strict value does not call the CLI", () => {
    const r = run("gate.sh", { INPUT_STRICT: "False" }, bin);
    expect(r.code).toBe(1);
    expect(r.files.log).toBe("");
  });

  test("passes each exact lockfile without scanning the path fallback", () => {
    const r = run("gate.sh", { INPUT_LOCKFILES: "web app/package-lock.json,--other/bun.lock", INPUT_PATH: "ignored" }, bin);
    expect(r.code).toBe(0);
    expect(args(r)).toBe("scan --json --schema-version 2 --trigger ci --no-project-policy --strict --policy <file> --lockfile web app/package-lock.json --lockfile --other/bun.lock\n");
  });

  test("an empty entry in a lockfile list fails without scanning", () => {
    const r = run("gate.sh", { INPUT_LOCKFILES: "package-lock.json," }, bin);
    expect(r.code).toBe(2);
    expect(r.files.log).toBe("");
  });

  test("a path that looks like a flag is not one", () => {
    const r = run("gate.sh", { FAKE_REPORT: reportFile("c3.json", FINDINGS), FAKE_EXIT: "1", INPUT_PATH: "--version" }, bin);
    expect(args(r)).toContain("--strict --policy <file> ./--version\n");
  });

  test("a finding fails the step with the exit code, and the summary lists it", () => {
    const r = run("gate.sh", { FAKE_REPORT: reportFile("f.json", FINDINGS), FAKE_EXIT: "1" }, bin);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("::error");
    const o = outputs(r);
    expect(o["exit-code"]).toBe("1");
    expect(o.vulnerable).toBe("2");
    expect(o.malware).toBe("1");
    const s = r.files.summary!;
    expect(s).toContain("## fastvuln: refused");
    expect(s).toContain("Findings by severity: 1 critical, 1 high, 1 unknown");
    // Malware first, then by severity.
    const rows = s.split("\n").filter((l) => l.startsWith("| ") && !l.startsWith("| Severity"));
    expect(rows[0]).toBe("| unknown | malware | `npm/flatmap-stream@0.1.1` | `MAL-2025-20690` |");
    expect(rows[1]).toContain("| critical | vuln | `npm/flatmap-stream@0.1.1` | `GHSA-mh6f-8j2x-4483`, `CVE-2018-0001` |");
    expect(rows[2]).toContain("| high | vuln | `npm/lodash@4.17.20` |");
    expect(s).toContain("py/requirements.txt` `flask>=2.0`: not_pinned");
    expect(s).toContain("A malware report: do not treat this as a routine upgrade");
    expect(s).toContain("fastvuln stats --events --since 168h");
    expect(s).toContain("publication date does not rule out exposure");
    expect(s).not.toContain("benign case");
  });

  test("a v1 feed-only finding blocks with no OSV link", () => {
    const report = {
      schema_version: 1, database: { status: "fresh" },
      results: [{ ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable",
        findings: [{ ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown" }] }],
      summary: { queries: 1, vulnerable: 1, malware: 1, unknown: 0 },
    };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("feed.json", report), FAKE_EXIT: "1" }, bin);
    expect(r.code).toBe(1);
    expect(outputs(r).malware).toBe("1");
    expect(r.files.summary).toContain("AIKIDO-MALWARE");
    expect(r.files.summary).not.toContain("osv.dev");
  });

  test("no malware in the report: no malware advice", () => {
    const vuln = { ...FINDINGS, results: [FINDINGS.results[1]], summary: { queries: 1, vulnerable: 1, malware: 0, unknown: 0 } };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("v.json", vuln), FAKE_EXIT: "1" }, bin);
    expect(r.code).toBe(1);
    expect(r.files.summary).not.toContain("A malware report: do not");
  });

  test("no answer: exit 2, and a sync error reaches the summary", () => {
    const stale = { ...FINDINGS, results: [], skipped: undefined, database: { status: "stale", last_error: "prior failure" }, sync: { error: "dial tcp: refused", duration_ms: 5 }, summary: { queries: 1, vulnerable: 0, malware: 0, unknown: 1 } };
    const r = run("gate.sh", { FAKE_REPORT: reportFile("s.json", stale), FAKE_EXIT: "2" }, bin);
    expect(r.code).toBe(2);
    expect(outputs(r)["exit-code"]).toBe("2");
    expect(r.files.summary).toContain("Database: stale");
    expect(r.files.summary).toContain("dial tcp: refused");
    expect(r.files.summary).not.toContain("prior failure");
  });

  test("the summary falls back to the database's last error", () => {
    const r = run("gate.sh", {
      FAKE_REPORT: reportFile("last-error.json", { ...FINDINGS, database: { status: "stale", last_error: "origin unavailable" } }),
      FAKE_EXIT: "2",
    }, bin);
    expect(r.files.summary).toContain("origin unavailable");
  });

  test("no report at all still sets the exit code and keeps the exit status", () => {
    const r = run("gate.sh", { FAKE_EXIT: "2" }, bin);
    expect(r.code).toBe(2);
    const o = outputs(r);
    expect(o["exit-code"]).toBe("2");
    expect(o.vulnerable).toBeUndefined();
    expect(r.files.summary).toContain("No report was written");
  });
});

describe("shims.sh", () => {
  const bin = fakeBin("fake-shims");

  test("installs the shims and puts them first on the PATH of the next steps", () => {
    const r = run("shims.sh", {
      INPUT_FATAL_SEVERITY: "medium", INPUT_MAX_AGE: "1h",
      FASTVULN_HOOK: "0", FASTVULN_ALLOW_STALE: "1", FASTVULN_FATAL_SEVERITY: "none",
    }, bin);
    expect(r.code, r.stderr).toBe(0);
    const dir = join(r.files.dir!, "fastvuln-shims");
    expect(r.files.log).toBe(`shims install --dir ${dir}\n`);
    expect(r.files.path).toBe(`${dir}\n`);
    expect(readFileSync(join(dir, ".fastvuln-policy.toml"), "utf8")).toBe("");
    expect(r.files.policy).toBe("unset|unset|medium|1h\n");
    expect(r.files.env).toBe("FASTVULN_HOOK=\nFASTVULN_ALLOW_STALE=\nFASTVULN_FATAL_SEVERITY=medium\nFASTVULN_MAX_AGE=1h\nFASTVULN_STRICT=1\n");
  });

  test("strict follows the input and clears inherited strictness when off", () => {
    for (const [strict, inherited, expected] of [["true", "0", "1"], ["false", "1", ""]] as const) {
      const r = run("shims.sh", { INPUT_STRICT: strict, FASTVULN_STRICT: inherited }, bin);
      expect(r.code, r.stderr).toBe(0);
      expect(r.files.env).toContain(`FASTVULN_STRICT=${expected}\n`);
    }
  });

  test("leaves the policy at its default when no severity is given", () => {
    const r = run("shims.sh", { FASTVULN_FATAL_SEVERITY: "none", FASTVULN_MAX_AGE: "99h" }, bin);
    expect(r.files.policy).toBe("unset|unset|high|\n");
    expect(r.files.env).toContain("FASTVULN_FATAL_SEVERITY=high\nFASTVULN_MAX_AGE=\n");
  });

  test("refuses a severity the hooks would not understand", () => {
    const r = run("shims.sh", { INPUT_FATAL_SEVERITY: "hgih" }, bin);
    expect(r.code).toBe(1);
    expect(r.files.log).toBe("");
    expect(r.files.path).toBe("");
  });
});

describe("CI guide", () => {
  const guide = readFileSync(join(root, "apps", "docs-web", "content", "ci.md"), "utf8");

  test("documents the cache token without granting repository write access", () => {
    expect(guide).toContain("permissions:\n  contents: read");
    expect(guide).not.toMatch(/^  actions: write$/m);
    expect(guide).toContain("separate Actions runtime token");
    expect(guide).toContain("does not grant `contents: write`");
  });

  test("tells readers where the PATH shims are bypassed", () => {
    const shims = guide.split("### The shims")[1]?.split("### Inputs")[0];
    expect(shims).toContain("python -m pip");
    expect(shims).toContain("absolute paths");
    expect(shims).toContain("after the action");
    expect(shims).toContain("restrict source builds");
    expect(shims).toContain("not a sandbox for untrusted Python installs");
  });

  test("the portable example verifies a complete installer before running it", () => {
    const code = guide.split("## Other CI systems")[1]?.match(/```sh\n([\s\S]*?)```/)?.[1] ?? "";
    expect(code).not.toBe("");
    const commit = "a".repeat(40);
    const url = `https://raw.githubusercontent.com/NSXBet/fastvuln/${commit}/install.sh`;
    const installer = 'printf "installer\\n" >> "$FAKE_LOG"\n';
    const hash = createHash("sha256").update(installer).digest("hex");
    for (const scenario of ["partial", "bad digest", "valid"]) {
      const dir = mkdtempSync(join(work, "portable-"));
      const fake = (name: string, body: string) =>
        writeFileSync(join(dir, name), `#!/bin/sh\nset -eu\n${body}\n`, { mode: 0o755 });
      fake("curl", `
out=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    https://*) url=$1 ;;
  esac
  shift
done
if [ -z "$out" ]; then
  printf '%s' "$STUB_INSTALLER"
else
  [ "$url" = "$STUB_URL" ]
  printf '%s' "$STUB_INSTALLER" > "$out"
fi
[ "$STUB_DOWNLOAD" != partial ]`);
      fake("fastvuln", 'printf "%s\\n" "$1" >> "$FAKE_LOG"');
      fake("bun", 'printf "bun\\n" >> "$FAKE_LOG"');
      const log = join(dir, "log");
      writeFileSync(log, "");
      const result = Bun.spawnSync(["sh", "-c", code], {
        cwd: dir,
        env: {
          PATH: `${dir}:${process.env.PATH}`,
          HOME: dir,
          TMPDIR: dir,
          FAKE_LOG: log,
          STUB_INSTALLER: installer,
          STUB_URL: url,
          STUB_DOWNLOAD: scenario,
          FASTVULN_INSTALLER_COMMIT: commit,
          FASTVULN_INSTALLER_SHA256: scenario === "bad digest" ? "0".repeat(64) : hash,
        },
      });
      if (scenario === "valid") {
        expect(result.exitCode, result.stderr.toString()).toBe(0);
        expect(readFileSync(log, "utf8")).toBe("installer\nsync\nscan\nbun\n");
      } else {
        expect(result.exitCode, scenario).not.toBe(0);
        expect(readFileSync(log, "utf8"), scenario).toBe("");
      }
    }
  });

  test("bases malware containment on exposure, not publication", () => {
    const triage = guide.split("## When CI catches")[1];
    expect(triage).toContain("publication date does not rule out exposure");
    expect(triage).toContain("after the package entered the lockfile");
    expect(triage).toContain("fastvuln stats --events --since 168h");
    expect(triage).toContain("For vulnerability advisories only");
    expect(triage).not.toContain("benign case");
  });
});

describe("action.yml", () => {
  const text = readFileSync(join(root, "action.yml"), "utf8");

  test("cache restore uses an origin-specific key and excludes other PR bases", () => {
    expect(text).not.toContain("restore-keys:");
    expect(text).not.toContain("${{ github.workflow }}");
    expect(text).toContain("if: inputs.scan == 'true' || inputs.shims == 'true'");
    expect(text).toContain("DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}");
    expect(text).toContain("if: steps.resolve.outputs.cache-scope != ''");
    expect(text).toMatch(/key: fastvuln-db-v3-.*steps\.resolve\.outputs\.cache-scope/);
    expect(text).toContain("RESTORED: ${{ steps.cache.outputs.cache-hit }}");
    expect([...text.matchAll(/^        path: (.*fastvuln-db.*)$/gm)].map((m) => m[1])).toEqual(
      Array(2).fill("${{ runner.temp }}/fastvuln-db/osv"),
    );
  });

  test("Windows gets a native preflight before any POSIX script", () => {
    expect(text.indexOf("if: runner.os == 'Windows'")).toBeGreaterThan(0);
    expect(text.indexOf("shell: cmd")).toBeGreaterThan(0);
    expect(text.indexOf("shell: cmd")).toBeLessThan(text.indexOf("shell: sh"));
    expect(text).toContain("Windows runners are not supported");
    expect(text).toContain("exit /b 1");
  });

  test("every output reads a step that exists", () => {
    const ids = new Set([...text.matchAll(/^\s+- id: (\S+)/gm)].map((m) => m[1]));
    for (const m of text.matchAll(/\$\{\{ steps\.([\w-]+)\.outputs\./g)) expect(ids.has(m[1]), m[1]).toBe(true);
  });

  test("no input is interpolated into a script: they go through the environment", () => {
    for (const m of text.matchAll(/^\s+run: (.*)$/gm)) expect(m[1], m[0]).not.toContain("${{");
  });

  test("every input a script reads is passed to it", () => {
    for (const name of ["INPUT_VERSION", "INPUT_PATH", "INPUT_LOCKFILES", "INPUT_STRICT", "INPUT_MAX_AGE", "INPUT_EXCEPTIONS", "INPUT_FATAL_SEVERITY", "INPUT_SCAN", "INPUT_SHIMS", "INPUT_CACHE", "INPUT_RELEASE_ORIGIN"]) {
      expect(text, name).toContain(`${name}: \${{`);
    }
  });

  test("passes the strict input to shims", () => {
    const shims = text.split("- id: shims")[1]?.split("- id: gate")[0];
    expect(shims).toContain("INPUT_STRICT: ${{ inputs.strict }}");
  });
});

// The real CLI, built from this checkout: the report shape the summary reads,
// the shims it installs and the sync that cannot reach its origin. Needs Go;
// no network (the origin is an address nothing listens on).
const hasGo = Bun.spawnSync(["go", "version"]).exitCode === 0;
const REAL_CLI_BUILD_MS = 600_000;
describe.skipIf(!hasGo)("with the real CLI", () => {
  let releases: Record<string, string>;
  let binDir = "";
  beforeAll(() => {
    const out = join(work, "real-cli");
    mkdirSync(out, { recursive: true });
    // A cold Go build cache on a hosted runner, sharing the machine with
    // the other packages' tests, can take minutes. The build gets its own
    // limit, below the hook's, so a slow build fails with its own message.
    sh("go", ["build", "-tags", "fastvuln_e2e", "-o", join(out, "fastvuln"), "./cmd/fastvuln"], join(root, "apps", "cli"), REAL_CLI_BUILD_MS);
    releases = release("rel-real", readFileSync(join(out, "fastvuln")));
  }, REAL_CLI_BUILD_MS + 30_000);

  test("install, sync, scan and shims, in the order of the action", () => {
    const install = installRelease(releases);
    expect(install.code, install.stderr).toBe(0);
    binDir = install.files.path!.trim();
    const env = { FASTVULN_CACHE_DIR: join(work, "real-db"), FASTVULN_OCI_REPO: "127.0.0.1:1/none", FASTVULN_NO_EVENTS: "1" };

    const sync = run("prepare-db.sh", { CACHE_DIR: env.FASTVULN_CACHE_DIR, FASTVULN_OCI_REPO: env.FASTVULN_OCI_REPO, FASTVULN_SOURCES: "osv" }, binDir);
    expect(sync.code, sync.stderr).toBe(2);
    expect(outputs(sync).synced).toBe("false");

    // A lockfile and no database: exit 2, and a report the summary can read.
    const repo = join(work, "repo");
    mkdirSync(repo, { recursive: true });
    writeFileSync(join(repo, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/left-pad": { version: "1.3.0" } } }));
    const gate = run("gate.sh", { ...env, INPUT_PATH: repo }, binDir);
    expect(gate.code, gate.stderr).toBe(2);
    expect(outputs(gate)["exit-code"]).toBe("2");
    expect(outputs(gate).packages).toBe("1");
    expect(outputs(gate).unknown).toBe("1");
    const report = JSON.parse(readFileSync(outputs(gate).report!, "utf8"));
    expect(report.schema_version).toBe(2);
    expect(report.database.status).toBe("missing");
    expect(gate.files.summary).toContain("## fastvuln: no answer");

    const shims = run("shims.sh", { HOME: join(work, "home"), XDG_CONFIG_HOME: join(work, "home", "config") }, binDir);
    expect(shims.code, shims.stderr).toBe(0);
    const dir = shims.files.path!.trim();
    for (const name of ["npm", "pip", "uv"]) expect(existsSync(join(dir, name)), name).toBe(true);
  }, 60_000);

  test("an action shim refuses to run when its policy sidecar is removed", () => {
    const install = installRelease(releases);
    expect(install.code, install.stderr).toBe(0);
    const shims = run("shims.sh", {}, install.files.path!.trim());
    expect(shims.code, shims.stderr).toBe(0);
    const dir = shims.files.path!.trim();
    const fakeTools = mkdtempSync(join(work, "fake-tools-"));
    writeFileSync(join(fakeTools, "npm"), "#!/bin/sh\nprintf 'npm ran\\n'\n", { mode: 0o755 });
    const invoke = (shim: string, logDir?: string) => Bun.spawnSync([shim, "--version"], {
      cwd: shims.files.dir,
      env: { PATH: `${dir}:${fakeTools}`, HOME: shims.files.dir, FASTVULN_LOG_DIR: logDir },
    });
    const installed = invoke(join(dir, "npm"));
    expect(installed.exitCode, installed.stderr.toString()).toBe(0);
    expect(installed.stdout.toString()).toBe("npm ran\n");
    rmSync(join(dir, ".fastvuln-policy.toml"));
    for (const shim of [join(dir, "npm"), "npm"]) {
      const logDir = mkdtempSync(join(work, "shim-metrics-"));
      const missing = invoke(shim, logDir);
      expect(missing.exitCode, missing.stderr.toString()).toBe(2);
      expect(missing.stderr.toString()).toContain("required sidecar is missing");
      expect(missing.stdout.toString()).toBe("");
      const files = [...new Bun.Glob("events-*.jsonl").scanSync({ cwd: logDir, absolute: true })];
      expect(files).toHaveLength(1);
      const log = readFileSync(files[0]!, "utf8").trim();
      expect(JSON.parse(log)).toMatchObject({ kind: "check", trigger: "install:npm", error_code: "disk", exit: 2 });
      expect(log).not.toContain(dir);
      expect(log).not.toContain("required sidecar is missing");
    }
  }, 60_000);
});
