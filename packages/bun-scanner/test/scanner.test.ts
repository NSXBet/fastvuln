import { describe, expect, test } from "bun:test";
import { DatabaseMissingError, type Report, type Runner } from "fastvuln-client";
import { isRegistryVersion, optionsFromEnv, scan } from "../src/scanner.ts";
import { scanner } from "../src/index.ts";

const pkg = (name: string, version: string, tarball = `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`): Bun.Security.Package => ({
  name,
  version,
  tarball,
  requestedRange: `^${version}`,
});

function report(overrides: Partial<Report> = {}): Report {
  return {
    schema_version: 1,
    database: { status: "fresh", verified_at: "2026-12-01T11:00:00Z", age_seconds: 3600, max_age_seconds: 172800 },
    results: [
      {
        ecosystem: "npm",
        name: "evil",
        version: "1.0.0",
        verdict: "vulnerable",
        findings: [{ ids: ["MAL-2026-1", "GHSA-evil"], kind: "malware", severity: "critical" }],
      },
      {
        ecosystem: "npm",
        name: "lodash",
        version: "4.17.20",
        verdict: "vulnerable",
        findings: [
          { ids: ["GHSA-35jh"], kind: "vuln", severity: "high", aliases: ["CVE-2021-23337"] },
          { ids: ["GHSA-low"], kind: "vuln", severity: "low" },
        ],
      },
      { ecosystem: "npm", name: "left-pad", version: "1.3.0", verdict: "not_vulnerable" },
    ],
    summary: { queries: 3, vulnerable: 2, malware: 1, unknown: 0 },
    ...overrides,
  };
}

/** A runner that records its call and answers with a fixed report. */
function fake(answer: Report | string, code = 1) {
  const calls: { args: string[]; stdin: unknown }[] = [];
  const runner: Runner = async (args, stdin) => {
    calls.push({ args, stdin: JSON.parse(stdin ?? "null") });
    return { code, stdout: typeof answer === "string" ? answer : JSON.stringify(answer), stderr: "boom" };
  };
  return { runner, calls };
}

const packages = [pkg("evil", "1.0.0"), pkg("lodash", "4.17.20"), pkg("left-pad", "1.3.0")];

describe("scan", () => {
  test("opts into v2 and only links an OSV finding", async () => {
    const answer = report({
      schema_version: 2,
      sources: [
        { name: "osv", status: "fresh", answered: true, coverage_reduced: false },
        { name: "aikido", status: "fresh", answered: true, coverage_reduced: false },
      ],
      results: [{
        ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable",
        findings: [
          { ids: ["LOCAL-ID"], source: "aikido", kind: "malware", severity: "unknown" },
          { ids: ["GHSA-fixture"], source: "osv", kind: "vuln", severity: "high" },
        ],
      }],
      summary: { queries: 1, vulnerable: 1, malware: 1, unknown: 0 },
    });
    const { runner, calls } = fake(answer);
    const opts = optionsFromEnv({ FASTVULN_SCHEMA_VERSION: "2" });
    const advisories = await scan([pkg("fixture", "1.0.0")], { ...opts, runner });
    expect(calls[0]?.args).toContain("--schema-version");
    expect(advisories.map((a) => a.url)).toEqual([null, "https://osv.dev/vulnerability/GHSA-fixture"]);
  });

  test("only affirmative no-project settings disable project policy", async () => {
    for (const value of ["1", "true", "yes", "0", "false", "no", "", undefined]) {
      const { runner, calls } = fake(report());
      await scan(packages, { ...optionsFromEnv({ FASTVULN_NO_PROJECT_POLICY: value }), runner });
      expect(calls[0]?.args.includes("--no-project-policy")).toBe(["1", "true", "yes"].includes(value ?? ""));
      expect(calls[0]?.args).not.toContain("--policy");
    }
  });
  test("reports an unevaluable range and refuses it in strict mode", async () => {
    const unknown = report({
      results: [{ ecosystem: "npm", name: "lodash", version: "4.17.20", verdict: "unknown", reason: "unevaluable_range" }],
      summary: { queries: 1, vulnerable: 0, malware: 0, unknown: 1 },
    });
    const warnings: string[] = [];
    expect(await scan(packages, { runner: fake(unknown, 0).runner, warn: (m) => warnings.push(m) })).toEqual([]);
    expect(warnings[0]).toContain("unevaluable_range");
    const { runner, calls } = fake({ ...unknown, strict: true }, 2);
    await expect(scan(packages, { ...optionsFromEnv({ FASTVULN_STRICT: "1" }), runner })).rejects.toThrow("unevaluable_range");
    expect(calls[0]?.args).toContain("--strict");
  });
  test("warns about accepted findings without returning an advisory", async () => {
    const notice = 'fastvuln: suppressed "A" for "npm" "example"@"1.0.0" from "policy.toml"';
    const clean = report({ results: [], summary: { queries: 0, vulnerable: 0, malware: 0, unknown: 0 } });
    const runner: Runner = async () => ({ code: 0, stdout: JSON.stringify(clean), stderr: `unrelated\n${notice}\n` });
    const warnings: string[] = [];
    expect(await scan([], { runner, warn: (m) => warnings.push(m) })).toEqual([]);
    expect(warnings).toEqual([notice]);
  });

  test("a v1 feed finding blocks even with no vulnerability threshold and has no OSV URL", async () => {
    const answer = report({
      results: [{
        ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable",
        findings: [{ ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown" }],
      }],
      summary: { queries: 1, vulnerable: 1, malware: 1, unknown: 0 },
    });
    const warnings: string[] = [];
    const runner: Runner = async () => ({
      code: 1,
      stdout: JSON.stringify(answer),
      stderr: "fastvuln: aikido database is stale (verified 3h0m0s ago)\n",
    });
    expect(await scan([pkg("fixture", "1.0.0")], { runner, fatalSeverity: "none", warn: (m) => warnings.push(m) })).toEqual([
      { level: "fatal", package: "fixture", url: null, description: "Malicious package in fixture@1.0.0: AIKIDO-MALWARE" },
    ]);
    expect(warnings).toEqual(["fastvuln: aikido database is stale (verified 3h0m0s ago)"]);
  });

  test("malware is fatal, vulnerabilities below the threshold warn", async () => {
    const { runner, calls } = fake(report());
    const got = await scan(packages, { runner, fatalSeverity: "critical" });
    expect(got).toEqual([
      {
        level: "fatal",
        package: "evil",
        url: "https://osv.dev/vulnerability/MAL-2026-1",
        description: "Malicious package in evil@1.0.0: MAL-2026-1 (also GHSA-evil)",
      },
      {
        level: "warn",
        package: "lodash",
        url: "https://osv.dev/vulnerability/GHSA-35jh",
        description: "Vulnerability (high) in lodash@4.17.20: GHSA-35jh (also CVE-2021-23337)",
      },
      {
        level: "warn",
        package: "lodash",
        url: "https://osv.dev/vulnerability/GHSA-low",
        description: "Vulnerability (low) in lodash@4.17.20: GHSA-low",
      },
    ]);
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--trigger", "install:bun", "--sync"]);
    expect(calls[0]?.stdin).toEqual([
      { ecosystem: "npm", name: "evil", version: "1.0.0" },
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      { ecosystem: "npm", name: "left-pad", version: "1.3.0" },
    ]);
  });

  test("high and critical vulnerabilities are fatal by default; none makes them warn", async () => {
    const got = await scan(packages, { runner: fake(report()).runner });
    expect(got.map((a) => a.level)).toEqual(["fatal", "fatal", "warn"]);
    const lenient = await scan(packages, { runner: fake(report()).runner, fatalSeverity: "none" });
    expect(lenient.map((a) => a.level)).toEqual(["fatal", "warn", "warn"]);
  });

  test("without a terminal, vulnerabilities below the threshold are only printed", async () => {
    const warnings: string[] = [];
    const got = await scan(packages, { runner: fake(report()).runner, interactive: false, warn: (m) => warnings.push(m) });
    expect(got.map((a) => [a.level, a.package])).toEqual([
      ["fatal", "evil"],
      ["fatal", "lodash"],
    ]);
    expect(warnings).toEqual(["fastvuln: Vulnerability (low) in lodash@4.17.20: GHSA-low https://osv.dev/vulnerability/GHSA-low"]);
  });

  test("queries registry versions once and warns about unqueried specifiers", async () => {
    const { runner, calls } = fake(report({ results: [], summary: { queries: 1, vulnerable: 0, malware: 0, unknown: 0 } }), 0);
    const warnings: string[] = [];
    const tarball = pkg("e", "https://fixture-token@example.invalid/e.tgz");
    await scan(
      [
        pkg("a", "1.0.0"),
        pkg("a", "1.0.0"),
        pkg("b", "github:user/b#abc123", "https://api.github.com/repos/user/b/tarball/abc123"),
        pkg("c", "file:packages/c", ""),
        pkg("c", "file:packages/c", ""),
        pkg("d", "2.0.0-beta.1"),
        tarball,
        tarball,
        pkg("f", "1.2"),
      ],
      { runner, maxAge: "24h", sync: false, warn: (m) => warnings.push(m) },
    );
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--max-age", "24h", "--trigger", "install:bun"]);
    expect(calls[0]?.stdin).toEqual([
      { ecosystem: "npm", name: "a", version: "1.0.0" },
      { ecosystem: "npm", name: "d", version: "2.0.0-beta.1" },
    ]);
    expect(warnings).toEqual([
      "fastvuln: unknown verdict for npm b (non-registry dependency)",
      "fastvuln: unknown verdict for npm c (non-registry dependency)",
      "fastvuln: unknown verdict for npm e (non-registry dependency)",
      "fastvuln: unknown verdict for npm f (non-registry dependency)",
    ]);
  });

  test("strict mode refuses non-registry dependencies as unknown", async () => {
    const { runner } = fake(report({ results: [], strict: true, summary: { queries: 0, vulnerable: 0, malware: 0, unknown: 0 } }), 0);
    await expect(scan([pkg("local", "file:local", "")], {
      ...optionsFromEnv({ FASTVULN_STRICT: "1" }), runner,
    })).rejects.toThrow("unknown verdict for npm local (non-registry dependency)");
  });

  test("nothing to query: the database is still synced and checked", async () => {
    const { runner, calls } = fake(report({ results: [], summary: { queries: 0, vulnerable: 0, malware: 0, unknown: 0 } }), 0);
    expect(await scan([pkg("c", "link:c", "")], { runner, warn: () => {} })).toEqual([]);
    expect(calls[0]?.stdin).toEqual([]);
    const missing = report({ database: { status: "missing", max_age_seconds: 7200 }, results: [] });
    expect(scan([], { runner: fake(missing, 2).runner })).rejects.toThrow("fastvuln sync");
  });

  test("a failed sync warns, and the check answers from the installed database", async () => {
    const warnings: string[] = [];
    const r = report({ sync: { error: "dial tcp: refused", duration_ms: 12 } });
    const got = await scan(packages, { runner: fake(r).runner, warn: (m) => warnings.push(m), syncTimeout: "5s" });
    expect(got).toHaveLength(3);
    expect(warnings).toEqual(["fastvuln: sync failed (dial tcp: refused); checked against the installed database"]);
  });

  test("a missing database stops the install", async () => {
    const missing = report({ database: { status: "missing", max_age_seconds: 172800 }, results: [] });
    expect(scan(packages, { runner: fake(missing, 2).runner })).rejects.toThrow("fastvuln sync");
  });

  test("a database without npm stops the install", async () => {
    const noNpm = report({
      results: packages.map((p) => ({ ecosystem: "npm", name: p.name, version: p.version, verdict: "unknown", reason: "no_database" })),
      summary: { queries: packages.length, vulnerable: 0, malware: 0, unknown: packages.length },
    });
    expect(scan(packages, { runner: fake(noNpm, 2).runner })).rejects.toThrow("no npm data");
  });

  test.each(["fresh", "missing"] as const)("shows Aikido malware before refusing missing OSV coverage (%s)", async (status) => {
    const answer = report({
      database: { status, max_age_seconds: 7200 },
      results: [{
        ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable", reason: "no_database",
        findings: [{ ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown" }],
      }],
      summary: { queries: 1, vulnerable: 1, malware: 1, unknown: 0 },
    });
    const diagnostics: string[] = [];
    await expect(scan([pkg("fixture", "1.0.0")], {
      runner: fake(answer, 1).runner, fatalSeverity: "none", warn: (m) => diagnostics.push(m),
    }).catch((err: unknown) => {
      if (err instanceof Error) diagnostics.push(err.message);
      throw err;
    })).rejects.toBeInstanceOf(DatabaseMissingError);
    expect(diagnostics).toHaveLength(2);
    expect(diagnostics[0]).toBe("fastvuln: Malicious package in fixture@1.0.0: AIKIDO-MALWARE");
    expect(diagnostics[1]).toContain(status === "fresh" ? "no npm data" : "no local vulnerability database");
  });

  test("a stale database stops the install; the break-glass warns and reports findings", async () => {
    const stale = report({ database: { status: "stale", age_seconds: 4 * 86400, max_age_seconds: 7200 } });
    expect(scan(packages, { runner: fake(stale).runner })).rejects.toThrow("stale");
    const warnings: string[] = [];
    const got = await scan(packages, { runner: fake(stale).runner, failOnStale: false, warn: (m) => warnings.push(m) });
    expect(got).toHaveLength(3);
    expect(warnings).toEqual(["fastvuln: vulnerability database is stale (verified 96h ago); run `fastvuln sync` (FASTVULN_ALLOW_STALE is set)"]);
  });

  test("unreadable output and unknown schema versions fail loudly", async () => {
    expect(scan(packages, { runner: fake("panic: oops", 2).runner })).rejects.toThrow("fastvuln check failed (exit 2): boom");
    expect(scan(packages, { runner: fake(report({ schema_version: 3 })).runner })).rejects.toThrow("schema_version 3");
  });
});

test("isRegistryVersion", () => {
  expect(isRegistryVersion(pkg("a", "1.2.3"))).toBe(true);
  expect(isRegistryVersion(pkg("a", "1.2.3-rc.1+build.5"))).toBe(true);
  expect(isRegistryVersion(pkg("a", "github:u/r#c"))).toBe(false);
  expect(isRegistryVersion(pkg("a", "https://x/y.tgz"))).toBe(false);
});

test("optionsFromEnv", () => {
  expect(optionsFromEnv({})).toEqual({ failOnStale: true, sync: true });
  expect(
    optionsFromEnv({ FASTVULN_BIN: "/x", FASTVULN_MAX_AGE: "12h", FASTVULN_FATAL_SEVERITY: "critical", FASTVULN_ALLOW_STALE: "1", FASTVULN_SYNC: "0", FASTVULN_SYNC_TIMEOUT: "5s" }),
  ).toEqual({ bin: "/x", maxAge: "12h", fatalSeverity: "critical", failOnStale: false, sync: false, syncTimeout: "5s" });
  expect(optionsFromEnv({ FASTVULN_FATAL_SEVERITY: "bogus" }).fatalSeverity).toBeUndefined();
  expect(optionsFromEnv({ FASTVULN_TIMEOUT_MS: "5000" }).timeoutMs).toBe(5000);
  expect(optionsFromEnv({ FASTVULN_TIMEOUT_MS: "nope" }).timeoutMs).toBeUndefined();
});

test("the exported scanner implements API version 1", () => {
  expect(scanner.version).toBe("1");
  expect(typeof scanner.scan).toBe("function");
});
