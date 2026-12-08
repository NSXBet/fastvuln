import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type CheckReport, type Runner, isRegistryVersion, optionsFromEnv, scan, spawnRunner } from "../src/scanner.ts";
import { scanner } from "../src/index.ts";

const pkg = (name: string, version: string, tarball = `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`): Bun.Security.Package => ({
  name,
  version,
  tarball,
  requestedRange: `^${version}`,
});

function report(overrides: Partial<CheckReport> = {}): CheckReport {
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
function fake(answer: CheckReport | string, code = 1) {
  const calls: { args: string[]; stdin: unknown }[] = [];
  const runner: Runner = async (args, stdin) => {
    calls.push({ args, stdin: JSON.parse(stdin) });
    return { code, stdout: typeof answer === "string" ? answer : JSON.stringify(answer), stderr: "boom" };
  };
  return { runner, calls };
}

const packages = [pkg("evil", "1.0.0"), pkg("lodash", "4.17.20"), pkg("left-pad", "1.3.0")];

describe("scan", () => {
  test("malware is fatal, vulnerabilities warn by default", async () => {
    const { runner, calls } = fake(report());
    const got = await scan(packages, { runner });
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
    expect(calls[0]?.args).toEqual(["check", "--stdin"]);
    expect(calls[0]?.stdin).toEqual([
      { ecosystem: "npm", name: "evil", version: "1.0.0" },
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      { ecosystem: "npm", name: "left-pad", version: "1.3.0" },
    ]);
  });

  test("a severity threshold makes vulnerabilities fatal", async () => {
    const got = await scan(packages, { runner: fake(report()).runner, fatalSeverity: "high" });
    expect(got.map((a) => a.level)).toEqual(["fatal", "fatal", "warn"]);
  });

  test("only registry versions are queried, each once", async () => {
    const { runner, calls } = fake(report({ results: [], summary: { queries: 1, vulnerable: 0, malware: 0, unknown: 0 } }), 0);
    await scan(
      [
        pkg("a", "1.0.0"),
        pkg("a", "1.0.0"),
        pkg("b", "github:user/b#abc123", "https://api.github.com/repos/user/b/tarball/abc123"),
        pkg("c", "file:packages/c", ""),
        pkg("d", "2.0.0-beta.1"),
      ],
      { runner, maxAge: "24h" },
    );
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--max-age", "24h"]);
    expect(calls[0]?.stdin).toEqual([
      { ecosystem: "npm", name: "a", version: "1.0.0" },
      { ecosystem: "npm", name: "d", version: "2.0.0-beta.1" },
    ]);
  });

  test("nothing to query: fastvuln is not run", async () => {
    const { runner, calls } = fake(report());
    expect(await scan([pkg("c", "link:c", "")], { runner })).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  test("a missing database stops the install", async () => {
    const missing = report({ database: { status: "missing", max_age_seconds: 172800 }, results: [] });
    expect(scan(packages, { runner: fake(missing, 2).runner })).rejects.toThrow("fastvuln sync");
  });

  test("a stale database warns and still reports findings, or stops with failOnStale", async () => {
    const stale = report({ database: { status: "stale", age_seconds: 4 * 86400, max_age_seconds: 172800 } });
    const warnings: string[] = [];
    const got = await scan(packages, { runner: fake(stale).runner, warn: (m) => warnings.push(m) });
    expect(got).toHaveLength(3);
    expect(warnings).toEqual(["fastvuln: vulnerability database is stale (verified 96h ago); run `fastvuln sync`"]);
    expect(scan(packages, { runner: fake(stale).runner, failOnStale: true })).rejects.toThrow("stale");
  });

  test("unreadable output and unknown schema versions fail loudly", async () => {
    expect(scan(packages, { runner: fake("panic: oops", 2).runner })).rejects.toThrow("fastvuln check failed (exit 2): boom");
    expect(scan(packages, { runner: fake(report({ schema_version: 2 })).runner })).rejects.toThrow("schema 2");
  });
});

describe("process", () => {
  test("spawnRunner passes stdin and returns exit code and output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fastvuln-bun-"));
    const bin = join(dir, "fastvuln");
    writeFileSync(
      bin,
      `#!/usr/bin/env bun\nconst q = await Bun.stdin.json();\nconsole.log(JSON.stringify({ args: process.argv.slice(2), q }));\nconsole.error("note");\nprocess.exit(1);\n`,
    );
    chmodSync(bin, 0o755);
    const out = await spawnRunner(bin)(["check", "--stdin"], JSON.stringify([{ ecosystem: "npm", name: "x", version: "1.0.0" }]));
    expect(out.code).toBe(1);
    expect(out.stderr.trim()).toBe("note");
    expect(JSON.parse(out.stdout)).toEqual({ args: ["check", "--stdin"], q: [{ ecosystem: "npm", name: "x", version: "1.0.0" }] });
  });

  test("a missing binary says how to fix it", async () => {
    expect(spawnRunner("/nonexistent/fastvuln")(["check"], "[]")).rejects.toThrow("FASTVULN_BIN");
  });
});

test("isRegistryVersion", () => {
  expect(isRegistryVersion(pkg("a", "1.2.3"))).toBe(true);
  expect(isRegistryVersion(pkg("a", "1.2.3-rc.1+build.5"))).toBe(true);
  expect(isRegistryVersion(pkg("a", "github:u/r#c"))).toBe(false);
  expect(isRegistryVersion(pkg("a", "https://x/y.tgz"))).toBe(false);
});

test("optionsFromEnv", () => {
  expect(optionsFromEnv({ FASTVULN_BIN: "/x", FASTVULN_MAX_AGE: "12h", FASTVULN_FATAL_SEVERITY: "high", FASTVULN_FAIL_ON_STALE: "1" })).toEqual({
    bin: "/x",
    maxAge: "12h",
    fatalSeverity: "high",
    failOnStale: true,
  });
  expect(optionsFromEnv({ FASTVULN_FATAL_SEVERITY: "bogus" }).fatalSeverity).toBeUndefined();
});

test("the exported scanner implements API version 1", () => {
  expect(scanner.version).toBe("1");
  expect(typeof scanner.scan).toBe("function");
});
