import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BinaryNotFoundError,
  Client,
  CommandError,
  DatabaseMissingError,
  DatabaseStaleError,
  ExitCode,
  FastvulnError,
  type Report,
  type Runner,
  UnsupportedOutputError,
  exitCode,
  parseReport,
  requireDatabase,
  spawnRunner,
  TimeoutError,
} from "../src/index.ts";

// The Go golden report: what `fastvuln check --json` prints for the
// fixture database. Reading it keeps the TypeScript types honest against
// the real output.
const golden: unknown = JSON.parse(readFileSync(join(import.meta.dir, "../../fastvuln/testdata/check-output.golden.json"), "utf8"));

function recorder(stdout: string, code = 0, stderr = "") {
  const calls: { args: string[]; stdin?: string }[] = [];
  const runner: Runner = async (args, stdin) => {
    calls.push({ args, stdin });
    return { code, stdout, stderr };
  };
  return { runner, calls };
}

describe("parseReport", () => {
  test("skipped: validated, and counted by exitCode like fastvuln", () => {
    const g = golden as Report;
    // Clean: no finding, and every ecosystem in the database (no no_database result).
    const clean = { ...g, results: g.results.filter((r) => r.reason !== "no_database"), summary: { ...g.summary, vulnerable: 0 } };
    expect(() => parseReport({ ...clean, skipped: [{ source: "a" }] })).toThrow(UnsupportedOutputError);
    const pinned = parseReport({ ...clean, skipped: [{ source: "r.txt", entry: "flask>=2.0", reason: "not_pinned" }] });
    expect(exitCode(pinned)).toBe(ExitCode.Clean);
    expect(exitCode(pinned, true)).toBe(ExitCode.NoAnswer);
    expect(exitCode({ ...clean, skipped: [{ source: "b.lock", reason: "unreadable", detail: "x" }] })).toBe(ExitCode.NoAnswer);
  });

  test("refuses a strict that is not a boolean", () => {
    expect(() => parseReport({ ...(golden as object), strict: "false" })).toThrow(UnsupportedOutputError);
    expect(parseReport({ ...(golden as object), strict: true }).strict).toBe(true);
  });

  test("accepts the Go golden report", () => {
    const r = parseReport(golden);
    expect(r.schema_version).toBe(1);
    expect(r.results.length).toBeGreaterThan(0);
    const evil = r.results.find((x) => x.name === "evil");
    expect(evil?.findings?.[0]?.kind).toBe("malware");
    expect(exitCode(r)).toBe(ExitCode.Findings);
  });

  test("rejects what a consumer cannot rely on", () => {
    const base = structuredClone(golden) as Report;
    const cases: [string, (r: Record<string, any>) => void][] = [
      ["schema_version 3", (r) => (r.schema_version = 3)],
      ["database", (r) => (r.database.status = "ancient")],
      ["results[0].verdict", (r) => (r.results[0].verdict = "maybe")],
      ["results[0].findings[0]", (r) => (r.results[0].findings[0].kind = "spam")],
      ["summary", (r) => delete r.summary.malware],
    ];
    for (const [msg, mutate] of cases) {
      const r = structuredClone(base) as unknown as Record<string, any>;
      mutate(r);
      expect(() => parseReport(r)).toThrow(UnsupportedOutputError);
      expect(() => parseReport(r)).toThrow(msg);
    }
    expect(() => parseReport("nope")).toThrow("not an object");
  });
});

test("exitCode follows fastvuln: findings win, then freshness, then strict", () => {
  const r = parseReport(structuredClone(golden));
  const clean = { ...r, results: r.results.filter((x) => x.reason !== "no_database"), summary: { ...r.summary, vulnerable: 0 } };
  expect(exitCode(clean)).toBe(ExitCode.Clean);
  expect(exitCode({ ...clean, summary: { ...clean.summary, unknown: 1 } }, true)).toBe(ExitCode.NoAnswer);
  expect(exitCode({ ...clean, strict: true, summary: { ...clean.summary, unknown: 1 } })).toBe(ExitCode.NoAnswer);
  expect(exitCode({ ...clean, summary: { ...clean.summary, unknown: 1 } })).toBe(ExitCode.Clean);
  // An ecosystem the database does not hold was never looked at: no answer, strict or not.
  const noDb = { ecosystem: "PyPI", name: "flask", version: "2.0.0", verdict: "unknown" as const, reason: "no_database" as const };
  expect(exitCode({ ...clean, results: [...clean.results, noDb], summary: { ...clean.summary, unknown: 1 } })).toBe(ExitCode.NoAnswer);
  expect(exitCode({ ...clean, database: { ...clean.database, status: "stale" } })).toBe(ExitCode.NoAnswer);
  expect(exitCode({ ...r, database: { ...r.database, status: "stale" } })).toBe(ExitCode.Findings);
});

test("v2 gates require one consistent OSV source and keep optional failures advisory", () => {
  const base = parseReport(golden);
  const clean: Report = {
    ...base, schema_version: 2,
    results: [{ ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "not_vulnerable" }],
    summary: { queries: 1, vulnerable: 0, malware: 0, unknown: 0 },
  };
  const osv = { name: "osv", status: "fresh", answered: true, coverage_reduced: false } as const;
  const aikido = { name: "aikido", status: "failed", answered: false, coverage_reduced: true } as const;
  const good = { ...clean, sources: [osv, aikido] };
  expect(exitCode(good)).toBe(ExitCode.Clean);
  expect(() => requireDatabase(good, { failOnStale: true })).not.toThrow();
  const failed = { ...osv, status: "failed", coverage_reduced: true } as const;
  const fallback = { ...good, database: { ...good.database, failed_at: "2026-01-01T00:00:00Z" }, sources: [failed, aikido] };
  expect(exitCode(fallback)).toBe(ExitCode.Clean);
  expect(() => requireDatabase(fallback, { failOnStale: true })).not.toThrow();
  for (const sources of [
    [aikido], [osv, osv], [{ ...osv, status: "off" }], [{ ...osv, status: "missing" }],
    [{ ...osv, status: "stale", coverage_reduced: true }], [{ ...osv, answered: false }],
    [{ ...osv, coverage_reduced: true }], [failed],
  ] satisfies NonNullable<Report["sources"]>[]) {
    const invalid = { ...good, sources };
    expect(exitCode(invalid)).toBe(ExitCode.NoAnswer);
    expect(() => requireDatabase(invalid)).toThrow(DatabaseMissingError);
  }
});

describe("Client", () => {
  test("rejects a runner's v1 report when the caller requested v2", async () => {
    const { runner } = recorder(JSON.stringify(golden), 1);
    const client = new Client({ runner });
    await expect(client.check([], { schemaVersion: 2 })).rejects.toThrow("requested schema_version 2");
    await expect(client.scan(".", { schemaVersion: 2 })).rejects.toThrow("requested schema_version 2");
    expect((await client.check([])).schema_version).toBe(1);
  });
  test("check and scan request v2 and expose source coverage", async () => {
    const report: Report = {
      schema_version: 2,
      database: { status: "fresh", max_age_seconds: 7200 },
      results: [{
        ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable",
        findings: [{ ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown", source: "aikido" }],
      }],
      summary: { queries: 1, vulnerable: 1, malware: 1, unknown: 0 },
      sources: [
        { name: "osv", status: "fresh", answered: true, age_seconds: 1, coverage_reduced: false },
        { name: "aikido", status: "stale", answered: true, age_seconds: 7500, coverage_reduced: true },
      ],
    };
    const { runner, calls } = recorder(JSON.stringify(report), 1);
    const client = new Client({ runner });
    expect(await client.check([], { schemaVersion: 2 })).toEqual(report);
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--schema-version", "2"]);
    expect(await client.scan(".", { schemaVersion: 2 })).toEqual(report);
    expect(calls[1]?.args).toEqual(["scan", "--json", "--schema-version", "2", "."]);
    expect(() => parseReport({ ...report, sources: [{ name: "aikido", status: "bogus" }] })).toThrow("sources[0]");
    const result = report.results[0]!;
    expect(() => parseReport({ ...report, results: [{ ...result, findings: [{ ...result.findings?.[0], source: 2 }] }] })).toThrow("findings[0]");
  });

  test("check sends the queries on stdin with the database and report flags", async () => {
    const { runner, calls } = recorder(JSON.stringify(golden), 1);
    const c = new Client({ runner, cacheDir: "/c", name: "osv" });
    const rep = await c.check([{ ecosystem: "npm", name: "lodash", version: "4.17.20" }], { maxAge: "24h", strict: true });
    expect(rep?.summary.vulnerable).toBeGreaterThan(0);
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--cache-dir", "/c", "--name", "osv", "--max-age", "24h", "--strict"]);
    expect(JSON.parse(calls[0]?.stdin ?? "")).toEqual([{ ecosystem: "npm", name: "lodash", version: "4.17.20" }]);
  });

  test("check with no queries still reports the database", async () => {
    const { runner, calls } = recorder(JSON.stringify(golden), 1);
    expect((await new Client({ runner }).check([])).database.status).toBe("fresh");
    expect(calls[0]?.stdin).toBe("[]");
  });

  test("delivers stderr alongside a valid v1 report", async () => {
    const notice = 'fastvuln: suppressed "A"\n';
    const { runner } = recorder(JSON.stringify(golden), 1, notice);
    const output: string[] = [];
    const report = await new Client({ runner, onStderr: (s: string) => output.push(s) }).check([]);
    expect(report.schema_version).toBe(1);
    expect(output).toEqual([notice]);
  });

  test("check with sync passes the sync flags", async () => {
    const { runner, calls } = recorder(JSON.stringify(golden), 1);
    await new Client({ runner }).check([], { sync: { timeout: "5s", after: "1m", stream: "r/x:current" } });
    expect(calls[0]?.args).toEqual(["check", "--stdin", "--sync", "--sync-timeout", "5s", "--sync-after", "1m", "--oci", "r/x:current"]);
    await new Client({ runner }).check([], { sync: true });
    expect(calls[1]?.args).toEqual(["check", "--stdin", "--sync"]);
  });

  test("scan passes the directory last", async () => {
    const { runner, calls } = recorder(JSON.stringify(golden), 1);
    await new Client({ runner }).scan("/src", { maxAge: "1h" });
    expect(calls[0]?.args).toEqual(["scan", "--json", "--max-age", "1h", "/src"]);
  });

  test("no report is a CommandError with the exit code and stderr", async () => {
    const { runner } = recorder("", 2, "check: read queries: EOF\n");
    const err = await new Client({ runner }).check([{ ecosystem: "npm", name: "a", version: "1.0.0" }]).catch((e) => e);
    expect(err).toBeInstanceOf(CommandError);
    expect(err).toBeInstanceOf(FastvulnError);
    expect(err.exitCode).toBe(2);
    expect(err.message).toBe("fastvuln check failed (exit 2): check: read queries: EOF");
  });

  test("sync builds its flags and returns the state", async () => {
    const state = { outcome: "installed", origin: "ghcr.io/x/y:current", source: "osv", bundle_sha256: "ab", shards: ["npm"], built_at: "", verified_at: "", checked_at: "" };
    const { runner, calls } = recorder(JSON.stringify(state));
    const c = new Client({ runner });
    expect((await c.sync({ stream: "ghcr.io/x/y:current", minInterval: "0s", force: true })).outcome).toBe("installed");
    expect(calls[0]?.args).toEqual(["sync", "--json", "--oci", "ghcr.io/x/y:current", "--min-interval", "0s", "--force"]);
    await c.sync({ fromOSV: { ecosystems: ["npm", "PyPI"] } });
    expect(calls[1]?.args).toEqual(["sync", "--json", "--from", "osv", "--ecosystems", "npm,PyPI"]);
  });

  test("a failed sync is a CommandError", async () => {
    const { runner } = recorder("", 1, "sync: 403 Forbidden");
    expect(new Client({ runner }).sync()).rejects.toThrow(CommandError);
  });
});

test("requireDatabase", () => {
  const r = parseReport(structuredClone(golden));
  // The golden report queries PyPI against an npm-only database.
  expect(() => requireDatabase(r)).toThrow(/no PyPI data/);
  const npmOnly: Report = { ...r, results: r.results.filter((x) => x.reason !== "no_database") };
  expect(() => requireDatabase(npmOnly)).not.toThrow();
  const missing: Report = { ...r, database: { status: "missing", max_age_seconds: 1 } };
  expect(() => requireDatabase(missing)).toThrow(DatabaseMissingError);
  const stale: Report = { ...npmOnly, database: { status: "stale", age_seconds: 3 * 86400, max_age_seconds: 1 } };
  expect(() => requireDatabase(stale)).not.toThrow();
  expect(() => requireDatabase(stale, { failOnStale: true })).toThrow(DatabaseStaleError);
  expect(() => requireDatabase(stale, { failOnStale: true })).toThrow("verified 72h ago");
});

test("an optional finding leaves the OSV coverage requirement intact", () => {
  const r = parseReport(structuredClone(golden));
  const missing = r.results.find((result) => result.reason === "no_database")!;
  missing.verdict = "vulnerable";
  missing.findings = [{ ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown" }];
  expect(() => requireDatabase(r)).toThrow(/no PyPI data/);
});

describe("spawnRunner", () => {
  test("passes args and stdin, returns exit code and output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fastvuln-client-"));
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

  const script = (body: string) => {
    const dir = mkdtempSync(join(tmpdir(), "fastvuln-client-"));
    const bin = join(dir, "fastvuln");
    writeFileSync(bin, body);
    chmodSync(bin, 0o755);
    return bin;
  };

  test("a run past timeoutMs is a TimeoutError", async () => {
    const bin = script(`#!/usr/bin/env bun\nawait Bun.sleep(10_000);\n`);
    const start = performance.now();
    const err = await spawnRunner(bin)(["check"], "[]", { timeoutMs: 200 }).catch((e) => e);
    expect(err).toBeInstanceOf(TimeoutError);
    expect(performance.now() - start).toBeLessThan(5_000);
  });

  test("the timeout holds when a child of the binary keeps its output open", async () => {
    const bin = script(`#!/bin/sh\nsleep 10 &\nwait\n`);
    const start = performance.now();
    const err = await spawnRunner(bin)(["check"], undefined, { timeoutMs: 200 }).catch((e) => e);
    expect(err).toBeInstanceOf(TimeoutError);
    expect(performance.now() - start).toBeLessThan(5_000);
  });

  test("a run that finishes in time keeps its exit code; timeoutMs <= 0 is no limit", async () => {
    const bin = script(`#!/bin/sh\necho ok\nexit 3\n`);
    expect((await spawnRunner(bin)(["check"], undefined, { timeoutMs: 5_000 })).code).toBe(3);
    expect((await spawnRunner(bin)(["check"], undefined, { timeoutMs: 0 })).code).toBe(3);
  });

  test("Client passes timeoutMs to check, and sync only its own", async () => {
    const seen: (number | undefined)[] = [];
    const runner: Runner = async (args, _stdin, run) => {
      seen.push(run?.timeoutMs);
      return { code: 0, stdout: args[0] === "sync" ? "{}" : JSON.stringify(golden), stderr: "" };
    };
    const c = new Client({ runner, timeoutMs: 1_000 });
    await c.check([{ ecosystem: "npm", name: "x", version: "1.0.0" }]);
    await c.sync();
    await c.sync({ timeoutMs: 60_000 });
    expect(seen).toEqual([1_000, undefined, 60_000]);
  });

  test("a missing binary is a BinaryNotFoundError that says how to fix it", async () => {
    const err = await spawnRunner("/nonexistent/fastvuln")(["check"], "[]").catch((e) => e);
    expect(err).toBeInstanceOf(BinaryNotFoundError);
    expect(err.message).toContain("new Client({ bin })");
    expect(err.message).toContain("FASTVULN_BIN");
  });
});
