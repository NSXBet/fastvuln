// The report of `fastvuln check --json` and `fastvuln scan --json`:
// docs/schema/check-output.v1.json. Fields are only added within a schema
// version, so a reader of version 1 ignores fields it does not know.

import { UnsupportedOutputError } from "./errors.ts";

export const SCHEMA_VERSION = 1;

/** Exit codes of check and scan. Findings win over every other condition. */
export const ExitCode = {
  /** Every query answered, nothing found. */
  Clean: 0,
  /** At least one vulnerable or malicious package. */
  Findings: 1,
  /** No finding, but the database is missing, stale or lacks a queried ecosystem, a lockfile is unreadable, or (strict) a query is unknown or an entry skipped. */
  NoAnswer: 2,
} as const;

export type Verdict = "vulnerable" | "not_vulnerable" | "unknown";
export type Kind = "vuln" | "malware";
export type Severity = "unknown" | "low" | "medium" | "high" | "critical";
export type Reason = "unsupported_ecosystem" | "unparseable_version" | "unevaluable_range" | "no_database";
export type DatabaseStatus = "fresh" | "stale" | "missing";
export type SkipReason = "not_pinned" | "no_version" | "unreadable";

/** Something a scan found but could not check. */
export interface Skip {
  /** Lockfile or directory, relative to the scanned root. */
  source: string;
  /** The entry as written, e.g. flask>=2.0. */
  entry?: string;
  reason: SkipReason;
  detail?: string;
}

export interface Query {
  /** OSV ecosystem name: "npm", "PyPI", "Go", … */
  ecosystem: string;
  name: string;
  version: string;
}

/** One issue: the advisories that name each other, grouped. ids[0] is the worst member's. */
export interface Finding {
  ids: string[];
  kind: Kind;
  severity: Severity;
  aliases?: string[];
}

export interface Result extends Query {
  verdict: Verdict;
  /** Why the verdict is unknown, or missing OSV coverage despite an optional finding. */
  reason?: Reason;
  findings?: Finding[];
}

export interface Database {
  status: DatabaseStatus;
  source?: string;
  built_at?: string;
  /** When the publisher last confirmed the database current. */
  verified_at?: string;
  age_seconds?: number;
  /** The local clock: when a sync on this machine last reached the origin. Freshness is verified_at. */
  checked_at?: string;
  /** Set while the last sync failed. */
  failed_at?: string;
  last_error?: string;
  max_age_seconds: number;
}

/** What the sync run before the check did (check or scan with sync). */
export interface SyncReport {
  /** Absent when the sync failed. */
  outcome?: "skipped" | "unchanged" | "verified" | "installed";
  /** Why the sync failed; the check answered from the database already installed. */
  error?: string;
  duration_ms: number;
}

export interface Summary {
  queries: number;
  vulnerable: number;
  /** Vulnerable results with a malware finding. */
  malware: number;
  unknown: number;
}

export interface Report {
  schema_version: number;
  database: Database;
  results: Result[];
  summary: Summary;
  /** What a scan found but could not check. */
  skipped?: Skip[];
  /** The check ran with --strict: an unknown verdict or a skipped entry means exit code 2. */
  strict?: boolean;
  /** Set when the check synced first. */
  sync?: SyncReport;
}

const verdicts = new Set<string>(["vulnerable", "not_vulnerable", "unknown"]);
const kinds = new Set<string>(["vuln", "malware"]);
const severities = new Set<string>(["unknown", "low", "medium", "high", "critical"]);
const statuses = new Set<string>(["fresh", "stale", "missing"]);
const skipReasons = new Set<string>(["not_pinned", "no_version", "unreadable"]);

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/**
 * Checks that value is a schema-version-1 report and returns it typed. It
 * checks what a consumer relies on (required fields, enums, types) and
 * throws UnsupportedOutputError naming the first problem.
 */
export function parseReport(value: unknown): Report {
  const fail = (what: string): never => {
    throw new UnsupportedOutputError(`fastvuln report: ${what}`);
  };
  if (!isObject(value)) return fail("not an object");
  if (value.schema_version !== SCHEMA_VERSION) {
    return fail(`schema_version ${JSON.stringify(value.schema_version)} is not supported (want ${SCHEMA_VERSION}); update fastvuln-client`);
  }
  const db = value.database;
  if (!isObject(db) || typeof db.status !== "string" || !statuses.has(db.status) || typeof db.max_age_seconds !== "number") {
    return fail("database: want status (fresh, stale or missing) and max_age_seconds");
  }
  if (!Array.isArray(value.results)) return fail("results: not an array");
  value.results.forEach((r: unknown, i: number) => {
    if (!isObject(r) || typeof r.ecosystem !== "string" || typeof r.name !== "string" || typeof r.version !== "string") {
      fail(`results[${i}]: want ecosystem, name and version`);
      return;
    }
    if (typeof r.verdict !== "string" || !verdicts.has(r.verdict)) fail(`results[${i}].verdict: ${JSON.stringify(r.verdict)}`);
    if (r.findings !== undefined) {
      if (!Array.isArray(r.findings)) fail(`results[${i}].findings: not an array`);
      (r.findings as unknown[]).forEach((f, j) => {
        if (
          !isObject(f) ||
          !isStrings(f.ids) ||
          f.ids.length === 0 ||
          typeof f.kind !== "string" ||
          !kinds.has(f.kind) ||
          typeof f.severity !== "string" ||
          !severities.has(f.severity) ||
          (f.aliases !== undefined && !isStrings(f.aliases))
        ) {
          fail(`results[${i}].findings[${j}]: want ids, kind and severity`);
        }
      });
    }
  });
  if (value.strict !== undefined && typeof value.strict !== "boolean") return fail("strict: not a boolean");
  if (value.skipped !== undefined) {
    if (!Array.isArray(value.skipped)) return fail("skipped: not an array");
    value.skipped.forEach((s: unknown, i: number) => {
      if (!isObject(s) || typeof s.source !== "string" || typeof s.reason !== "string" || !skipReasons.has(s.reason)) {
        fail(`skipped[${i}]: want source and reason (not_pinned, no_version or unreadable)`);
      }
    });
  }
  const s = value.summary;
  if (!isObject(s) || !["queries", "vulnerable", "malware", "unknown"].every((k) => typeof s[k] === "number")) {
    return fail("summary: want queries, vulnerable, malware and unknown");
  }
  return value as unknown as Report;
}

/** The exit code fastvuln gives the report; strict defaults to how the check ran. */
export function exitCode(report: Report, strict = report.strict ?? false): number {
  if (report.summary.vulnerable > 0) return ExitCode.Findings;
  if (report.database.status !== "fresh") return ExitCode.NoAnswer;
  if (report.results.some((r) => r.reason === "no_database")) return ExitCode.NoAnswer;
  const skipped = report.skipped ?? [];
  if (skipped.some((s) => s.reason === "unreadable")) return ExitCode.NoAnswer;
  if (strict && (report.summary.unknown > 0 || skipped.length > 0)) return ExitCode.NoAnswer;
  return ExitCode.Clean;
}
