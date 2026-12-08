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
  /** No finding, but the database is missing or stale, or (strict) a query is unknown. */
  NoAnswer: 2,
} as const;

export type Verdict = "vulnerable" | "not_vulnerable" | "unknown";
export type Kind = "vuln" | "malware";
export type Severity = "unknown" | "low" | "medium" | "high" | "critical";
export type Reason = "unsupported_ecosystem" | "unparseable_version" | "unevaluable_range" | "no_database";
export type DatabaseStatus = "fresh" | "stale" | "missing";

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
  /** Why the verdict is unknown. */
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
  max_age_seconds: number;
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
  /** The check ran with --strict: an unknown verdict means exit code 2. */
  strict?: boolean;
}

const verdicts = new Set<string>(["vulnerable", "not_vulnerable", "unknown"]);
const kinds = new Set<string>(["vuln", "malware"]);
const severities = new Set<string>(["unknown", "low", "medium", "high", "critical"]);
const statuses = new Set<string>(["fresh", "stale", "missing"]);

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
  if (strict && report.summary.unknown > 0) return ExitCode.NoAnswer;
  return ExitCode.Clean;
}
