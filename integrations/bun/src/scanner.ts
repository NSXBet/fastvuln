// Maps the packages Bun is about to install onto fastvuln queries, and the
// findings onto Bun security advisories.

import { Client, type ClientOptions, DatabaseStaleError, type Query, type Severity, requireDatabase } from "fastvuln-client";

export interface Options extends ClientOptions {
  /** `--max-age` for check, e.g. "48h"; default fastvuln's. */
  maxAge?: string;
  /** Vulnerabilities at or above this severity are fatal; below it they warn. "none" (default): every vulnerability warns. Malware is always fatal. */
  fatalSeverity?: Severity | "none";
  /** Stop the install when the database is stale (default: report what it finds and print a warning). */
  failOnStale?: boolean;
  warn?: (message: string) => void;
}

/** A check reads the local database and takes milliseconds; past this the install should not wait. */
export const DEFAULT_TIMEOUT_MS = 30_000;

const rank: Record<Severity, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Options from the environment, for the scanner Bun loads. */
export function optionsFromEnv(env: Record<string, string | undefined>): Options {
  const fatal = env.FASTVULN_FATAL_SEVERITY;
  return {
    bin: env.FASTVULN_BIN || undefined,
    timeoutMs: Number(env.FASTVULN_TIMEOUT_MS) > 0 ? Number(env.FASTVULN_TIMEOUT_MS) : undefined,
    maxAge: env.FASTVULN_MAX_AGE || undefined,
    fatalSeverity: fatal && (fatal === "none" || fatal in rank) ? (fatal as Severity | "none") : undefined,
    failOnStale: env.FASTVULN_FAIL_ON_STALE === "1" || env.FASTVULN_FAIL_ON_STALE === "true",
  };
}

/**
 * A registry package resolves to an exact version; git, tarball and local
 * dependencies resolve to a specifier fastvuln cannot look up.
 */
export function isRegistryVersion(p: Bun.Security.Package): boolean {
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/.test(p.version);
}

export async function scan(packages: Bun.Security.Package[], opts: Options = {}): Promise<Bun.Security.Advisory[]> {
  const warn = opts.warn ?? ((m: string) => console.warn(m));
  const seen = new Set<string>();
  const queries: Query[] = [];
  for (const p of packages) {
    const key = `${p.name}@${p.version}`;
    if (!isRegistryVersion(p) || seen.has(key)) continue;
    seen.add(key);
    queries.push({ ecosystem: "npm", name: p.name, version: p.version });
  }

  const report = await new Client({ ...opts, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS }).check(queries, { maxAge: opts.maxAge });
  if (!report) return [];
  requireDatabase(report, { failOnStale: opts.failOnStale });
  if (report.database.status === "stale") warn(new DatabaseStaleError(report.database.age_seconds).message);

  const threshold = opts.fatalSeverity ?? "none";
  const advisories: Bun.Security.Advisory[] = [];
  for (const r of report.results) {
    for (const f of r.findings ?? []) {
      const fatal = f.kind === "malware" || (threshold !== "none" && rank[f.severity] >= rank[threshold]);
      const primary = f.ids[0] ?? "unknown";
      const others = [...f.ids.slice(1), ...(f.aliases ?? [])];
      advisories.push({
        level: fatal ? "fatal" : "warn",
        package: r.name,
        url: `https://osv.dev/vulnerability/${encodeURIComponent(primary)}`,
        description:
          `${f.kind === "malware" ? "Malicious package" : `Vulnerability (${f.severity})`} in ${r.name}@${r.version}: ${primary}` +
          (others.length ? ` (also ${others.join(", ")})` : ""),
      });
    }
  }
  return advisories;
}
