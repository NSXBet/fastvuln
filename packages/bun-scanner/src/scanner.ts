// Maps the packages Bun is about to install onto fastvuln queries, and the
// findings onto Bun security advisories.

import { Client, type ClientOptions, DatabaseStaleError, type Query, type Severity, requireDatabase } from "fastvuln-client";

export interface Options extends ClientOptions {
  /** `--max-age` for check, e.g. "2h"; default fastvuln's. */
  maxAge?: string;
  /** Vulnerabilities at or above this severity are fatal; below it they warn. Default "high"; "none": every vulnerability warns. Malware is always fatal. */
  fatalSeverity?: Severity | "none";
  /**
   * Stop the install when the database is stale (default true). False is
   * the break-glass (FASTVULN_ALLOW_STALE=1): findings are still reported,
   * and a warning says the answer is old.
   */
  failOnStale?: boolean;
  /** Sync before checking when it is due (default true): no database, a stale one, or a last poll older than 10 minutes. */
  sync?: boolean;
  /** `--sync-timeout`, e.g. "20s"; default fastvuln's (20s, below DEFAULT_TIMEOUT_MS). */
  syncTimeout?: string;
  /**
   * Whether Bun can ask the user (default true). Bun answers a "warn"
   * advisory with a prompt, and without a terminal it cancels the install.
   * When false, vulnerabilities below the fatal threshold are printed as
   * warnings and the install goes on, as with the other install hooks.
   */
  interactive?: boolean;
  warn?: (message: string) => void;
}

/** A check takes milliseconds; a sync in front of it at most 20 s (fastvuln's --sync-timeout). Past this the install should not wait. */
export const DEFAULT_TIMEOUT_MS = 30_000;

const rank: Record<Severity, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };

const off = (v: string | undefined) => v === "0" || v === "false" || v === "no";
const on = (v: string | undefined) => v === "1" || v === "true" || v === "yes";

/** Options from the environment, for the scanner Bun loads. */
export function optionsFromEnv(env: Record<string, string | undefined>): Options {
  const fatal = env.FASTVULN_FATAL_SEVERITY;
  return {
    bin: env.FASTVULN_BIN || undefined,
    timeoutMs: Number(env.FASTVULN_TIMEOUT_MS) > 0 ? Number(env.FASTVULN_TIMEOUT_MS) : undefined,
    maxAge: env.FASTVULN_MAX_AGE || undefined,
    fatalSeverity: fatal && (fatal === "none" || fatal in rank) ? (fatal as Severity | "none") : undefined,
    failOnStale: !on(env.FASTVULN_ALLOW_STALE),
    sync: !off(env.FASTVULN_SYNC),
    syncTimeout: env.FASTVULN_SYNC_TIMEOUT || undefined,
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

  // Even with nothing to query the check runs: it syncs when due and
  // reports a missing or stale database, which must stop the install too.
  const sync = (opts.sync ?? true) ? (opts.syncTimeout ? { timeout: opts.syncTimeout } : true) : undefined;
  const report = await new Client({ ...opts, timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS }).check(queries, { maxAge: opts.maxAge, sync, trigger: "install:bun" });
  if (report.sync?.error) warn(`fastvuln: sync failed (${report.sync.error}); checked against the installed database`);
  const failOnStale = opts.failOnStale ?? true;
  requireDatabase(report, { failOnStale });
  if (report.database.status === "stale") warn(`${new DatabaseStaleError(report.database.age_seconds).message} (FASTVULN_ALLOW_STALE is set)`);

  const threshold = opts.fatalSeverity ?? "high";
  const advisories: Bun.Security.Advisory[] = [];
  for (const r of report.results) {
    for (const f of r.findings ?? []) {
      const fatal = f.kind === "malware" || (threshold !== "none" && rank[f.severity] >= rank[threshold]);
      const primary = f.ids[0] ?? "unknown";
      const others = [...f.ids.slice(1), ...(f.aliases ?? [])];
      const url = `https://osv.dev/vulnerability/${encodeURIComponent(primary)}`;
      const description =
        `${f.kind === "malware" ? "Malicious package" : `Vulnerability (${f.severity})`} in ${r.name}@${r.version}: ${primary}` +
        (others.length ? ` (also ${others.join(", ")})` : "");
      if (!fatal && opts.interactive === false) {
        warn(`fastvuln: ${description} ${url}`);
        continue;
      }
      advisories.push({ level: fatal ? "fatal" : "warn", package: r.name, url, description });
    }
  }
  return advisories;
}
