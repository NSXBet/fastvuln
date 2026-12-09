// Maps the packages Bun is about to install onto fastvuln queries, and the
// findings onto Bun security advisories.

import { Client, type ClientOptions, DatabaseMissingError, DatabaseStaleError, type Finding, type Query, type Result, type SchemaVersion, type Severity, requireDatabase } from "fastvuln-client";

export interface Options extends ClientOptions {
  /** Ask the CLI for source provenance in report v2. Defaults to v1. */
  schemaVersion?: SchemaVersion;
  /** `--max-age` for check, e.g. "2h"; default fastvuln's. */
  maxAge?: string;
  /** Stop on unknown verdicts; defaults to false. */
  strict?: boolean;
  /** Ignore exceptions from the project being installed. */
  noProjectPolicy?: boolean;
  /** Unsuppressed vulnerabilities at or above this severity are fatal. Default "high". "none": only unsuppressed malware is fatal. */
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
    strict: on(env.FASTVULN_STRICT) || undefined,
    noProjectPolicy: on(env.FASTVULN_NO_PROJECT_POLICY) || undefined,
    schemaVersion: env.FASTVULN_SCHEMA_VERSION === "2" ? 2 : undefined,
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

function describeFinding(r: Result, f: Finding): string {
  const others = [...f.ids.slice(1), ...(f.aliases ?? [])];
  return (
    `${f.kind === "malware" ? "Malicious package" : `Vulnerability (${f.severity})`} in ${r.name}@${r.version}: ${f.ids[0] ?? "unknown"}` +
    (others.length ? ` (also ${others.join(", ")})` : "")
  );
}

function findingSource(f: Finding, schemaVersion: number): string | undefined {
  // V1 predates source fields and reserves this one ID for the feed.
  if (schemaVersion === 1) return f.ids[0] === "AIKIDO-MALWARE" ? "aikido" : "osv";
  return f.source;
}

export async function scan(packages: Bun.Security.Package[], opts: Options = {}): Promise<Bun.Security.Advisory[]> {
  const warn = opts.warn ?? ((m: string) => console.warn(m));
  const seen = new Set<string>();
  const queries: Query[] = [];
  const nonRegistry: string[] = [];
  for (const p of packages) {
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (!isRegistryVersion(p)) {
      // Non-registry specifiers can contain credentials in URLs.
      nonRegistry.push(p.name);
      continue;
    }
    queries.push({ ecosystem: "npm", name: p.name, version: p.version });
  }

  // Even with nothing to query the check runs: it syncs when due and
  // reports a missing or stale database, which must stop the install too.
  const sync = (opts.sync ?? true) ? (opts.syncTimeout ? { timeout: opts.syncTimeout } : true) : undefined;
  const client = new Client({
    ...opts,
    timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onStderr(stderr) {
      opts.onStderr?.(stderr);
      for (const line of stderr.split(/\r?\n/)) {
        if (line.startsWith("fastvuln: suppressed ") || line.startsWith("fastvuln: aikido ") || line.startsWith("aikido: sync failed:")) warn(line);
      }
    },
  });
  const report = await client.check(queries, {
    maxAge: opts.maxAge, strict: opts.strict, noProjectPolicy: opts.noProjectPolicy, schemaVersion: opts.schemaVersion, sync, trigger: "install:bun",
  });
  if (report.sync?.error) warn(`fastvuln: sync failed (${report.sync.error}); checked against the installed database`);
  const failOnStale = opts.failOnStale ?? true;
  try {
    requireDatabase(report, { failOnStale });
  } catch (err) {
    if (err instanceof DatabaseMissingError) {
      // Bun cannot display advisories from a rejected scan. Report the
      // feed hits before returning the same mandatory OSV failure.
      for (const r of report.results) {
        for (const f of r.findings ?? []) {
          if (findingSource(f, report.schema_version) !== "osv") warn(`fastvuln: ${describeFinding(r, f)}`);
        }
      }
    }
    throw err;
  }
  if (report.database.status === "stale") warn(`${new DatabaseStaleError(report.database.age_seconds).message} (FASTVULN_ALLOW_STALE is set)`);

  const unknown = (pkg: string, reason: string) => {
    const message = `fastvuln: unknown verdict for ${pkg} (${reason})`;
    if (opts.strict || report.strict) throw new Error(message);
    warn(message);
  };
  for (const name of nonRegistry) unknown(`npm ${name}`, "non-registry dependency");

  const threshold = opts.fatalSeverity ?? "high";
  const advisories: Bun.Security.Advisory[] = [];
  for (const r of report.results) {
    if (r.verdict === "unknown") {
      unknown(`${r.ecosystem} ${r.name}@${r.version}`, r.reason ?? "unspecified");
    }
    for (const f of r.findings ?? []) {
      const fatal = f.kind === "malware" || (threshold !== "none" && rank[f.severity] >= rank[threshold]);
      const primary = f.ids[0] ?? "unknown";
      const url = findingSource(f, report.schema_version) === "osv" ? `https://osv.dev/vulnerability/${encodeURIComponent(primary)}` : null;
      const description = describeFinding(r, f);
      if (!fatal && opts.interactive === false) {
        warn(`fastvuln: ${description}${url ? ` ${url}` : ""}`);
        continue;
      }
      advisories.push({ level: fatal ? "fatal" : "warn", package: r.name, url, description });
    }
  }
  return advisories;
}
