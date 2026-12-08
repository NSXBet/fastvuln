// Maps Bun's install-time package list onto `fastvuln check --stdin --json`
// (output schema: docs/schema/check-output.v1.json) and its findings onto
// Bun security advisories.

export type Kind = "malware" | "vuln";
export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export interface CheckFinding {
  ids: string[];
  kind: Kind;
  severity: Severity;
  aliases?: string[];
}

export interface CheckResult {
  ecosystem: string;
  name: string;
  version: string;
  verdict: "vulnerable" | "not_vulnerable" | "unknown";
  reason?: string;
  findings?: CheckFinding[];
}

export interface CheckReport {
  schema_version: number;
  database: {
    status: "fresh" | "stale" | "missing";
    verified_at?: string;
    age_seconds?: number;
    max_age_seconds: number;
  };
  results: CheckResult[];
  summary: { queries: number; vulnerable: number; malware: number; unknown: number };
}

/** Runs fastvuln with the given args and stdin; resolves with its exit code and output. */
export type Runner = (args: string[], stdin: string) => Promise<{ code: number; stdout: string; stderr: string }>;

export interface Options {
  /** fastvuln binary; default $FASTVULN_BIN, else `fastvuln` on PATH. */
  bin?: string;
  /** `--max-age` passed to check, e.g. "48h"; default $FASTVULN_MAX_AGE, else fastvuln's default. */
  maxAge?: string;
  /** Vulnerabilities at or above this severity are fatal; below it they warn. "none" (default): every vulnerability warns. Malware is always fatal. */
  fatalSeverity?: Severity | "none";
  /** Stop the install when the database is stale (default: report what it finds and print a warning). */
  failOnStale?: boolean;
  runner?: Runner;
  warn?: (message: string) => void;
}

const rank: Record<Severity, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Options from the environment, for the scanner Bun loads. */
export function optionsFromEnv(env: Record<string, string | undefined>): Options {
  const fatal = env.FASTVULN_FATAL_SEVERITY;
  return {
    bin: env.FASTVULN_BIN || undefined,
    maxAge: env.FASTVULN_MAX_AGE || undefined,
    fatalSeverity: fatal && (fatal === "none" || fatal in rank) ? (fatal as Severity | "none") : undefined,
    failOnStale: env.FASTVULN_FAIL_ON_STALE === "1" || env.FASTVULN_FAIL_ON_STALE === "true",
  };
}

export const spawnRunner =
  (bin: string): Runner =>
  async (args, stdin) => {
    let proc;
    try {
      proc = Bun.spawn([bin, ...args], { stdin: new Blob([stdin]), stdout: "pipe", stderr: "pipe" });
    } catch (err) {
      throw new Error(`fastvuln: cannot run ${bin} (${(err as Error).message}); install fastvuln or set FASTVULN_BIN`);
    }
    const [stdout, stderr, code] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { code, stdout, stderr };
  };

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
  const queries: { ecosystem: string; name: string; version: string }[] = [];
  for (const p of packages) {
    const key = `${p.name}@${p.version}`;
    if (!isRegistryVersion(p) || seen.has(key)) continue;
    seen.add(key);
    queries.push({ ecosystem: "npm", name: p.name, version: p.version });
  }
  if (queries.length === 0) return [];

  const args = ["check", "--stdin"];
  if (opts.maxAge) args.push("--max-age", opts.maxAge);
  const run = opts.runner ?? spawnRunner(opts.bin ?? "fastvuln");
  const { code, stdout, stderr } = await run(args, JSON.stringify(queries));

  let report: CheckReport;
  try {
    report = JSON.parse(stdout) as CheckReport;
  } catch {
    throw new Error(`fastvuln check failed (exit ${code}): ${stderr.trim() || "no output"}`);
  }
  if (report.schema_version !== 1) {
    throw new Error(`fastvuln check output schema ${report.schema_version} is not supported (want 1); update fastvuln-bun-scanner`);
  }
  if (report.database.status === "missing") {
    throw new Error("fastvuln: no local vulnerability database; run `fastvuln sync`");
  }
  if (report.database.status === "stale") {
    const age = report.database.age_seconds === undefined ? "unknown" : `${Math.round(report.database.age_seconds / 3600)}h`;
    const msg = `fastvuln: vulnerability database is stale (verified ${age} ago); run \`fastvuln sync\``;
    if (opts.failOnStale) throw new Error(msg);
    warn(msg);
  }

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
