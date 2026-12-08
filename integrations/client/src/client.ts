import { BinaryNotFoundError, CommandError, DatabaseMissingError, DatabaseStaleError, TimeoutError, UnsupportedOutputError } from "./errors.ts";
import { type Query, type Report, parseReport } from "./report.ts";

/** Runs fastvuln with args and stdin; resolves with its exit code and output. */
export type Runner = (args: string[], stdin?: string) => Promise<{ code: number; stdout: string; stderr: string }>;

export interface SpawnOptions {
  /** Added to the environment the binary inherits. */
  env?: Record<string, string | undefined>;
  /** Kill the binary and throw TimeoutError after this many milliseconds; default no limit. */
  timeoutMs?: number;
}

/** A Runner that spawns the binary. Throws BinaryNotFoundError if it cannot start, TimeoutError if it outlives timeoutMs. */
export const spawnRunner =
  (bin: string, opts: SpawnOptions = {}): Runner =>
  async (args, stdin) => {
    let proc;
    try {
      proc = Bun.spawn([bin, ...args], {
        stdin: stdin === undefined ? "ignore" : new Blob([stdin]),
        stdout: "pipe",
        stderr: "pipe",
        env: opts.env ? { ...process.env, ...opts.env } : undefined,
      });
    } catch (err) {
      throw new BinaryNotFoundError(bin, err);
    }
    let timedOut = false;
    const timer =
      opts.timeoutMs === undefined
        ? undefined
        : setTimeout(() => {
            timedOut = true;
            proc.kill("SIGKILL");
          }, opts.timeoutMs);
    try {
      const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
      if (timedOut) throw new TimeoutError(args, opts.timeoutMs ?? 0);
      return { code, stdout, stderr };
    } finally {
      clearTimeout(timer);
    }
  };

export interface ClientOptions {
  /** fastvuln binary; default `fastvuln` on PATH. */
  bin?: string;
  /** Local database root (`--cache-dir`); default fastvuln's ($FASTVULN_CACHE_DIR, else the user cache dir). */
  cacheDir?: string;
  /** Local database name (`--name`); default fastvuln's ("osv"). */
  name?: string;
  /** Kill a fastvuln run that takes longer than this (TimeoutError); default no limit. */
  timeoutMs?: number;
  /** Replaces spawning the binary: tests, or a remote runner. */
  runner?: Runner;
}

export interface CheckOptions {
  /** A database not confirmed current within this is stale, e.g. "48h" (fastvuln's default). */
  maxAge?: string;
  /** Count an unknown verdict as no answer in exitCode. */
  strict?: boolean;
}

export interface SyncOptions {
  /** OCI stream to sync from, e.g. "ghcr.io/owner/fastvuln-bundle:current"; default fastvuln's public stream. */
  stream?: string;
  /** Skip the network when the last sync reached it less than this ago, e.g. "1h" (the default); "0s" always asks. */
  minInterval?: string;
  /** Download the bundle even if unchanged. */
  force?: boolean;
  /** Build from the OSV dumps instead of a stream. */
  fromOSV?: { ecosystems?: string[] };
}

export type SyncOutcome = "skipped" | "unchanged" | "verified" | "installed";

/** What sync left installed (localdb.State). */
export interface DatabaseState {
  outcome: SyncOutcome;
  origin: string;
  source: string;
  bundle_sha256: string;
  shards: string[];
  built_at: string;
  verified_at: string;
  checked_at: string;
  /** Set while the last sync failed: when, and why. */
  failed_at?: string;
  last_error?: string;
}

/** Turns the database status of a report into errors, for callers that must not answer from a missing or stale database. */
export function requireDatabase(report: Report, opts: { failOnStale?: boolean } = {}): void {
  if (report.database.status === "missing") throw new DatabaseMissingError();
  if (report.database.status === "stale" && opts.failOnStale) throw new DatabaseStaleError(report.database.age_seconds);
}

/**
 * Drives the fastvuln binary. check and scan resolve with the report
 * whatever the verdicts and database status (see requireDatabase and
 * exitCode); they throw only when fastvuln gave no report.
 */
export class Client {
  readonly #run: Runner;
  readonly #dbArgs: string[];

  constructor(opts: ClientOptions = {}) {
    this.#run = opts.runner ?? spawnRunner(opts.bin ?? "fastvuln", { timeoutMs: opts.timeoutMs });
    this.#dbArgs = [...(opts.cacheDir ? ["--cache-dir", opts.cacheDir] : []), ...(opts.name ? ["--name", opts.name] : [])];
  }

  /** Checks package versions. An empty list resolves without running fastvuln. */
  async check(queries: Query[], opts: CheckOptions = {}): Promise<Report | undefined> {
    if (queries.length === 0) return undefined;
    const args = ["check", "--stdin", ...this.#dbArgs, ...reportArgs(opts)];
    return this.#report(args, JSON.stringify(queries));
  }

  /** Checks every pinned package of every lockfile under dir. */
  async scan(dir: string, opts: CheckOptions = {}): Promise<Report> {
    return this.#report(["scan", "--json", ...this.#dbArgs, ...reportArgs(opts), dir]);
  }

  /** Brings the local database up to date. On failure the previous database stays installed. */
  async sync(opts: SyncOptions = {}): Promise<DatabaseState> {
    const args = ["sync", "--json", ...this.#dbArgs];
    if (opts.fromOSV) {
      args.push("--from-osv");
      if (opts.fromOSV.ecosystems?.length) args.push("--ecosystems", opts.fromOSV.ecosystems.join(","));
    } else {
      if (opts.stream) args.push("--oci", opts.stream);
      if (opts.minInterval) args.push("--min-interval", opts.minInterval);
      if (opts.force) args.push("--force");
    }
    const { code, stdout, stderr } = await this.#run(args);
    if (code !== 0) throw new CommandError(args, code, stderr);
    try {
      return JSON.parse(stdout) as DatabaseState;
    } catch {
      throw new UnsupportedOutputError(`fastvuln sync --json: not JSON: ${stdout.slice(0, 200)}`);
    }
  }

  async #report(args: string[], stdin?: string): Promise<Report> {
    const { code, stdout, stderr } = await this.#run(args, stdin);
    let parsed: unknown;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      // Exit 0, 1 and 2 always print a report; anything else is a failure.
      throw new CommandError(args, code, stderr);
    }
    return parseReport(parsed);
  }
}

function reportArgs(opts: CheckOptions): string[] {
  return [...(opts.maxAge ? ["--max-age", opts.maxAge] : []), ...(opts.strict ? ["--strict"] : [])];
}
