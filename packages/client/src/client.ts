import { BinaryNotFoundError, CommandError, DatabaseMissingError, DatabaseStaleError, TimeoutError, UnsupportedOutputError } from "./errors.ts";
import { type Query, type Report, type SchemaVersion, hasOSVCoverage, parseReport } from "./report.ts";

/** Per-run options a Runner honours. */
export interface RunOptions {
  /** Stop the run and throw TimeoutError after this many milliseconds; unset or <= 0 means no limit. */
  timeoutMs?: number;
}

/** Runs fastvuln with args and stdin; resolves with its exit code and output. */
export type Runner = (args: string[], stdin?: string, opts?: RunOptions) => Promise<{ code: number; stdout: string; stderr: string }>;

export interface SpawnOptions {
  /** Added to the environment the binary inherits. */
  env?: Record<string, string | undefined>;
}

/** A Runner that spawns the binary. Throws BinaryNotFoundError if it cannot start, TimeoutError if it outlives timeoutMs. */
export const spawnRunner =
  (bin: string, opts: SpawnOptions = {}): Runner =>
  async (args, stdin, run = {}) => {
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
    const work = Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    const timeoutMs = run.timeoutMs;
    if (timeoutMs === undefined || !(timeoutMs > 0)) {
      const [stdout, stderr, code] = await work;
      return { code, stdout, stderr };
    }
    // Race the run against the clock rather than waiting for the pipes to
    // close after a kill: a wrapper script's child can hold them open.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expired = new Promise<"expired">((resolve) => {
      timer = setTimeout(() => resolve("expired"), timeoutMs);
    });
    try {
      const done = await Promise.race([work, expired]);
      if (done !== "expired") {
        const [stdout, stderr, code] = done;
        return { code, stdout, stderr };
      }
    } finally {
      clearTimeout(timer);
    }
    proc.kill("SIGKILL");
    proc.unref();
    work.catch(() => {});
    throw new TimeoutError(args, timeoutMs);
  };

export interface ClientOptions {
  /** fastvuln binary; default `fastvuln` on PATH. */
  bin?: string;
  /** Local database root (`--cache-dir`); default fastvuln's ($FASTVULN_CACHE_DIR, else the user cache dir). */
  cacheDir?: string;
  /** Local database name (`--name`); default fastvuln's ("osv"). */
  name?: string;
  /** Stop a check or scan that takes longer than this (TimeoutError); default no limit. sync takes its own. */
  timeoutMs?: number;
  /** Replaces spawning the binary: tests, or a remote runner. */
  runner?: Runner;
  /** Receives stderr when check or scan returns a valid report. */
  onStderr?: (stderr: string) => void;
}

export interface CheckOptions {
  /** Select report v2 for source coverage and exception audit. Defaults to v1. */
  schemaVersion?: SchemaVersion;
  /** A database not confirmed current within this is stale, e.g. "1h"; default fastvuln's (2h). */
  maxAge?: string;
  /** Count an unknown verdict as no answer in exitCode. */
  strict?: boolean;
  /** Skip project policy discovery while keeping machine policy. */
  noProjectPolicy?: boolean;
  /**
   * Sync first when it is due (no database, a stale one, or a last poll
   * older than `after`, default 10m), within `timeout` (default 20s). A
   * failed sync is reported in Report.sync; the check still answers from the
   * installed database, and its freshness decides the exit code.
   */
  sync?: boolean | { timeout?: string; after?: string; stream?: string };
  /** Who runs the check, for fastvuln's metrics log (`--trigger`), e.g. "install:bun"; default $FASTVULN_TRIGGER, else "cli". */
  trigger?: string;
}

export interface SyncOptions {
  /** OCI stream to sync from, e.g. "ghcr.io/owner/fastvuln-bundle:current"; default fastvuln's public stream. */
  stream?: string;
  /** Skip the network when the last sync reached it less than this ago, e.g. "1h" (the default); "0s" always asks. */
  minInterval?: string;
  /** Download the bundle even if unchanged. */
  force?: boolean;
  /** Stop the sync after this many milliseconds (TimeoutError); default no limit. A download can take minutes. */
  timeoutMs?: number;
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
  const lacking = [...new Set(report.results.filter((r) => r.reason === "no_database").map((r) => r.ecosystem))];
  if (lacking.length > 0) throw new DatabaseMissingError(lacking.sort());
  if (!hasOSVCoverage(report)) throw new DatabaseMissingError();
  if (report.database.status === "stale" && opts.failOnStale) throw new DatabaseStaleError(report.database.age_seconds);
}

/**
 * Drives the fastvuln binary. check and scan resolve with the report
 * whatever the verdicts and database status (see requireDatabase and
 * exitCode); they throw only when fastvuln gave no report.
 */
export class Client {
  readonly #run: Runner;
  readonly #timeoutMs: number | undefined;
  readonly #dbArgs: string[];
  readonly #onStderr: ClientOptions["onStderr"];

  constructor(opts: ClientOptions = {}) {
    this.#run = opts.runner ?? spawnRunner(opts.bin ?? "fastvuln");
    this.#timeoutMs = opts.timeoutMs;
    this.#onStderr = opts.onStderr;
    this.#dbArgs = [...(opts.cacheDir ? ["--cache-dir", opts.cacheDir] : []), ...(opts.name ? ["--name", opts.name] : [])];
  }

  /** Checks package versions. An empty list still reports the database (and syncs it, with sync). */
  async check(queries: Query[], opts: CheckOptions = {}): Promise<Report> {
    const args = ["check", "--stdin", ...this.#dbArgs, ...reportArgs(opts)];
    return this.#report(args, opts.schemaVersion, JSON.stringify(queries));
  }

  /** Checks every pinned package of every lockfile under dir. */
  async scan(dir: string, opts: CheckOptions = {}): Promise<Report> {
    return this.#report(["scan", "--json", ...this.#dbArgs, ...reportArgs(opts), dir], opts.schemaVersion);
  }

  /** Brings the local database up to date. On failure the previous database stays installed. */
  async sync(opts: SyncOptions = {}): Promise<DatabaseState> {
    const args = ["sync", "--json", ...this.#dbArgs];
    if (opts.fromOSV) {
      args.push("--from", "osv");
      if (opts.fromOSV.ecosystems?.length) args.push("--ecosystems", opts.fromOSV.ecosystems.join(","));
    } else {
      if (opts.stream) args.push("--oci", opts.stream);
      if (opts.minInterval) args.push("--min-interval", opts.minInterval);
      if (opts.force) args.push("--force");
    }
    const { code, stdout, stderr } = await this.#run(args, undefined, { timeoutMs: opts.timeoutMs });
    if (code !== 0) throw new CommandError(args, code, stderr);
    try {
      return JSON.parse(stdout) as DatabaseState;
    } catch {
      throw new UnsupportedOutputError(`fastvuln sync --json: not JSON: ${stdout.slice(0, 200)}`);
    }
  }

  async #report(args: string[], expected?: SchemaVersion, stdin?: string): Promise<Report> {
    const { code, stdout, stderr } = await this.#run(args, stdin, { timeoutMs: this.#timeoutMs });
    let parsed: unknown;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      // A command that could not produce a report explains why on stderr.
      throw new CommandError(args, code, stderr);
    }
    const report = parseReport(parsed);
    if (expected !== undefined && report.schema_version !== expected) {
      throw new UnsupportedOutputError(`fastvuln report: requested schema_version ${expected}, got ${report.schema_version}`);
    }
    if (stderr) this.#onStderr?.(stderr);
    return report;
  }
}

function reportArgs(opts: CheckOptions): string[] {
  const args = [...(opts.maxAge ? ["--max-age", opts.maxAge] : []), ...(opts.strict ? ["--strict"] : [])];
  if (opts.schemaVersion !== undefined) args.push("--schema-version", String(opts.schemaVersion));
  if (opts.noProjectPolicy) args.push("--no-project-policy");
  if (opts.trigger) args.push("--trigger", opts.trigger);
  if (opts.sync) {
    const s = opts.sync === true ? {} : opts.sync;
    args.push("--sync");
    if (s.timeout) args.push("--sync-timeout", s.timeout);
    if (s.after) args.push("--sync-after", s.after);
    if (s.stream) args.push("--oci", s.stream);
  }
  return args;
}
