/** Base class of every error this package throws: catch it to catch them all. */
export class FastvulnError extends Error {
  override name = "FastvulnError";
}

/** The fastvuln binary could not be started. */
export class BinaryNotFoundError extends FastvulnError {
  override name = "BinaryNotFoundError";
  constructor(readonly bin: string, cause: unknown) {
    super(`fastvuln: cannot run ${bin} (${cause instanceof Error ? cause.message : String(cause)}); install fastvuln, or pass its path as new Client({ bin }) (the Bun scanner reads FASTVULN_BIN)`, { cause });
  }
}

/** No local database: run sync first. Thrown by requireDatabase. */
export class DatabaseMissingError extends FastvulnError {
  override name = "DatabaseMissingError";
  /** The ecosystems the database lacks; empty when there is no database at all. */
  readonly ecosystems: string[];
  constructor(ecosystems: string[] = []) {
    super(
      ecosystems.length === 0
        ? "fastvuln: no local vulnerability database; run `fastvuln sync`"
        : `fastvuln: the local database has no ${ecosystems.join(", ")} data; sync a database that includes ${ecosystems.length === 1 ? "it" : "them"}`,
    );
    this.ecosystems = ecosystems;
  }
}

/** The database was last confirmed current longer ago than its max age. Thrown by requireDatabase with failOnStale. */
export class DatabaseStaleError extends FastvulnError {
  override name = "DatabaseStaleError";
  constructor(readonly ageSeconds: number | undefined) {
    super(`fastvuln: vulnerability database is stale (verified ${formatAge(ageSeconds)} ago); run \`fastvuln sync\``);
  }
}

/** fastvuln printed something this client cannot read: a newer schema, or not a report at all. */
export class UnsupportedOutputError extends FastvulnError {
  override name = "UnsupportedOutputError";
}

/** fastvuln exited with an error instead of an answer. */
export class CommandError extends FastvulnError {
  override name = "CommandError";
  constructor(
    readonly args: string[],
    readonly exitCode: number,
    readonly stderr: string,
  ) {
    super(`fastvuln ${args[0] ?? ""} failed (exit ${exitCode}): ${stderr.trim() || "no output"}`);
  }
}

/** fastvuln ran longer than the client's timeoutMs and was killed. */
export class TimeoutError extends FastvulnError {
  override name = "TimeoutError";
  constructor(
    readonly args: string[],
    readonly timeoutMs: number,
  ) {
    super(`fastvuln ${args[0] ?? ""} did not finish within ${timeoutMs}ms and was stopped`);
  }
}

export function formatAge(seconds: number | undefined): string {
  if (seconds === undefined) return "an unknown time";
  if (seconds < 7200) return `${Math.round(seconds / 60)}m`;
  return `${Math.round(seconds / 3600)}h`;
}
