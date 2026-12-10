// Typed client for the fastvuln CLI: check package versions and lockfiles
// against the local vulnerability and malware database, and keep it synced.

export { Client, requireDatabase, spawnRunner } from "./client.ts";
export type { CheckOptions, ClientOptions, DatabaseState, RunOptions, Runner, SpawnOptions, SyncOptions, SyncOutcome } from "./client.ts";
export { BinaryNotFoundError, CommandError, DatabaseMissingError, DatabaseStaleError, FastvulnError, TimeoutError, UnsupportedOutputError, formatAge } from "./errors.ts";
export { ExitCode, SCHEMA_VERSION, exitCode, parseReport } from "./report.ts";
export type { Database, DatabaseStatus, Finding, Kind, PolicyException, Query, Reason, Report, Result, SchemaVersion, Severity, Skip, SkipReason, SourceHealth, Summary, SuppressedFinding, Verdict } from "./report.ts";
