import { optionsFromEnv, scan } from "./scanner.ts";

export { scan, optionsFromEnv, isRegistryVersion, spawnRunner } from "./scanner.ts";
export type { CheckReport, Options, Runner } from "./scanner.ts";

/** The scanner Bun loads from `[install.security] scanner` in bunfig.toml. */
export const scanner: Bun.Security.Scanner = {
  version: "1",
  scan: ({ packages }) => scan(packages, optionsFromEnv(process.env)),
};
