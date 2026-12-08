import { optionsFromEnv, scan } from "./scanner.ts";

export { isRegistryVersion, optionsFromEnv, scan } from "./scanner.ts";
export type { Options } from "./scanner.ts";

/** The scanner Bun loads from `[install.security] scanner` in bunfig.toml. */
export const scanner: Bun.Security.Scanner = {
  version: "1",
  // Without a terminal Bun cancels an install over a "warn" advisory it
  // cannot ask about: below the fatal threshold, only print it there.
  scan: ({ packages }) => scan(packages, { ...optionsFromEnv(process.env), interactive: process.stdin.isTTY === true }),
};
