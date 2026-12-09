import { expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { childEnvironment } from "./child-env";
import { installGitNetworkGuard } from "./git-network";

test("Git checks the rewritten HTTPS destination before running its helper", () => {
  const work = mkdtempSync(join(tmpdir(), "fastvuln-git-guard-"));
  try {
    const helpers = join(work, "real-helpers");
    const violation = join(work, "violation");
    const called = join(work, "called");
    mkdirSync(helpers);
    // Fake the real helper. No socket is opened even on a regression.
    writeFileSync(join(helpers, "git-remote-https"), `#!/bin/sh
{
  printf '%s\n' "$2" "$GIT_CONFIG_KEY_0=$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_KEY_1=$GIT_CONFIG_VALUE_1"
  printenv HTTPS_PROXY || printf '%s\n' unset
} > "$CALLED"
exit 7
`, { mode: 0o700 });
    const guard = installGitNetworkGuard(work, helpers, violation);
    const run = (options: string[], url: string) => Bun.spawnSync(["git", ...options, "ls-remote", url], {
      cwd: work, env: {
        ...childEnvironment(process.env), ...guard, CALLED: called,
        HTTPS_PROXY: "https://example.invalid",
      },
    });
    const url = "https://127.0.0.1:12345/dependency.git";
    const reject = run(["-c", "url.https://example.invalid/.insteadOf=https://127.0.0.1:12345/"], url);
    expect(reject.exitCode).not.toBe(0);
    expect(readFileSync(violation, "utf8")).toContain("blocked a non-loopback request");
    expect(existsSync(called)).toBe(false);

    rmSync(violation);
    const allow = run([], url);
    expect(allow.exitCode).not.toBe(0); // The fake delegate exits instead of speaking Git.
    expect(readFileSync(called, "utf8").split("\n")).toEqual([
      url, "http.followRedirects=false", "http.proxy=", "unset", "",
    ]);
    expect(existsSync(violation)).toBe(false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
