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
    const fromConfig = join(work, "config-ran");
    const fromOptions = join(work, "options-ran");
    const fromHome = join(work, "home-ran");
    const home = join(work, "home");
    mkdirSync(helpers);
    mkdirSync(home);
    writeFileSync(join(work, "project-preload.ts"), `Bun.write(${JSON.stringify(fromConfig)}, "ran");`);
    writeFileSync(join(work, "option-preload.ts"), `Bun.write(${JSON.stringify(fromOptions)}, "ran");`);
    writeFileSync(join(home, "home-preload.ts"), `Bun.write(${JSON.stringify(fromHome)}, "ran");`);
    writeFileSync(join(work, "bunfig.toml"), 'preload = ["./project-preload.ts"]\n');
    writeFileSync(join(home, ".bunfig.toml"), 'preload = ["./home-preload.ts"]\n');
    writeFileSync(join(work, ".env"), "FROM_GIT_DOTENV=unexpected\n");
    // Fake the real helper. No socket is opened even on a regression.
    writeFileSync(join(helpers, "git-remote-https"), `#!/bin/sh
{
  printf '%s\n' "$2" "$GIT_CONFIG_KEY_0=$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_KEY_1=$GIT_CONFIG_VALUE_1"
  printenv HTTPS_PROXY || printf '%s\n' unset
  printenv FROM_GIT_DOTENV || printf '%s\n' unset
} > "$CALLED"
exit 7
`, { mode: 0o700 });
    const guard = installGitNetworkGuard(work, helpers, violation);
    const run = (options: string[], url: string) => Bun.spawnSync(["git", ...options, "ls-remote", url], {
      cwd: work, env: {
        ...childEnvironment(process.env), ...guard, CALLED: called,
        HOME: home, XDG_CONFIG_HOME: home,
        BUN_OPTIONS: "--preload=" + join(work, "option-preload.ts"),
        HTTPS_PROXY: "https://example.invalid",
      },
    });
    const url = "https://127.0.0.1:12345/dependency.git";
    const reject = run(["-c", "url.https://example.invalid/.insteadOf=https://127.0.0.1:12345/"], url);
    expect(reject.exitCode).not.toBe(0);
    expect(reject.stderr.toString()).toContain("blocked a non-loopback request");
    expect(readFileSync(violation, "utf8")).toContain("blocked a non-loopback request");
    expect(existsSync(called)).toBe(false);
    expect(existsSync(fromConfig)).toBe(false);
    expect(existsSync(fromOptions)).toBe(false);
    expect(existsSync(fromHome)).toBe(false);

    rmSync(violation);
    const allow = run([], url);
    expect(allow.exitCode).not.toBe(0); // The fake delegate exits instead of speaking Git.
    expect(readFileSync(called, "utf8").split("\n")).toEqual([
      url, "http.followRedirects=false", "http.proxy=", "unset", "unset", "",
    ]);
    expect(existsSync(violation)).toBe(false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
