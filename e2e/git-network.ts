import { existsSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { devNull } from "node:os";
import { join } from "node:path";

// Restrict Git transports to its built-in file transport and this guarded
// HTTPS helper. Keep the distribution's local submodule helpers for clones.
export function installGitNetworkGuard(work: string, execPath: string, violation: string) {
  const https = join(execPath, "git-remote-https");
  if (!existsSync(https)) throw new Error("E2E requires Git's HTTPS helper");
  const helpers = join(work, "git-helpers");
  mkdirSync(helpers);
  const bunfig = join(helpers, "bunfig.toml");
  writeFileSync(bunfig, "");
  for (const name of ["git-submodule", "git-sh-setup", "git-sh-i18n"]) {
    const source = join(execPath, name);
    if (existsSync(source)) symlinkSync(source, join(helpers, name));
  }
  writeFileSync(join(helpers, "git-remote-https"), `#!/bin/sh
unset BUN_OPTIONS
export FASTVULN_E2E_GIT_CWD="$PWD"
export HOME="$GIT_EXEC_PATH" XDG_CONFIG_HOME="$GIT_EXEC_PATH"
exec "$FASTVULN_E2E_BUN" --no-env-file --cwd="$GIT_EXEC_PATH" \\
  --config="$FASTVULN_E2E_BUNFIG" "$FASTVULN_E2E_GIT_GUARD" "$@"
`, { mode: 0o700 });
  return {
    GIT_EXEC_PATH: helpers,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: devNull,
    GIT_ALLOW_PROTOCOL: "file:https",
    GIT_TERMINAL_PROMPT: "0",
    FASTVULN_E2E_BUN: process.execPath,
    FASTVULN_E2E_BUNFIG: bunfig,
    FASTVULN_E2E_GIT_GUARD: import.meta.path,
    FASTVULN_E2E_GIT_HTTPS: https,
    FASTVULN_E2E_NETWORK_VIOLATION: violation,
  };
}

if (import.meta.main) {
  const [name, remote] = process.argv.slice(2);
  const url = URL.parse(remote ?? "");
  if (url?.protocol !== "https:" || url.hostname !== "127.0.0.1" ||
      !url.port || url.username || url.password) {
    const message = "test network guard blocked a non-loopback request";
    writeFileSync(process.env.FASTVULN_E2E_NETWORK_VIOLATION!, message + "\n");
    console.error(message);
    process.exit(1);
  }
  // Do not let the real helper follow a redirect or route through a proxy.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    !/^(?:(?:HTTP|HTTPS|ALL|NO)_PROXY|GIT_CONFIG_.*)$/i.test(key)));
  const child = Bun.spawn([process.env.FASTVULN_E2E_GIT_HTTPS!, name!, url.href], {
    cwd: process.env.FASTVULN_E2E_GIT_CWD,
    stdin: "inherit", stdout: "inherit", stderr: "inherit",
    env: {
      ...env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: devNull,
      GIT_CONFIG_COUNT: "2",
      GIT_CONFIG_KEY_0: "http.followRedirects", GIT_CONFIG_VALUE_0: "false",
      GIT_CONFIG_KEY_1: "http.proxy", GIT_CONFIG_VALUE_1: "",
      NO_PROXY: "*", no_proxy: "*",
    },
  });
  process.exit(await child.exited);
}
