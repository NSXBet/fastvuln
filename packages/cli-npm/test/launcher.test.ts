import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const launcher = join(import.meta.dir, "../bin/fastvuln.cjs");
const tmp = mkdtempSync(join(tmpdir(), "fastvuln-launcher-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function install(withPlatform: boolean): string {
  const root = mkdtempSync(join(tmp, "case-"));
  const main = join(root, "node_modules/fastvuln/bin");
  mkdirSync(main, { recursive: true });
  copyFileSync(launcher, join(main, "fastvuln.cjs"));
  if (withPlatform) {
    const pkg = join(root, `node_modules/@nsxbet/fastvuln-${process.platform}-${process.arch}`);
    mkdirSync(join(pkg, "bin"), { recursive: true });
    writeFileSync(join(pkg, "package.json"), "{}");
    const bin = join(pkg, "bin/fastvuln");
    writeFileSync(bin, '#!/bin/sh\necho "args:$*"\nexit 7\n');
    chmodSync(bin, 0o755);
  }
  return join(main, "fastvuln.cjs");
}

const runtimes: [string, string][] = [["bun", process.execPath]];
if (Bun.which("node")) runtimes.push(["node", Bun.which("node") as string]);

describe.skipIf(process.platform === "win32")("launcher", () => {
  for (const [name, exe] of runtimes) {
    test(`passes args and exit code through (${name})`, () => {
      const r = Bun.spawnSync([exe, install(true), "scan", "--strict", "."]);
      expect(r.stdout.toString().trim()).toBe("args:scan --strict .");
      expect(r.exitCode).toBe(7);
    });

    test(`fails clearly without the platform package (${name})`, () => {
      const r = Bun.spawnSync([exe, install(false), "scan"]);
      expect(r.exitCode).toBe(1);
      const err = r.stderr.toString();
      expect(err).toContain("@nsxbet/fastvuln-");
      expect(err).toContain("--omit=optional");
    });
  }
});
