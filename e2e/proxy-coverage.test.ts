import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { coverageNote, coverageDocument, verifyInstalledYarn } from "./proxy-coverage";

test("Yarn's download client has no NO_PROXY case", () => {
  expect(coverageNote("yarn", "NO_PROXY bypass")).toBe("Not applicable (Yarn ignores NO_PROXY)");
  expect(coverageNote("pnpm", "NO_PROXY bypass")).toBeUndefined();
});

test("the generated matrix rejects stale published content", () => {
  const before = "<!-- proxy-coverage:start -->\n\nold\n\n<!-- proxy-coverage:end -->\n";
  expect(() => coverageDocument("guide", before, "new\n", false)).toThrow(/stale/);
  const after = coverageDocument("guide", before, "new\n", true);
  expect(after).toBe("<!-- proxy-coverage:start -->\n\nnew\n\n<!-- proxy-coverage:end -->\n");
  expect(coverageDocument("guide", after, "new\n", false)).toBe(after);
});

test("Yarn must already be available without Corepack networking", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fastvuln-yarn-probe-"));
  try {
    const bin = join(dir, "yarn");
    writeFileSync(bin, "#!/usr/bin/env node\n/* fixture installed Yarn */\n");
    const calls: { args: string[]; network?: string }[] = [];
    await verifyInstalledYarn(bin, dir, { COREPACK_ENABLE_NETWORK: "1" }, async (args, opts) => {
      calls.push({ args, network: opts?.env?.COREPACK_ENABLE_NETWORK });
      return { code: 0, stdout: "4.12.0\n", out: "4.12.0\n", ms: 0 };
    });
    expect(calls).toEqual([{ args: [bin, "--version"], network: "0" }]);
    await expect(verifyInstalledYarn(bin, dir, {},
      async () => ({ code: 1, stdout: "", out: "missing", ms: 0 }))).rejects.toThrow(/preinstall Yarn 4/);

    writeFileSync(bin, "#!/usr/bin/env node\nrequire('./lib/corepack.cjs').runMain(['yarn']);\n");
    await expect(verifyInstalledYarn(bin, dir, {}, async () => {
      throw new Error("the Corepack shim must not execute");
    })).rejects.toThrow(/Corepack launcher/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
