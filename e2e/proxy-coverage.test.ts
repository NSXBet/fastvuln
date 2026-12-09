import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { coverageNote, coverageDocument, coverageModes, hasInstallProxyVerdict, verifyInstalledYarn } from "./proxy-coverage";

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

test("the same mandatory TLS gate tests actual Node, Bun and Poetry trust", () => {
  const mise = readFileSync(join(import.meta.dir, "..", "mise.toml"), "utf8");
  const command = mise.split("\n").find((line) =>
    line.includes("FASTVULN_REQUIRE_CLIENTS=all") && line.includes("TestClientsEnforceTheNameConstraints"));
  expect(command).toContain("TestRealNodeAndBunRootsDoNotWidenToTheSystem");
  expect(command).toContain("TestPoetryUsesRequestsRuntimeBundleForBothTLSHops");
});

test("Python explicit sources exercise two separate modes and both protections together", () => {
  for (const tool of ["pip", "uv"] as const) {
    for (const scenario of ["Direct tarball / wheel URL", "Git dependency"] as const) {
      expect(coverageModes(tool, scenario)).toEqual(["proxy", "hook", "combined"]);
    }
    expect(coverageModes(tool, "Lockfile install")).toEqual(["proxy", "hook"]);
  }
  expect(coverageModes("uvx", "Git dependency")).toEqual(["proxy", "hook", "combined"]);
  expect(coverageModes("npx", "Direct tarball / wheel URL")).toEqual(["proxy", "hook", "combined"]);
});

test("a pre-check refusal only proves combined coverage with a started proxy event", () => {
  for (const tool of ["pip", "uv"] as const) {
    const trigger = `install:${tool}`;
    const started = { trigger, proxy_verdict: "no_refusal" };
    expect(hasInstallProxyVerdict([{ trigger }], tool, "no_refusal")).toBe(false);
    expect(hasInstallProxyVerdict([{ trigger, proxy_verdict: "no_answer" }], tool, "no_refusal")).toBe(false);
    expect(hasInstallProxyVerdict([started, started], tool, "no_refusal")).toBe(false);
    expect(hasInstallProxyVerdict([started], tool, "no_refusal")).toBe(true);
  }
});
