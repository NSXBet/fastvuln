import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "../scripts/build.ts";

const tmp = mkdtempSync(join(tmpdir(), "fastvuln-build-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const combos = [
  ["linux", "amd64"],
  ["linux", "arm64"],
  ["darwin", "amd64"],
  ["darwin", "arm64"],
  ["windows", "amd64"],
  ["windows", "arm64"],
] as const;

function fakeRepo(skip?: string): { root: string; dist: string } {
  const root = mkdtempSync(join(tmp, "repo-"));
  const dist = join(root, "dist");
  writeFileSync(join(root, "LICENSE"), "MIT test license\n");
  const artifacts: unknown[] = [];
  for (const [goos, goarch] of combos) {
    for (const id of ["fastvuln", "fastvuln-build"]) {
      const exe = goos === "windows" ? "fastvuln.exe" : "fastvuln";
      const rel = `dist/${id}_${goos}_${goarch}/${exe}`;
      mkdirSync(join(root, rel, ".."), { recursive: true });
      writeFileSync(join(root, rel), `${id}-${goos}-${goarch}`, { mode: 0o644 });
      if (id === "fastvuln" && `${goos}/${goarch}` === skip) continue;
      artifacts.push({ name: exe, path: rel, goos, goarch, type: "Binary", extra: { ID: id, Binary: "fastvuln" } });
    }
  }
  artifacts.push({ name: "x.tar.gz", path: "dist/x.tar.gz", type: "Archive", extra: { ID: "fastvuln" } });
  writeFileSync(join(dist, "artifacts.json"), JSON.stringify(artifacts));
  return { root, dist };
}

describe("build", () => {
  test("writes six platform packages and the main package last", () => {
    const { root, dist } = fakeRepo();
    const out = join(root, "dist/npm");
    const dirs = build({ version: "1.2.3", dist, out, root });

    expect(dirs).toHaveLength(7);
    expect(dirs[6]).toBe(join(out, "fastvuln"));

    const linux = JSON.parse(readFileSync(join(out, "@nsxbet/fastvuln-linux-x64/package.json"), "utf8"));
    expect(linux).toMatchObject({ name: "@nsxbet/fastvuln-linux-x64", version: "1.2.3", os: ["linux"], cpu: ["x64"] });
    expect(readFileSync(join(out, "@nsxbet/fastvuln-linux-x64/bin/fastvuln"), "utf8")).toBe("fastvuln-linux-amd64");
    if (process.platform !== "win32") {
      expect(statSync(join(out, "@nsxbet/fastvuln-linux-x64/bin/fastvuln")).mode & 0o111).toBe(0o111);
    }

    const win = JSON.parse(readFileSync(join(out, "@nsxbet/fastvuln-win32-arm64/package.json"), "utf8"));
    expect(win).toMatchObject({ os: ["win32"], cpu: ["arm64"] });
    expect(existsSync(join(out, "@nsxbet/fastvuln-win32-arm64/bin/fastvuln.exe"))).toBe(true);
    expect(existsSync(join(out, "@nsxbet/fastvuln-win32-arm64/LICENSE"))).toBe(true);

    const main = JSON.parse(readFileSync(join(out, "fastvuln/package.json"), "utf8"));
    expect(main.version).toBe("1.2.3");
    expect(main.scripts).toBeUndefined();
    expect(main.name).toBe("fastvuln");
    expect(main.private).toBeUndefined();
    expect(Object.keys(main.optionalDependencies)).toHaveLength(6);
    for (const v of Object.values(main.optionalDependencies)) expect(v).toBe("1.2.3");
    expect(existsSync(join(out, "fastvuln/bin/fastvuln.cjs"))).toBe(true);
    expect(existsSync(join(out, "fastvuln/README.md"))).toBe(true);
    expect(existsSync(join(out, "fastvuln/LICENSE"))).toBe(true);
  });

  test("throws when a platform is missing", () => {
    const { root, dist } = fakeRepo("darwin/arm64");
    expect(() => build({ version: "1.2.3", dist, out: join(root, "o"), root })).toThrow(/darwin-arm64/);
  });

  test("throws on a bad version", () => {
    const { root, dist } = fakeRepo();
    expect(() => build({ version: "latest", dist, out: join(root, "o"), root })).toThrow(/semver/);
  });
});
