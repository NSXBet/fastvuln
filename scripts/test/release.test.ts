import { describe, expect, test } from "bun:test";
import { addGoSum, checkVersion, manifestVersion, moduleHashes, rewriteGoMod, SDK_MODULE, tagCommands, withRootLicense } from "../release.ts";

const enc = (s: string) => new TextEncoder().encode(s);

const GO_MOD = `module github.com/NSXBet/fastvuln/apps/cli

go 1.26.11

require (
\t${SDK_MODULE} v0.0.0
\tgithub.com/santhosh-tekuri/jsonschema/v6 v6.0.2
)

require (
\tgithub.com/BurntSushi/toml v1.5.0 // indirect
)

// Until the first tag, the CLI builds against the SDK in this repository.
replace ${SDK_MODULE} => ../../packages/fastvuln
`;

describe("checkVersion", () => {
  test("accepts releases and prereleases", () => {
    for (const v of ["v0.0.1", "v1.2.3", "v10.20.30", "v1.2.3-rc.1", "v1.2.3-beta"]) {
      expect(() => checkVersion(v)).not.toThrow();
    }
  });
  test("refuses what go or goreleaser would not take", () => {
    for (const v of ["1.2.3", "v1.2", "v1.2.3+meta", "v01.2.3", "v1.2.3-", "latest", "apps/cli/v1.2.3", ""]) {
      expect(() => checkVersion(v)).toThrow();
    }
  });
});

describe("rewriteGoMod", () => {
  test("pins the SDK and drops the replace with its comment", () => {
    const out = rewriteGoMod(GO_MOD, "v0.0.1");
    expect(out).toContain(`\t${SDK_MODULE} v0.0.1\n`);
    expect(out).not.toContain("replace");
    expect(out).not.toContain("Until the first tag");
    expect(out).toContain("github.com/santhosh-tekuri/jsonschema/v6 v6.0.2");
    // Nothing else moves, and the file still ends with one newline.
    expect(out.endsWith("// indirect\n)\n")).toBe(true);
  });
  test("refuses a go.mod that was already prepared", () => {
    expect(() => rewriteGoMod(rewriteGoMod(GO_MOD, "v0.0.1"), "v0.0.2")).toThrow("no replace");
  });
  test("refuses a go.mod without the require", () => {
    expect(() => rewriteGoMod("module x\n", "v0.0.1")).toThrow("no require");
  });
});

describe("moduleHashes", () => {
  // Expected values come from golang.org/x/mod/sumdb/dirhash.Hash1, the code
  // `go` uses, over the same names and contents.
  test("matches dirhash", () => {
    const h = moduleHashes("example.com/m", "v1.2.3", [
      { name: "sub/b.txt", data: enc("b") },
      { name: "go.mod", data: enc("module example.com/m\n") },
      { name: "a.go", data: enc("package m\n") },
    ]);
    expect(h.zip).toBe("h1:ReIIkX81pS8ki1HiUZRRry4Gs/7i40H224HqI7o/w+w=");
    expect(h.goMod).toBe("h1:flS2VctbRrTv+sBE+VKgxx6hlkMGPVz9MGOmzMYFg3k=");
  });
  test("needs a go.mod", () => {
    expect(() => moduleHashes("example.com/m", "v1.2.3", [{ name: "a.go", data: enc("") }])).toThrow("go.mod");
  });
});

describe("withRootLicense", () => {
  const mod = [{ name: "go.mod", data: enc("module example.com/m\n") }];
  test("adds the root LICENSE to a module without one", () => {
    expect(withRootLicense(mod, enc("MIT")).map((f) => f.name)).toEqual(["go.mod", "LICENSE"]);
  });
  test("keeps the module's own LICENSE", () => {
    const own = [...mod, { name: "LICENSE", data: enc("own") }];
    expect(withRootLicense(own, enc("MIT"))).toBe(own);
  });
  test("adds nothing when the repository has no LICENSE", () => {
    expect(withRootLicense(mod, undefined)).toBe(mod);
  });
});

describe("addGoSum", () => {
  const h = { zip: "h1:zip=", goMod: "h1:mod=" };
  const sum = ["github.com/BurntSushi/toml v1.5.0 h1:a=", "github.com/zzz/last v1.0.0 h1:z="].join("\n") + "\n";
  test("inserts both lines in module order", () => {
    const out = addGoSum(sum, SDK_MODULE, "v0.0.1", h).split("\n");
    expect(out).toEqual([
      "github.com/BurntSushi/toml v1.5.0 h1:a=",
      `${SDK_MODULE} v0.0.1 h1:zip=`,
      `${SDK_MODULE} v0.0.1/go.mod h1:mod=`,
      "github.com/zzz/last v1.0.0 h1:z=",
      "",
    ]);
  });
  test("is idempotent", () => {
    const once = addGoSum(sum, SDK_MODULE, "v0.0.1", h);
    expect(addGoSum(once, SDK_MODULE, "v0.0.1", h)).toBe(once);
  });
});

describe("tagCommands", () => {
  test("module tags first, the release tag last", () => {
    expect(tagCommands("v1.2.3")).toEqual([
      "git tag packages/fastvuln/v1.2.3",
      "git tag apps/cli/v1.2.3",
      "git tag v1.2.3",
      "git push origin refs/tags/packages/fastvuln/v1.2.3 refs/tags/apps/cli/v1.2.3",
      "git push origin refs/tags/v1.2.3",
    ]);
  });
});

describe("manifestVersion", () => {
  test("reads the root version from the release-please manifest, with a v", () => {
    expect(manifestVersion('{".": "0.1.0"}')).toBe("v0.1.0");
  });

  test("refuses a manifest without a root version or with a bad one", () => {
    expect(() => manifestVersion("{}")).toThrow(/no version/);
    expect(() => manifestVersion('{".": "1.2"}')).toThrow(/not a version/);
  });

  test("the manifest in the repository parses", () => {
    const src = require("node:fs").readFileSync(require("node:path").join(import.meta.dir, "..", "..", ".release-please-manifest.json"), "utf8");
    expect(manifestVersion(src)).toMatch(/^v\d+\.\d+\.\d+$/);
  });
});
