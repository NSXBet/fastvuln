// The workflows pin what they run on and what they run: a runner image by
// version, an action by commit, a tool by exact version. A floating label
// changes under a green build. The same goes for the action at the root of
// the repository, which other repositories run.
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

const repo = join(import.meta.dir, "..", "..");
const dir = join(repo, ".github", "workflows");
const files = [...readdirSync(dir).filter((f) => f.endsWith(".yml")).map((f) => join(dir, f)), join(repo, "action.yml")];
const lines = files
  .flatMap((file) =>
    readFileSync(file, "utf8")
      .split("\n")
      .map((text, i) => ({ at: `${relative(repo, file)}:${i + 1}`, text })),
  )
  .filter((l) => !l.text.trimStart().startsWith("#"));

const offenders = (bad: (text: string) => boolean) => lines.filter((l) => bad(l.text)).map((l) => `${l.at} ${l.text.trim()}`);

describe("the workflows", () => {
  test("name a runner image by version, never -latest", () => {
    expect(offenders((t) => /\b(ubuntu|macos|windows)-latest\b/.test(t))).toEqual([]);
  });

  test("pin every action to a commit", () => {
    // `uses: ./` is the action of this checkout, and `./.github/workflows/…`
    // one of its workflows: not a third party's.
    const local = /\buses:\s+\.\/(\.github\/workflows\/\S+\.ya?ml)?\s*$/;
    expect(offenders((t) => /\buses:\s/.test(t) && !local.test(t) && !/@[0-9a-f]{40}(\s|$)/.test(t))).toEqual([]);
  });

  test("the action uses only actions GitHub owns", () => {
    const action = readFileSync(join(repo, "action.yml"), "utf8");
    const used = [...action.matchAll(/\buses:\s+(\S+)/g)].map((m) => m[1] ?? "");
    expect(used.length).toBeGreaterThan(0);
    expect(used.filter((u) => !/^actions\//.test(u))).toEqual([]);
  });

  test("install tools at an exact version", () => {
    const exact = /^\d+\.\d+\.\d+$/;
    const loose: string[] = [];
    for (const l of lines) {
      const setup = l.text.match(/\b(?:node|python)-version:\s*"?([^"\s]+)"?/);
      if (setup && !exact.test(setup[1] ?? "")) loose.push(`${l.at} ${l.text.trim()}`);
      for (const m of l.text.matchAll(/\bnpm install -g (\S+)|\bpipx install (\S+)/g)) {
        const spec = m[1] ?? m[2] ?? "";
        const version = spec.split(/@|==/).at(-1) ?? "";
        if (!/@|==/.test(spec.slice(1)) || !exact.test(version)) loose.push(`${l.at} ${spec}`);
      }
    }
    expect(loose).toEqual([]);
  });
});
