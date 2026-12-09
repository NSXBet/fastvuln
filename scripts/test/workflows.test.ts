// The workflows pin what they run on and what they run: a runner image by
// version, an action by commit, a tool by exact version. A floating label
// changes under a green build.
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dir, "..", "..", ".github", "workflows");
const lines = readdirSync(dir)
  .filter((f) => f.endsWith(".yml"))
  .flatMap((f) =>
    readFileSync(join(dir, f), "utf8")
      .split("\n")
      .map((text, i) => ({ at: `${f}:${i + 1}`, text })),
  )
  .filter((l) => !l.text.trimStart().startsWith("#"));

const offenders = (bad: (text: string) => boolean) => lines.filter((l) => bad(l.text)).map((l) => `${l.at} ${l.text.trim()}`);

describe("the workflows", () => {
  test("name a runner image by version, never -latest", () => {
    expect(offenders((t) => /\b(ubuntu|macos|windows)-latest\b/.test(t))).toEqual([]);
  });

  test("pin every action to a commit", () => {
    expect(offenders((t) => /\buses:\s/.test(t) && !/@[0-9a-f]{40}(\s|$)/.test(t))).toEqual([]);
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
