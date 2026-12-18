#!/usr/bin/env bun
// Prepares the release commit: points apps/cli at the SDK version that is
// about to be tagged, so that `go install .../apps/cli/cmd/fastvuln@vX.Y.Z`
// works, and prints (never runs) the tag and push commands.
//
// Why this exists: apps/cli develops against the SDK in this repository
// (`require ... v0.0.0` plus a `replace`). `go install pkg@version` refuses a
// module whose go.mod has a replace, and v0.0.0 is not a version anyone can
// download. So the commit that gets tagged is a release commit, made from
// main but kept off it, that says which SDK version the CLI really uses.
// See docs/releasing.md.
//
// With no argument the version is the one release-please wrote to
// .release-please-manifest.json when its release PR was merged.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const SDK_MODULE = "github.com/NSXBet/fastvuln/packages/fastvuln";
export const SDK_DIR = "packages/fastvuln";
export const CLI_DIR = "apps/cli";

type File = { name: string; data: Uint8Array };

// A semantic version with the leading "v" Go requires. Build metadata ("+...")
// is refused: Go ignores it when comparing versions, so two tags could collide.
const VERSION = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;

export function checkVersion(version: string): void {
  if (!VERSION.test(version)) {
    throw new Error(`"${version}" is not a version like v1.2.3 or v1.2.3-rc.1`);
  }
}

export const MANIFEST = ".release-please-manifest.json";

// manifestVersion reads the root package's version from the release-please
// manifest and returns it with the "v" Go needs.
export function manifestVersion(src: string): string {
  const v = (JSON.parse(src) as Record<string, unknown>)["."];
  if (typeof v !== "string") throw new Error(`${MANIFEST} has no version for "."`);
  const version = `v${v}`;
  checkVersion(version);
  return version;
}

// rewriteGoMod pins the SDK and drops the replace directive (with the comment
// block that explains it). It throws instead of guessing when the file does
// not look the way this script expects.
export function rewriteGoMod(src: string, version: string): string {
  checkVersion(version);
  const requireLine = new RegExp(`^(\\s*${SDK_MODULE.replaceAll(".", "\\.")}) \\S+$`, "m");
  if (!requireLine.test(src)) {
    throw new Error(`go.mod has no require for ${SDK_MODULE}`);
  }
  const pinned = src.replace(requireLine, `$1 ${version}`);
  const lines = pinned.split("\n");
  const at = lines.findIndex((l) => l.startsWith(`replace ${SDK_MODULE} `));
  if (at < 0) {
    throw new Error(`go.mod has no replace for ${SDK_MODULE}: already prepared?`);
  }
  // The comment lines directly above the replace belong to it.
  let from = at;
  while (from > 0 && lines[from - 1]!.startsWith("//")) from--;
  // ... and so does the blank line that separated them from the rest.
  if (from > 0 && lines[from - 1] === "") from--;
  lines.splice(from, at - from + 1);
  return lines.join("\n");
}

// The hash `go` writes in go.sum (golang.org/x/mod/sumdb/dirhash Hash1): a
// SHA-256 over one "<sha256 of the file>  <name>" line per file, sorted by name.
export function hash1(files: File[]): string {
  const sorted = [...files].sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)));
  const summary = createHash("sha256");
  for (const f of sorted) {
    if (f.name.includes("\n")) throw new Error(`file name with a newline: ${JSON.stringify(f.name)}`);
    const sum = createHash("sha256").update(f.data).digest("hex");
    summary.update(`${sum}  ${f.name}\n`);
  }
  return `h1:${summary.digest("base64")}`;
}

// moduleHashes returns the two go.sum hashes of a module version. `files` are
// the files of the module as they will be in the tagged commit, named relative
// to the module root. The zip a proxy serves is made of exactly these files
// under "<module>@<version>/", and its hash depends on nothing else, so it can
// be computed before the tag exists.
export function moduleHashes(module: string, version: string, files: File[]): { zip: string; goMod: string } {
  const goMod = files.find((f) => f.name === "go.mod");
  if (!goMod) throw new Error("the module has no go.mod");
  return {
    zip: hash1(files.map((f) => ({ name: `${module}@${version}/${f.name}`, data: f.data }))),
    goMod: hash1([{ name: "go.mod", data: goMod.data }]),
  };
}

// addGoSum inserts the two lines for the SDK where `go mod tidy` would put
// them (go.sum is sorted by module path) and replaces any older lines for the
// same version.
export function addGoSum(src: string, module: string, version: string, h: { zip: string; goMod: string }): string {
  const lines = src.split("\n").filter((l) => l !== "");
  const mine = (l: string) => l.startsWith(`${module} ${version} `) || l.startsWith(`${module} ${version}/go.mod `);
  const rest = lines.filter((l) => !mine(l));
  const added = [`${module} ${version} ${h.zip}`, `${module} ${version}/go.mod ${h.goMod}`];
  let at = rest.findIndex((l) => l.split(" ")[0]! >= module);
  if (at < 0) at = rest.length;
  rest.splice(at, 0, ...added);
  return rest.join("\n") + "\n";
}

// tagCommands prints, never runs. The module tags go first: GoReleaser (and
// anyone running go) needs the SDK version to exist as soon as the `v` tag
// starts the release workflow.
export function tagCommands(version: string, remote = "origin"): string[] {
  return [
    `git tag ${SDK_DIR}/${version}`,
    `git tag ${CLI_DIR}/${version}`,
    `git tag ${version}`,
    `git push ${remote} refs/tags/${SDK_DIR}/${version} refs/tags/${CLI_DIR}/${version}`,
    `git push ${remote} refs/tags/${version}`,
  ];
}

function git(...args: string[]): string {
  const p = Bun.spawnSync(["git", ...args], { stdout: "pipe", stderr: "pipe" });
  if (p.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${p.stderr.toString().trim()}`);
  return p.stdout.toString();
}

// sdkFiles lists the files go would put in the SDK's module zip: the tracked
// files of its directory. A nested module, a vendor directory or a symlink
// would be left out of (or changed in) the zip by rules this script does not
// copy, so they are refused rather than hashed wrongly.
function sdkFiles(root: string): File[] {
  const listing = git("-C", root, "ls-files", "-s", "-z", "--", SDK_DIR)
    .split("\0")
    .filter(Boolean);
  const files: File[] = [];
  for (const entry of listing) {
    const [meta, path] = entry.split("\t") as [string, string];
    const mode = meta.split(" ")[0]!;
    const name = path.slice(SDK_DIR.length + 1);
    if (mode === "120000") throw new Error(`${path} is a symlink: not handled`);
    if (name.endsWith("/go.mod") || name.split("/").includes("vendor")) {
      throw new Error(`${path}: a nested module or vendor directory is not handled`);
    }
    files.push({ name, data: readFileSync(join(root, path)) });
  }
  const license = git("-C", root, "ls-files", "-s", "-z", "--", "LICENSE").split("\0").filter(Boolean)[0];
  if (license?.startsWith("120000")) throw new Error("LICENSE is a symlink: not handled");
  return withRootLicense(files, license ? readFileSync(join(root, "LICENSE")) : undefined);
}

// withRootLicense adds the repository's root LICENSE to a module in a
// subdirectory that has none, as go does when it zips a module from git
// (cmd/go/internal/modfetch/coderepo.go). Leaving it out gives a go.sum hash
// that no download matches.
export function withRootLicense(files: File[], rootLicense: Uint8Array | undefined): File[] {
  if (!rootLicense || files.some((f) => f.name === "LICENSE")) return files;
  return [...files, { name: "LICENSE", data: rootLicense }];
}

export function main(argv: string[]): number {
  const [arg, ...extra] = argv;
  if (extra.length > 0) {
    console.error("usage: bun scripts/release.ts [vX.Y.Z]");
    return 2;
  }
  try {
    const root = git("rev-parse", "--show-toplevel").trim();
    const version = arg ?? manifestVersion(readFileSync(join(root, MANIFEST), "utf8"));
    checkVersion(version);
    if (Bun.spawnSync(["git", "-C", root, "symbolic-ref", "-q", "HEAD"], { stdout: "ignore" }).exitCode === 0) {
      throw new Error("HEAD is on a branch. Run `git switch --detach origin/main` first: the release commit must stay off main.");
    }
    if (git("-C", root, "status", "--porcelain").trim() !== "") {
      throw new Error("the working tree is not clean");
    }
    for (const tag of [`${SDK_DIR}/${version}`, `${CLI_DIR}/${version}`, version]) {
      if (git("-C", root, "tag", "--list", tag).trim() !== "") throw new Error(`tag ${tag} already exists`);
    }

    const modPath = join(root, CLI_DIR, "go.mod");
    const sumPath = join(root, CLI_DIR, "go.sum");
    writeFileSync(modPath, rewriteGoMod(readFileSync(modPath, "utf8"), version));
    const hashes = moduleHashes(SDK_MODULE, version, sdkFiles(root));
    writeFileSync(sumPath, addGoSum(readFileSync(sumPath, "utf8"), SDK_MODULE, version, hashes));

    console.log(`${CLI_DIR}/go.mod now requires ${SDK_MODULE} ${version} and has no replace.`);
    console.log(`${CLI_DIR}/go.sum has its two lines.\n`);
    console.log("Review `git diff`, then:\n");
    console.log(`  git commit -S -am "chore(release): ${version}"`);
    for (const c of tagCommands(version)) console.log(`  ${c}`);
    console.log("\nThen mark the merged release PR as tagged, so release-please opens the next one:\n");
    console.log('  gh pr list --state merged --label "autorelease: pending" --json number --jq ".[].number" |');
    console.log('    xargs -I{} gh pr edit {} --remove-label "autorelease: pending" --add-label "autorelease: tagged"');
    return 0;
  } catch (err) {
    console.error(`release: ${err instanceof Error ? err.message : err}`);
    return 1;
  }
}

if (import.meta.main) process.exit(main(Bun.argv.slice(2)));
