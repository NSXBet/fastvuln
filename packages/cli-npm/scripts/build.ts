import { chmodSync, copyFileSync, cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCOPE = "@nsxbet";
const REPOSITORY = { type: "git", url: "https://github.com/NSXBet/fastvuln" };
const OS_NAMES: Record<string, string> = { linux: "linux", darwin: "darwin", windows: "win32" };
const CPU_NAMES: Record<string, string> = { amd64: "x64", arm64: "arm64" };

interface Artifact {
  path?: string;
  goos?: string;
  goarch?: string;
  type?: string;
  extra?: { ID?: string };
}

export interface BuildOptions {
  version: string;
  dist: string;
  out: string;
  root?: string;
}

const here = dirname(fileURLToPath(import.meta.url));
const packageDir = resolve(here, "..");
const defaultRoot = resolve(packageDir, "../..");

export function build({ version, dist, out, root = defaultRoot }: BuildOptions): string[] {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`version "${version}" is not semver-like (expected 1.2.3)`);
  }
  const distDir = resolve(dist);
  const outDir = resolve(out);
  const artifacts = JSON.parse(readFileSync(join(distDir, "artifacts.json"), "utf8")) as Artifact[];

  // Only the release build; "fastvuln-build" is a different build id.
  const binaries = new Map<string, string>();
  for (const a of artifacts) {
    if (a.type !== "Binary" || a.extra?.ID !== "fastvuln" || !a.path) continue;
    const os = OS_NAMES[a.goos ?? ""];
    const cpu = CPU_NAMES[a.goarch ?? ""];
    if (!os || !cpu) continue;
    // GoReleaser paths are relative to the repo root, the parent of dist.
    binaries.set(`${os}-${cpu}`, isAbsolute(a.path) ? a.path : resolve(dirname(distDir), a.path));
  }

  const platforms = Object.values(OS_NAMES).flatMap((os) => Object.values(CPU_NAMES).map((cpu) => `${os}-${cpu}`));
  const missing = platforms.filter((p) => !binaries.has(p));
  if (missing.length > 0) {
    throw new Error(`missing binaries in ${join(distDir, "artifacts.json")} for: ${missing.join(", ")}`);
  }

  const license = join(root, "LICENSE");
  const written: string[] = [];
  const optionalDependencies: Record<string, string> = {};

  for (const platform of platforms) {
    const [os, cpu] = platform.split("-") as [string, string];
    const name = `${SCOPE}/fastvuln-${platform}`;
    const dir = join(outDir, name);
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(join(dir, "bin"), { recursive: true });
    writeJson(join(dir, "package.json"), {
      name,
      version,
      description: `The fastvuln binary for ${os} ${cpu}`,
      license: "MIT",
      repository: REPOSITORY,
      os: [os],
      cpu: [cpu],
      files: ["bin"],
      preferUnplugged: true,
    });
    const target = join(dir, "bin", os === "win32" ? "fastvuln.exe" : "fastvuln");
    copyFileSync(binaries.get(platform) as string, target);
    chmodSync(target, 0o755);
    copyFileSync(license, join(dir, "LICENSE"));
    optionalDependencies[name] = version;
    written.push(dir);
  }

  const main = join(outDir, "fastvuln");
  rmSync(main, { recursive: true, force: true });
  mkdirSync(main, { recursive: true });
  cpSync(join(packageDir, "bin"), join(main, "bin"), { recursive: true });
  copyFileSync(join(packageDir, "README.md"), join(main, "README.md"));
  copyFileSync(license, join(main, "LICENSE"));
  const manifest = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8")) as Record<string, unknown>;
  delete manifest.scripts;
  delete manifest.devDependencies;
  // In the repository the workspace is fastvuln-cli-npm and private: turbo
  // already knows the Go module as "fastvuln". It is published as fastvuln.
  delete manifest.private;
  writeJson(join(main, "package.json"), { ...manifest, name: "fastvuln", version, optionalDependencies });
  written.push(main);

  return written;
}

function writeJson(file: string, value: unknown): void {
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function arg(args: string[], flag: string): string {
  const i = args.indexOf(flag);
  const value = i >= 0 ? args[i + 1] : undefined;
  if (!value) throw new Error(`missing ${flag} <value>`);
  return value;
}

if (import.meta.main) {
  try {
    const args = process.argv.slice(2);
    const dirs = build({ version: arg(args, "--version"), dist: arg(args, "--dist"), out: arg(args, "--out") });
    for (const d of dirs) console.log(d);
  } catch (err) {
    console.error(`build: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

