#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

const OS = { linux: "linux", darwin: "darwin", win32: "win32" };
const CPU = { x64: "x64", arm64: "arm64" };

function fail(message) {
  process.stderr.write(`fastvuln: ${message}\n`);
  process.exit(1);
}

function platformPackage() {
  const os = OS[process.platform];
  const cpu = CPU[process.arch];
  if (!os || !cpu) {
    fail(`unsupported platform ${process.platform}-${process.arch}`);
  }
  return `@nsxbet/fastvuln-${os}-${cpu}`;
}

function resolveBinary(pkg) {
  const file = process.platform === "win32" ? "fastvuln.exe" : "fastvuln";
  try {
    return require.resolve(`${pkg}/bin/${file}`);
  } catch {
    // Package managers skip optional dependencies on request; say so.
    return fail(
      `the binary package ${pkg} is not installed. Optional dependencies may have been skipped (--no-optional / --omit=optional); reinstall with them enabled.`,
    );
  }
}

function run(bin) {
  const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
  if (result.error) {
    fail(`could not run ${bin}: ${result.error.message}`);
  }
  if (result.signal) {
    // Die the same way the child did, so shells see the right status.
    process.kill(process.pid, result.signal);
    return;
  }
  process.exit(result.status === null ? 1 : result.status);
}

run(resolveBinary(platformPackage()));
