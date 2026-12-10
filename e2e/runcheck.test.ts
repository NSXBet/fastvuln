import { expect, spyOn, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { probeRunnerPython, runcheckBenchmark } from "./runcheck";
import { PACKAGES, startServer } from "./server";

test("unusable interpreters only fail required marker probes", async () => {
  const warn = spyOn(console, "warn").mockImplementation(() => {});
  const opts = { cwd: ".", env: {} };
  const broken = async () => ({ code: 127, out: "unusable shim", stdout: "", ms: 0 });
  try {
    await expect(probeRunnerPython(broken, opts, "3.13", "python3.13", false)).resolves.toBeUndefined();
    await expect(probeRunnerPython(broken, opts, "3.13", undefined, false)).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(2);
  } finally {
    warn.mockRestore();
  }
  await expect(probeRunnerPython(broken, opts, "3.13", "python3.13", true)).rejects.toThrow(/3\.13/);
  await expect(probeRunnerPython(broken, opts, "3.13", undefined, true)).rejects.toThrow(/3\.13/);
});

test("runner benchmark records versions and separates per-phase counts from totals", async () => {
  const work = mkdtempSync(tmpdir() + "/fastvuln-bench-labels-");
  const server = startServer();
  const log = spyOn(console, "log").mockImplementation(() => {});
  try {
    await runcheckBenchmark({
      server, work, db: work, env: {},
      run: async (args, opts) => {
        const phaseFile = opts.env.FASTVULN_E2E_RUNNER_PHASE_FILE;
        if (args[0] === "fastvuln") {
          const get = async (path: string) => {
            const response = await fetch(server.url + path);
            expect(response.status).toBe(200);
            await response.arrayBuffer();
          };
          await get(`/npm/${PACKAGES.clean}`);
          if (phaseFile) {
            writeFileSync(phaseFile, "staging");
            await get(`/npm/${PACKAGES.clean}/-/${PACKAGES.clean}-1.0.0.tgz`);
            writeFileSync(phaseFile, "execution");
          }
        }
        const out = args[1] === "--version" ? "fixture-version\n" : `ran ${PACKAGES.clean}\n`;
        return { code: 0, out, stdout: out, ms: 1 };
      },
    });
    const rows = log.mock.calls.map((args) => args.join(" "));
    expect(rows.find((row) => row.startsWith("runcheck-bench versions"))).toContain("npm=fixture-version");
    expect(rows.find((row) => row.startsWith("runcheck-bench versions"))).toContain("uv=fixture-version");
    const cold = rows.find((row) => row.startsWith("runcheck-bench npx cold"));
    expect(cold).toContain("total-requests=60/30 total-artifact-responses=30/0");
    expect(cold).toContain("preview=30/0 staging=30/30 execution=0/0 native=30/0");
  } finally {
    log.mockRestore();
    server.stop();
    rmSync(work, { recursive: true, force: true });
  }
});
