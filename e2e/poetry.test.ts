import { expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startWheelIndex } from "./poetry";

test.skipIf(!Bun.which("python3"))("Python guard blocks and records non-loopback DNS before dialing", () => {
  const dir = mkdtempSync(join(tmpdir(), "fastvuln-poetry-guard-"));
  try {
    const violation = join(dir, "violation");
    const env = {
      ...process.env,
      PYTHONPATH: join(import.meta.dir, "poetry-network"),
      PYTHONDONTWRITEBYTECODE: "1",
      FASTVULN_E2E_NETWORK_VIOLATION: violation,
    };
    const lookup = (host: string) => Bun.spawnSync(
      ["python3", "-c", "import socket, sys; socket.getaddrinfo(sys.argv[1], 80)", host], { env },
    );
    expect(lookup("127.0.0.1").exitCode).toBe(0);
    expect(existsSync(violation)).toBe(false);
    expect(lookup("example.invalid").exitCode).not.toBe(0);
    expect(readFileSync(violation, "utf8")).toContain("test network guard blocked a non-loopback request");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wheel index serves local Poetry files and does not fall back to PyPI", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fastvuln-poetry-wheels-"));
  const poetry = "poetry-2.5.3-py3-none-any.whl";
  const core = "poetry_core-2.5.0-py3-none-any.whl";
  writeFileSync(join(dir, poetry), "poetry fixture");
  writeFileSync(join(dir, core), "core fixture");
  const index = startWheelIndex(dir);
  try {
    expect(new URL(index.url).hostname).toBe("127.0.0.1");
    expect(await (await fetch(`${index.url}poetry-core/`)).text()).toContain(core);
    expect(await (await fetch(`${index.url}poetry-core/${core}`)).text()).toBe("core fixture");
    expect((await fetch(`${index.url}missing/`)).status).toBe(404);
  } finally {
    index.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
