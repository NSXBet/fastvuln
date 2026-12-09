package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderPnpmfile(t *testing.T) {
	js, err := renderHook("hooks/pnpmfile.cjs", `C:\Program Files\fast"vuln.exe`, jsString)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js, `const BIN = process.env.FASTVULN_BIN || "C:\\Program Files\\fast\"vuln.exe";`) {
		t.Fatalf("binary path not escaped as a JS string:\n%s", js[:min(len(js), 1500)])
	}
	for _, want := range []string{"async preResolution(ctx)", "async readPackage(pkg, context)", `"--serve"`, `"install:pnpm"`, "pkg.dist"} {
		if !strings.Contains(js, want) {
			t.Errorf("pnpmfile lacks %q", want)
		}
	}
}

func TestRenderPoetryPlugin(t *testing.T) {
	py, err := renderHook("hooks/poetry/fastvuln_poetry.py", "/opt/fast\"vuln", pyString)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`BIN = os.environ.get("FASTVULN_BIN") or "/opt/fast\"vuln"`, "class FastvulnPlugin(ApplicationPlugin)", `"install:poetry"`, "Executor.execute = execute"} {
		if !strings.Contains(py, want) {
			t.Errorf("plugin lacks %q", want)
		}
	}
}

func TestPnpmBlocksFeedV1WithoutOSVLink(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	const js = `
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const hello = { schema_version: 1, database: { status: "fresh" }, results: [] };
const finding = { ids: ["AIKIDO-MALWARE"], kind: "malware", severity: "unknown" };
const emit = (out, report) => out.write(JSON.stringify(report) + "\n");
require("node:child_process").spawn = () => {
  const child = new EventEmitter();
  child.ref = child.unref = () => {};
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stdout.ref = child.stdout.unref = () => {};
  setImmediate(() => emit(child.stdout, hello));
  child.stdin.once("data", () => {
    const result = { ecosystem: "npm", name: "fixture", version: "1.0.0", verdict: "vulnerable", findings: [finding] };
    emit(child.stdout, { ...hello, results: [result] });
  });
  return child;
};
const { hooks } = require(process.argv[1]);
hooks.readPackage({ name: "fixture", version: "1.0.0", dist: {} }).then(
  () => { process.exitCode = 1; },
  (err) => {
    if (!err.message.includes("AIKIDO-MALWARE") || err.message.includes("osv.dev")) {
      console.error(err);
      process.exitCode = 1;
    } else {
      console.log("feed finding refused");
    }
  },
);
`
	path, err := filepath.Abs("hooks/pnpmfile.cjs")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "-e", js, path)
	cmd.Env = append(os.Environ(), "FASTVULN_HOOK=1", "FASTVULN_FATAL_SEVERITY=none")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "feed finding refused") {
		t.Fatalf("pnpm hook: %v: %s", err, out)
	}
}

func TestPoetryBlocksFeedV1WithoutOSVLink(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	const py = `
import json
import runpy
import subprocess
import sys
from types import ModuleType

plugin = ModuleType("poetry.plugins.application_plugin")
plugin.ApplicationPlugin = object
sys.modules[plugin.__name__] = plugin
hook = runpy.run_path(sys.argv[1])
finding = {"ids": ["AIKIDO-MALWARE"], "kind": "malware", "severity": "unknown"}
result = {"ecosystem": "PyPI", "name": "fixture", "version": "1.0", "verdict": "vulnerable", "findings": [finding]}
report = {"schema_version": 1, "database": {"status": "fresh"}, "results": [result]}
subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(a, 1, json.dumps(report), "")
try:
    hook["check"]([], print)
except hook["FastvulnBlocked"] as err:
    assert "AIKIDO-MALWARE" in str(err) and "osv.dev" not in str(err), err
else:
    raise AssertionError("Poetry hook did not refuse feed finding")
`
	cmd := exec.CommandContext(t.Context(), python, "-B", "-c", py, "hooks/poetry/fastvuln_poetry.py")
	cmd.Env = append(os.Environ(), "FASTVULN_FATAL_SEVERITY=none")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Poetry hook: %v: %s", err, out)
	}
}
