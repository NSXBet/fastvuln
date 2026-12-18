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
const mode = process.argv[2];
const hello = { schema_version: 1, database: { status: mode === "missing" ? "missing" : "fresh" }, results: [] };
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
    if (mode !== "fresh") result.reason = "no_database";
    emit(child.stdout, { ...hello, results: [result] });
  });
  return child;
};
const { hooks } = require(process.argv[1]);
hooks.readPackage({ name: "fixture", version: "1.0.0", dist: {} }).then(
  () => { process.exitCode = 1; },
  (err) => {
    const finding = err.message.indexOf("AIKIDO-MALWARE");
    const refusal = mode === "missing" ? "no local database" : "no npm data";
    if (finding < 0 || err.message.includes("osv.dev") || (mode !== "fresh" && err.message.indexOf(refusal) <= finding)) {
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
	for _, mode := range []string{"fresh", "coverage", "missing"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), node, "-e", js, path, mode)
			cmd.Env = append(os.Environ(), "FASTVULN_HOOK=1", "FASTVULN_FATAL_SEVERITY=none")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "feed finding refused") {
				t.Fatalf("pnpm hook: %v: %s", err, out)
			}
		})
	}
}

func TestPnpmInheritsSuppressionNotice(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	const js = `
const subprocess = require("node:child_process");
const spawn = subprocess.spawn;
subprocess.spawn = (_bin, _args, opts) => spawn(process.execPath, ["-e", [
  'const hello = { schema_version: 1, database: { status: "fresh" }, results: [] };',
  'console.log(JSON.stringify(hello));',
  'process.stdin.once("data", () => {',
  '  console.error(\'fastvuln: suppressed "AIKIDO-MALWARE" for "npm" "fixture"@"1.0.0"\');',
  '  console.log(JSON.stringify(hello));',
  '  process.stdin.pause();',
  '});',
].join("\n")], opts);
const { hooks } = require(process.argv[1]);
hooks.readPackage({ name: "fixture", version: "1.0.0", dist: {} }).then(
  () => console.log("install allowed"),
  (err) => { console.error(err); process.exitCode = 1; },
);
`
	path, err := filepath.Abs("hooks/pnpmfile.cjs")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "-e", js, path)
	cmd.Env = append(os.Environ(), "FASTVULN_HOOK=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "install allowed") ||
		strings.Count(string(out), `fastvuln: suppressed "AIKIDO-MALWARE"`) != 1 {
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
mode = sys.argv[2]
finding = {"ids": ["AIKIDO-MALWARE"], "kind": "malware", "severity": "unknown"}
result = {"ecosystem": "PyPI", "name": "fixture", "version": "1.0", "verdict": "vulnerable", "findings": [finding]}
report = {"schema_version": 1, "database": {"status": "missing" if mode == "missing" else "fresh"}, "results": [result]}
if mode in ("coverage", "missing"):
    result["reason"] = "no_database"
notice = 'fastvuln: suppressed "AIKIDO-MALWARE" for "PyPI" "fixture"@"1.0"'
if mode == "suppressed":
    result.update(verdict="not_vulnerable", findings=[])
subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(a, 0 if mode == "suppressed" else 1, json.dumps(report), "unrelated\n" + notice + "\n" if mode == "suppressed" else "")
warnings = []
try:
    hook["check"]([], warnings.append)
except hook["FastvulnBlocked"] as err:
    assert mode != "suppressed", err
    assert "AIKIDO-MALWARE" in str(err) and "osv.dev" not in str(err), err
    if mode in ("coverage", "missing"):
        refusal = "no local database" if mode == "missing" else "no PyPI data"
        assert str(err).find(refusal) > str(err).find("AIKIDO-MALWARE"), err
else:
    assert mode == "suppressed", "Poetry hook did not refuse feed finding"
    assert warnings == [notice], warnings
`
	for _, mode := range []string{"fresh", "coverage", "missing", "suppressed"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), python, "-B", "-c", py, "hooks/poetry/fastvuln_poetry.py", mode)
			cmd.Env = append(os.Environ(), "FASTVULN_FATAL_SEVERITY=none")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Poetry hook: %v: %s", err, out)
			}
		})
	}
}

// pnpm 10 reads its global rc, pnpm 11+ config.yaml: the hook must be in both,
// next to the user's other settings, and leave both on uninstall.
func TestPnpmHookCoversRcAndConfigYAML(t *testing.T) {
	cfg, dir := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("PATH", t.TempDir()) // no pnpm: the files alone must carry the setting
	rc, yaml := filepath.Join(cfg, "pnpm", "rc"), filepath.Join(cfg, "pnpm", "config.yaml")
	if err := writeFiles(map[string]string{rc: "store-dir=/s\n", yaml: "storeDir: /s"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pnpmfile.cjs")
	read := func(f string) string {
		b, _ := os.ReadFile(f)
		return string(b)
	}
	var stderr strings.Builder
	if code := hookPnpm("install", "/bin/fastvuln", dir, false, &stderr, &stderr); code != 0 {
		t.Fatalf("install: %d %s", code, stderr.String())
	}
	if got, want := read(rc), "store-dir=/s\nglobal-pnpmfile="+path+"\n"; got != want {
		t.Errorf("rc = %q, want %q", got, want)
	}
	if got, want := read(yaml), "storeDir: /s\nglobalPnpmfile: \""+path+"\"\n"; got != want {
		t.Errorf("config.yaml = %q, want %q", got, want)
	}
	if code := hookPnpm("install", "/bin/fastvuln", dir, false, &stderr, &stderr); code != 0 {
		t.Fatalf("reinstall: %d %s", code, stderr.String())
	}
	if code := hookPnpm("uninstall", "/bin/fastvuln", dir, false, &stderr, &stderr); code != 0 {
		t.Fatalf("uninstall: %d %s", code, stderr.String())
	}
	if read(rc) != "store-dir=/s\n" || read(yaml) != "storeDir: /s\n" {
		t.Errorf("uninstall left rc %q, config.yaml %q", read(rc), read(yaml))
	}
	// Another pnpmfile in either file is refused unless --force.
	if err := writeFiles(map[string]string{rc: "global-pnpmfile=/other.cjs\n"}); err != nil {
		t.Fatal(err)
	}
	if code := hookPnpm("install", "/bin/fastvuln", dir, false, &stderr, &stderr); code != 1 {
		t.Errorf("install over another pnpmfile = %d, want 1", code)
	}
	if code := hookPnpm("install", "/bin/fastvuln", dir, true, &stderr, &stderr); code != 0 || read(rc) != "global-pnpmfile="+path+"\n" {
		t.Errorf("--force: %d, rc %q", code, read(rc))
	}
}
