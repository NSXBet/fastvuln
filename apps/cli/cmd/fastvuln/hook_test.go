package main

import (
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
