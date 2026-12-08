package main

import (
	"strings"
	"testing"
)

func TestRenderPnpmfile(t *testing.T) {
	js, err := renderPnpmfile(`C:\Program Files\fast"vuln.exe`)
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
