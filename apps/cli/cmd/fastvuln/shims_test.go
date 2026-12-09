package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestShimTool(t *testing.T) {
	for _, tc := range []struct{ argv0, name, tool string }{
		{"npm", "npm", "npm"},
		{"/home/u/.config/fastvuln/shims/pip3", "pip3", "pip"},
		{"pip", "pip", "pip"},
		{"./uv", "uv", "uv"},
		{`C:\shims\UV.EXE`, "uv", "uv"},
		{"fastvuln", "", ""},
		{"fastvuln.test", "", ""},
		{"npx", "npx", "npx"},
		{"/shims/uvx", "uvx", "uvx"},
		{"pnpm", "pnpm", "pnpm"},
		{"yarn", "yarn", "yarn"},
		{"bun", "bun", "bun"},
		{"poetry", "poetry", "poetry"},
	} {
		name, tool := shimTool(tc.argv0)
		if name != tc.name || tool != tc.tool {
			t.Errorf("shimTool(%q) = %q, %q; want %q, %q", tc.argv0, name, tool, tc.name, tc.tool)
		}
	}
}

func TestShimsInstallUninstall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin", "fastvuln")
	other := filepath.Join(root, "bin", "other")
	for _, p := range []string{bin, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(dir string)
		wantErr string
		want    map[string]bool // shim -> still there after uninstall
	}{
		{name: "fresh directory", prepare: func(string) {}},
		{name: "replaces a link it owns", prepare: func(dir string) {
			_ = os.MkdirAll(dir, 0o755)
			_ = os.Symlink(filepath.Join(root, "gone", "fastvuln"), filepath.Join(dir, "uv"))
		}},
		{name: "refuses a regular file", wantErr: "not a link to a fastvuln binary", prepare: func(dir string) {
			_ = os.MkdirAll(dir, 0o755)
			_ = os.WriteFile(filepath.Join(dir, "pip"), []byte("mine"), 0o755)
		}, want: map[string]bool{"pip": true}},
		{name: "refuses a link to another program", wantErr: "not a link to a fastvuln binary", prepare: func(dir string) {
			_ = os.MkdirAll(dir, 0o755)
			_ = os.Symlink(other, filepath.Join(dir, "npm"))
		}, want: map[string]bool{"npm": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "shims")
			tc.prepare(dir)
			_, err := installShims(dir, bin, io.Discard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("installShims error = %v; want %q", err, tc.wantErr)
				}
				for _, name := range shimOrder { // nothing changed before the refusal
					if _, err := os.Lstat(filepath.Join(dir, name)); err == nil != tc.want[name] {
						t.Errorf("%s present = %v after a refusal", name, err == nil)
					}
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range shimOrder {
					if got, err := os.Readlink(filepath.Join(dir, name)); err != nil || got != bin {
						t.Errorf("%s -> %q, %v; want %q", name, got, err, bin)
					}
				}
				if _, err := installShims(dir, bin, io.Discard); err != nil {
					t.Fatalf("installing twice: %v", err)
				}
			}
			removed, err := uninstallShims(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantErr == "" && len(removed) != len(shimOrder) {
				t.Errorf("removed %v", removed)
			}
			for name := range tc.want {
				if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
					t.Errorf("uninstall removed %s, which fastvuln does not own", name)
				}
			}
		})
	}
}

func TestShimsUsage(t *testing.T) {
	var out, errb strings.Builder
	if code := shims(nil, &out, &errb); code != 2 {
		t.Errorf("no action: exit %d", code)
	}
	if code := shims([]string{"print", "--dir", "/x/shims"}, &out, &errb); code != 0 && runtime.GOOS != "windows" {
		t.Errorf("print: exit %d: %s", code, errb.String())
	}
	if runtime.GOOS != "windows" && (!strings.Contains(out.String(), `_.path = ["/x/shims"]`) || !strings.Contains(out.String(), `export PATH=/x/shims:"$PATH"`)) {
		t.Errorf("print output:\n%s", out.String())
	}
}

// A shim started first on PATH must reach the real tool, not itself, and a
// pip3 shim must reach pip3, not pip.
func TestRealToolSkipsShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shimDir, realDir := t.TempDir(), t.TempDir()
	if _, err := installShims(shimDir, self, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip", "pip3", "uv"} {
		if err := os.WriteFile(filepath.Join(realDir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+realDir)
	for _, name := range []string{"pip", "pip3", "uv"} {
		got, err := realTool(name)
		if err != nil || got != filepath.Join(realDir, name) {
			t.Errorf("realTool(%q) = %q, %v; want %s", name, got, err, filepath.Join(realDir, name))
		}
	}
	// With no real tool behind it, the shim is an error, not a loop.
	t.Setenv("PATH", shimDir)
	if got, err := realTool("npm"); err == nil {
		t.Errorf("realTool(npm) = %q; want an error", got)
	}
}

func TestShimsJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shims")
	var out, errOut bytes.Buffer
	if code := shims([]string{"print", "--dir", dir, "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("print --json = %d: %s", code, errOut.String())
	}
	var got shimsResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.Action != "print" || got.Dir != dir || !slices.Equal(got.Shims, shimOrder) {
		t.Errorf("print --json = %+v", got)
	}
}

func TestShimsInstallSkipsForeignProxyShims(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	t.Setenv("FASTVULN_PROXY", "")
	for _, foreign := range []string{"npx", "uvx", "pnpm", "yarn", "bun", "poetry"} {
		t.Run(foreign, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			t.Setenv("XDG_CONFIG_HOME", root)
			dir := filepath.Join(root, "shims")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(root, "old", "fastvuln")
			for _, name := range []string{"npm", "pip", "pip3", "uv"} {
				if err := os.Symlink(old, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			foreignPath := filepath.Join(dir, foreign)
			const contents = "#!/bin/sh\nprintf foreign\n"
			if err := os.WriteFile(foreignPath, []byte(contents), 0o755); err != nil {
				t.Fatal(err)
			}

			var out, errOut bytes.Buffer
			if code := shims([]string{"install", "--dir", dir, "--json"}, &out, &errOut); code != 0 {
				t.Fatalf("install exited %d: %s", code, &errOut)
			}
			var result shimsResult
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			want := slices.DeleteFunc(slices.Clone(shimOrder), func(name string) bool { return name == foreign })
			if !slices.Equal(result.Shims, want) || result.Bin == "" || result.Bin == old {
				t.Fatalf("install result %+v, want installed shims %v pointing at the new binary", result, want)
			}
			for _, name := range want {
				if got, err := os.Readlink(filepath.Join(dir, name)); err != nil || got != result.Bin {
					t.Errorf("%s points to %q, %v; want %q", name, got, err, result.Bin)
				}
			}
			if got, err := os.ReadFile(foreignPath); err != nil || string(got) != contents {
				t.Errorf("foreign shim changed: %q, %v", got, err)
			}
			if warning := errOut.String(); !strings.Contains(warning, "warning") ||
				!strings.Contains(warning, foreignPath) || !strings.Contains(warning, "move it away") ||
				!strings.Contains(warning, "fastvuln shims install --dir") {
				t.Errorf("missing replacement warning for %s: %s", foreignPath, warning)
			}
		})
	}
}
