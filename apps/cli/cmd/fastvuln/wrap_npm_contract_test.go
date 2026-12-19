package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func TestWrapNpmRefusesPrefix(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"--prefix", "./elsewhere", "install", "fixture"},
		{"install", "--prefix=./elsewhere", "fixture"},
		{"-C", "./elsewhere", "install", "fixture"},
		{"install", "-C=./elsewhere", "fixture"},
		{"install", "-Celsewhere", "fixture"},
		{"--pre", "./elsewhere", "ci"},
		{"ci", "--prefi=./elsewhere"},
		{"ci", "-fqC", "./elsewhere"},
		{"exec", "--prefix", "./elsewhere", "--", "fixture"},
	} {
		p, err := planNpm("npm", args, nil)
		if p != nil || err == nil || !strings.Contains(err.Error(), "run from the target directory") {
			t.Errorf("%v: plan %+v, error %v", args, p, err)
		}
	}
	for _, name := range []string{"npm_config_prefix", "NPM_CONFIG_PREFIX", "Npm_Config_PreFix"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "./elsewhere")
			p, err := planNpm("npm", []string{"install", "fixture"}, nil)
			if p != nil || err == nil || !strings.Contains(err.Error(), "run from the target directory") {
				t.Fatalf("plan %+v, error %v", p, err)
			}
		})
	}
	// Anything after -- is a positional value, including command arguments.
	if _, err := planNpm("npm", []string{"exec", "--", "fixture", "--prefix"}, nil); err != nil {
		t.Fatalf("operand treated as wrapper option: %v", err)
	}
}

func TestWrapNpmPreviewRejectsUnchangedLock(t *testing.T) {
	npm := fakePythonTool(t, "exit 0\n")
	t.Chdir(t.TempDir())
	writeContractFile(t, "package.json", "{}")
	writeContractFile(t, "package-lock.json", lockJSON(map[string]string{"fixture": "1.0.0"}))
	plan, err := planNpm(npm, []string{"install", "other"}, nil)
	if err != nil || plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v, error %v", plan, err)
	}
	if _, err := plan.resolve(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "fresh lockfile") {
		t.Fatalf("expected to reject unchanged lock, got %v", err)
	}
}

func TestWrapNpmNoSaveRestoresAfterChildFailure(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := fakePythonTool(t, `case "$1" in
config)
  printf '%s\n' 'global = false' 'location = "user"' 'package-lock = true' 'save = false';;
prefix)
  pwd;;
install)
  printf '%s' '{"name":"preview"}' > package.json
  printf '%s' '{"lockfileVersion":3,"packages":{"":{"name":"preview"},"node_modules/lodash":{"version":"4.17.21"}}}' > package-lock.json;;
ci)
  test "$(cat package.json)" = '{"name":"preview"}' || exit 90
  grep -q 4.17.21 package-lock.json || exit 91
  exit 37;;
*) exit 92;;
esac
`)
	t.Setenv("PATH", filepath.Dir(npm)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.Rename(npm, filepath.Join(filepath.Dir(npm), "npm")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	manifest, lock := `{"name":"original"}`, `{"lockfileVersion":3,"packages":{"":{}}}`
	writeContractFile(t, "package.json", manifest)
	writeContractFile(t, "package-lock.json", lock)
	var stderr bytes.Buffer
	if code := wrap("npm", []string{"install", "--no-save", "lodash"}, nil, &bytes.Buffer{}, &stderr); code != 37 {
		t.Fatalf("want final child exit 37 with judged inputs, got %d: %s", code, &stderr)
	}
	for path, want := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v, want %q", path, data, err, want)
		}
	}
}

// npm install --dry-run writes nothing, so the preview turns it off to get a
// lock to judge, and the wrapper puts the project files back afterwards.
func TestWrapNpmDryRunPreviewsThenRestores(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := fakePythonTool(t, `case "$1" in
config)
  printf '%s\n' 'global = false' 'location = "user"' 'package-lock = true' 'save = true' 'dry-run = true';;
prefix)
  pwd;;
install)
  case " $* " in *" --dry-run=false "*) ;; *) exit 0;; esac
  printf '%s' '{"name":"preview"}' > package.json
  printf '%s' '{"lockfileVersion":3,"packages":{"":{"name":"preview"},"node_modules/lodash":{"version":"4.17.21"}}}' > package-lock.json;;
ci)
  exit 37;;
*) exit 92;;
esac
`)
	t.Setenv("PATH", filepath.Dir(npm)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.Rename(npm, filepath.Join(filepath.Dir(npm), "npm")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	manifest, lock := `{"name":"original"}`, `{"lockfileVersion":3,"packages":{"":{}}}`
	writeContractFile(t, "package.json", manifest)
	writeContractFile(t, "package-lock.json", lock)
	var stderr bytes.Buffer
	if code := wrap("npm", []string{"install", "--dry-run", "lodash"}, nil, &bytes.Buffer{}, &stderr); code != 37 {
		t.Fatalf("want final child exit 37 after a judged preview, got %d: %s", code, &stderr)
	}
	for path, want := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v, want %q", path, data, err, want)
		}
	}
}

func TestWrapNpmPreviewRollbackRejectsReplacement(t *testing.T) {
	for _, link := range []bool{false, true} {
		name := "different regular file"
		if link {
			name = "symlink"
		}
		t.Run(name, func(t *testing.T) {
			if link && runtime.GOOS == "windows" {
				t.Skip("creating a symlink can require extra privileges")
			}
			t.Chdir(t.TempDir())
			writeContractFile(t, "package.json", "{}")
			writeContractFile(t, "sentinel", "do not write")
			plan, err := planNpm("npm", []string{"install", "fixture"}, nil)
			if err != nil || plan == nil || plan.resolve == nil {
				t.Fatalf("plan %+v, error %v", plan, err)
			}
			plan.resolve = func(_ context.Context, _ []string) ([]fastvuln.Query, error) {
				if err := os.Rename("package.json", "original"); err != nil {
					t.Fatal(err)
				}
				if link {
					if err := os.Symlink("sentinel", "package.json"); err != nil {
						t.Fatal(err)
					}
				} else {
					writeContractFile(t, "package.json", "replacement")
				}
				return nil, errors.New("fixture preview refused")
			}
			var stderr bytes.Buffer
			if got := checkInstall(&cmdLog{}, plan, &stderr); got != 2 {
				t.Fatalf("exit %d: %s", got, &stderr)
			}
			target, _ := os.ReadFile("package.json")
			sentinel, _ := os.ReadFile("sentinel")
			want := "replacement"
			if link {
				want = "do not write"
			}
			if string(target) != want || string(sentinel) != "do not write" ||
				!strings.Contains(stderr.String(), "not rolled back") {
				t.Fatalf("path %q, sentinel %q, stderr %s", target, sentinel, &stderr)
			}
		})
	}
}

func TestWrapNpmWorkspacePreviewRollback(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"members/a", "members/b"} {
		if err := os.MkdirAll(name, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeContractFile(t, "package.json", `{"workspaces":["members/*"]}`)
	before := map[string]string{
		"members/a/package.json": "{\n  \"name\": \"a\"\n}\n",
		"members/b/package.json": "{\n  \"name\": \"b\"\n}\n",
	}
	for name, body := range before {
		writeContractFile(t, name, body)
	}
	plan, err := planNpm("npm", []string{"install", "-w", "a", "fixture"}, nil)
	if err != nil || plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v, error %v", plan, err)
	}
	plan.resolve = func(_ context.Context, _ []string) ([]fastvuln.Query, error) {
		for name := range before {
			writeContractFile(t, name, "changed by preview")
		}
		return nil, errors.New("fixture preview refused")
	}
	if got := checkInstall(&cmdLog{}, plan, &bytes.Buffer{}); got != 2 {
		t.Fatalf("exit %d: want refusal", got)
	}
	for name, body := range before {
		if got, err := os.ReadFile(name); err != nil || string(got) != body {
			t.Errorf("%s got %q, %v, want %q", filepath.Clean(name), got, err, body)
		}
	}
}

func writeContractFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWrapNpmRefusesDisabledLock(t *testing.T) {
	t.Chdir(t.TempDir())
	writeContractFile(t, "package.json", "{}")
	for _, flag := range []string{"--no-package-lock", "--package-lock=false"} {
		plan, err := planNpm("npm", []string{"install", flag, "fixture"}, nil)
		if plan != nil || err == nil || !strings.Contains(err.Error(), "package-lock=false") {
			t.Errorf("%s: plan %+v, error %v", flag, plan, err)
		}
	}
}

func TestWrapNpmPreviewRollbackPreservesInPlaceEdit(t *testing.T) {
	npm := fakeNpm(t, lockJSON(map[string]string{"fixture": "1.0.0"}))
	t.Chdir(t.TempDir())
	writeContractFile(t, "package.json", "{}")
	plan, err := planNpm(npm, []string{"install", "fixture"}, nil)
	if err != nil || plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v, error %v", plan, err)
	}
	resolve := plan.resolve
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		if _, err := resolve(ctx, env); err != nil {
			t.Fatal(err)
		}
		// The original resolver has finished and taken its post-preview
		// snapshot. Another writer now edits the same file in place.
		writeContractFile(t, "package.json", "written by editor")
		return nil, errors.New("fixture preview refused")
	}
	var stderr bytes.Buffer
	if code := checkInstall(&cmdLog{}, plan, &stderr); code != 2 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	got, _ := os.ReadFile("package.json")
	if string(got) != "written by editor" || !strings.Contains(stderr.String(), "changed after npm preview") {
		t.Fatalf("manifest %q, stderr %s", got, &stderr)
	}
	if exists("package-lock.json") {
		t.Fatal("untouched preview lock was not removed")
	}
}

func TestWrapNpmUsesReportedProjectRoot(t *testing.T) {
	npm := fakePythonTool(t, `[ "$1" = prefix ] || exit 7
printf '%s\n' "$FASTVULN_TEST_NPM_ROOT"
`)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	writeContractFile(t, "package.json", `{"workspaces":["packages/{web,api}"]}`)
	for _, name := range []string{"tools/standalone", "packages/web"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(root, name)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			writeContractFile(t, "package.json", `{"name":"test","version":"1.0.0"}`)
			member := name == "packages/web"
			prefix := dir
			if member {
				prefix = root
			}
			t.Setenv("FASTVULN_TEST_NPM_ROOT", prefix)
			plan, err := planNpm(npm, []string{"ci"}, &installproxy.NpmInstallSettings{})
			if member {
				if plan != nil || !errors.Is(err, errNpmWorkspaceMember) || !strings.Contains(err.Error(), root) {
					t.Fatalf("plan %+v, error %v: want refusal naming %s", plan, err, root)
				}
			} else if want := filepath.Join(dir, "package-lock.json"); err != nil || plan == nil || plan.lockfile != want {
				t.Fatalf("plan %+v, error %v: want standalone lockfile %s", plan, err, want)
			}
		})
	}
}

func TestWrapNpmRefusesInstallWithoutPlan(t *testing.T) {
	npm := fakePythonTool(t, `[ "$1" = prefix ] || exit 7
pwd -P
`)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"manifestless child", []string{"install", "fixture"}, "has no package.json"},
		{"empty project", []string{"install", "fixture"}, "has no package.json"},
		{"bare global", []string{"install", "-g"}, "requires an explicit package"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if tc.name != "empty project" {
				writeContractFile(t, "package.json", "{}")
			}
			if tc.name == "manifestless child" {
				if err := os.MkdirAll("child/node_modules", 0o755); err != nil {
					t.Fatal(err)
				}
				t.Chdir("child")
			}
			plan, err := planNpm(npm, tc.args, &installproxy.NpmInstallSettings{Global: tc.name == "bare global"})
			if plan != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("plan %+v, error %v: want %q", plan, err, tc.want)
			}
		})
	}
}

func TestWrapNpmRefusesEmptyGlobalPreview(t *testing.T) {
	// npm consumes "0" as the flag value rather than a package.
	npm := fakeNpm(t, lockJSON(nil))
	plan, err := planNpm(npm, []string{"install", "-g", "--depth", "0"}, &installproxy.NpmInstallSettings{Global: true})
	if err != nil || plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v, error %v: want global preview", plan, err)
	}
	if _, err := plan.resolve(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "resolved no checkable package") {
		t.Fatalf("expected refusal of empty global preview, got %v", err)
	}
}

func TestWrapNpmRefusesUnmodeledLeadingOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--depth", "1", "install", "fixture"},
		{"--depth=1", "install", "fixture"},
		{"--fastvuln-test-unknown", "value", "install", "fixture"},
		{"--", "install", "fixture"},
		{"--location", "--global", "install", "fixture"},
		{"--workspaces", "null", "install", "fixture"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			plan, err := planNpm("npm", args, nil)
			if plan != nil || err == nil || !strings.Contains(err.Error(), "before the npm subcommand") {
				t.Fatalf("plan %+v, error %v: want a leading option refusal", plan, err)
			}
		})
	}
}
