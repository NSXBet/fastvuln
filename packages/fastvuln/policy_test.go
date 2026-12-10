package fastvuln_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

func writePolicyFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exception(id, scope, expires string) string {
	return fmt.Sprintf("[[exceptions]]\nid = %q\nreason = \"Reviewed individually\"\nexpires = %q\n%s\n", id, expires, scope)
}

func TestPolicyMatching(t *testing.T) {
	fresh := c0.Add(-time.Hour)
	db := checkDB(t, &fresh)
	path := filepath.Join(t.TempDir(), "policy.toml")
	for _, tc := range []struct {
		name, id, scope, pkg, version string
		suppressed, active, malware   int
	}{
		{"id only", "GHSA-35jh", "", "lodash", "3.0.0", 1, 0, 0},
		{"id and package", "GHSA-35jh", `package = "lodash"`, "lodash", "3.0.0", 1, 0, 0},
		{"id and exact version", "GHSA-35jh", "package = \"lodash\"\nversion = \"3.0.0\"", "lodash", "3.0.0", 1, 0, 0},
		{"wrong version", "GHSA-35jh", "package = \"lodash\"\nversion = \"3.0.1\"", "lodash", "3.0.0", 0, 1, 0},
		{"wrong package", "GHSA-35jh", `package = "other"`, "lodash", "3.0.0", 0, 1, 0},
		{"wrong ecosystem", "GHSA-35jh", `ecosystem = "PyPI"`, "lodash", "3.0.0", 0, 1, 0},
		{"alias is not exact", "CVE-2021-23337", "", "lodash", "3.0.0", 0, 1, 0},
		{"other finding remains", "GHSA-35jh", "", "lodash", "4.17.20", 1, 1, 0},
		{"malware id only", "MAL-2026-1", "", "evil", "1.0.0", 0, 1, 1},
		{"malware missing version", "MAL-2026-1", `package = "evil"`, "evil", "1.0.0", 0, 1, 1},
		{"malware missing package", "MAL-2026-1", `version = "1.0.0"`, "evil", "1.0.0", 0, 1, 1},
		{"malware wrong version", "MAL-2026-1", "package = \"evil\"\nversion = \"1.0.1\"", "evil", "1.0.0", 0, 1, 1},
		{"malware missing ecosystem", "MAL-2026-1", "package = \"evil\"\nversion = \"1.0.0\"", "evil", "1.0.0", 0, 1, 1},
		{"malware exact scope", "MAL-2026-1", "ecosystem = \"npm\"\npackage = \"evil\"\nversion = \"1.0.0\"", "evil", "1.0.0", 1, 1, 0},
		{"npm case is exact", "GHSA-35jh", `package = "Lodash"`, "lodash", "3.0.0", 0, 1, 0},
		{"aliased advisory cannot suppress malware", "GHSA-evil", "package = \"evil\"\nversion = \"1.0.0\"", "evil", "1.0.0", 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writePolicyFixture(t, path, exception(tc.id, tc.scope, "2026-12-02"))
			q := fastvuln.Query{Ecosystem: "npm", Name: tc.pkg, Version: tc.version}
			rep, err := db.Check(context.Background(), []fastvuln.Query{q}, fastvuln.CheckOptions{PolicyFile: path})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Suppressed) != tc.suppressed || rep.Summary.Suppressed != tc.suppressed ||
				len(rep.Results[0].Findings) != tc.active || rep.Summary.Malware != tc.malware {
				t.Fatalf("unexpected report: %+v", rep)
			}
			want := fastvuln.ExitClean
			if tc.active != 0 {
				want = fastvuln.ExitFindings
			}
			if rep.ExitCode() != want {
				t.Fatalf("exit %d, want %d", rep.ExitCode(), want)
			}
			for _, s := range rep.Suppressed {
				if s.Query != q || len(s.Finding.IDs) != 1 || s.Finding.IDs[0] != tc.id ||
					s.Exception.Expires != "2026-12-02" || s.Exception.Reason != "Reviewed individually" ||
					s.Exception.Source != path {
					t.Fatalf("unexpected suppressed finding: %+v", s)
				}
				if tc.id == "MAL-2026-1" && s.Finding.Kind != vulndb.KindMalware {
					t.Fatalf("suppressed malware lost its kind: %+v", s)
				}
			}
		})
	}
}

func TestPolicyExpiryInOpenChecker(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)
	db, err := fastvuln.Open(fastvuln.Options{
		CacheDir: filepath.Dir(checkDB(t, &now).Dir()),
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.toml")
	writePolicyFixture(t, path, exception("GHSA-35jh", "", "2026-12-02"))
	c, err := db.NewChecker(fastvuln.CheckOptions{PolicyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	qs := []fastvuln.Query{{Ecosystem: "npm", Name: "lodash", Version: "3.0.0"}}
	before := c.Check(qs)
	if before.ExitCode() != fastvuln.ExitClean || before.Summary.Suppressed != 1 || len(before.ExpiredPolicy) != 0 {
		t.Fatalf("before expiry: %+v", before)
	}
	now = now.Add(time.Second).In(time.FixedZone("west", -3*3600))
	at := c.Check(qs)
	if at.ExitCode() != fastvuln.ExitFindings || len(at.Suppressed) != 0 ||
		len(at.ExpiredPolicy) != 1 || at.ExpiredPolicy[0].DaysLeft(now) != 0 {
		t.Fatalf("at expiry: %+v", at)
	}
	now = now.Add(-time.Second)
	afterRollback := c.Check(qs)
	if afterRollback.ExitCode() != fastvuln.ExitFindings || len(afterRollback.ExpiredPolicy) != 1 {
		t.Fatalf("clock rollback reactivated an exception: %+v", afterRollback)
	}
}

func TestPolicyPreservesLookupSemantics(t *testing.T) {
	shard, err := fst.BuildShardFromRanges("PyPI", []fst.ExtractedRange{
		{Pkg: "my-lib", Adv: "A", Intro: "1.0", Fixed: "1.0", Kind: fst.KindPoint},
	})
	if err != nil {
		t.Fatal(err)
	}
	npm, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: "other-lib", Adv: "A", Intro: "1.0.0", Fixed: "1.0.0", Kind: fst.KindPoint},
		{Pkg: "other-lib", Adv: "B", Intro: "bad-version", Fixed: "2.0.0", Kind: fst.KindFixedExclusive},
	})
	if err != nil {
		t.Fatal(err)
	}
	var bundle bytes.Buffer
	manifest := &fst.Manifest{BuiltAt: c0, Source: "osv", Shards: []string{"PyPI", "npm"}}
	if err := fst.PackBundleFromResults(&bundle, manifest, []*fst.BuildShardResult{{Shard: "PyPI", Data: shard}, {Shard: "npm", Data: npm}}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Install(bundle.Bytes(), localdb.State{Origin: "test", VerifiedAt: c0}, "5ba5"); err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: func() time.Time { return c0 }})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.toml")
	writePolicyFixture(t, path, exception("A", "ecosystem = \"PyPI\"\npackage = \"MY...lib\"\nversion = \"1.0\"", "2026-12-02")+
		exception("A", `package = "other-lib"`, "2026-12-02"))
	for _, tc := range []struct {
		name             string
		q                fastvuln.Query
		want             fastvuln.Verdict
		code, suppressed int
	}{
		{"normalizes PyPI names", fastvuln.Query{Ecosystem: "PyPI", Name: "my__LIB", Version: "1.0"}, fastvuln.VerdictNotVulnerable, 0, 1},
		{"keeps exact version spelling", fastvuln.Query{Ecosystem: "PyPI", Name: "my__LIB", Version: "1.0.0"}, fastvuln.VerdictVulnerable, 1, 0},
		{"retains unknown ranges", fastvuln.Query{Ecosystem: "npm", Name: "other-lib", Version: "1.0.0"}, fastvuln.VerdictUnknown, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := db.Check(context.Background(), []fastvuln.Query{tc.q}, fastvuln.CheckOptions{Strict: true, PolicyFile: path})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Results[0].Verdict != tc.want || rep.Summary.Suppressed != tc.suppressed || rep.ExitCode() != tc.code {
				t.Fatalf("report: %+v", rep)
			}
			if tc.want == fastvuln.VerdictUnknown && rep.Results[0].Reason != fastvuln.ReasonUnevaluableRange {
				t.Fatalf("unknown result: %+v", rep.Results[0])
			}
		})
	}
}

func TestPolicyRejectsLinkedAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.toml")
	writePolicyFixture(t, big, "#"+strings.Repeat("x", 64<<10))
	t.Run("oversized", func(t *testing.T) {
		if _, err := (fastvuln.PolicyOptions{File: big}).Load(c0); err == nil {
			t.Fatal("oversized policy accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "valid.toml")
		writePolicyFixture(t, target, "# no exceptions\n")
		link := filepath.Join(dir, "link.toml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		if _, err := (fastvuln.PolicyOptions{File: link}).Load(c0); err == nil {
			t.Fatal("symlink policy accepted")
		}
	})
}

func TestPolicyDoesNotMaskNoAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	writePolicyFixture(t, path, exception("GHSA-35jh", "", "2026-12-02"))
	stale := c0.Add(-3 * time.Hour)
	rep, err := checkDB(t, &stale).Check(context.Background(), []fastvuln.Query{
		{Ecosystem: "npm", Name: "lodash", Version: "3.0.0"},
	}, fastvuln.CheckOptions{PolicyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Suppressed != 1 || rep.ExitCode() != fastvuln.ExitNoAnswer {
		t.Fatalf("suppressed finding hid stale database: %+v", rep)
	}
}

func TestPolicyValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	for _, tc := range []struct {
		name, data, want string
	}{
		{"180 days", exception("A", "", c0.AddDate(0, 0, 180).Format(time.DateOnly)), ""},
		{"181 days", exception("A", "", c0.AddDate(0, 0, 181).Format(time.DateOnly)), "at most 180 days"},
		{"missing id", exception("", "", "2026-12-02"), "id must be non-empty"},
		{"blank reason", strings.Replace(exception("A", "", "2026-12-02"), "Reviewed individually", "  ", 1), "reason must be non-empty"},
		{"missing expiry", exception("A", "", ""), "expires must be a date"},
		{"invalid date", exception("A", "", "2026-02-30"), "expires must be a date"},
		{"unknown key", exception("A", `pakage = "lodash"`, "2026-12-02"), "unknown key"},
		{"broken TOML", "[[exceptions\n", "policy " + path},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writePolicyFixture(t, path, tc.data)
			list, err := (fastvuln.PolicyOptions{File: path}).Load(c0)
			if tc.want == "" {
				if err != nil || len(list) != 1 || list[0].DaysLeft(c0) != 180 {
					t.Fatalf("load = %+v, %v", list, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("load = %+v, %v, want %q", list, err, tc.want)
			}
		})
	}
}

func TestPolicySources(t *testing.T) {
	root, config := t.TempDir(), t.TempDir()
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	switch runtime.GOOS {
	case "windows":
		t.Setenv("AppData", config)
	case "darwin", "ios":
		t.Setenv("HOME", config)
	default:
		t.Setenv("XDG_CONFIG_HOME", config)
	}
	config, err = os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, ".fastvuln.toml")
	machine := filepath.Join(config, "fastvuln", "policy.toml")
	subdir := filepath.Join(root, "app")
	lockfile := filepath.Join(subdir, "package-lock.json")
	writePolicyFixture(t, filepath.Join(root, ".git"), "gitdir: elsewhere\n")
	writePolicyFixture(t, lockfile, "{}")
	writePolicyFixture(t, filepath.Join(subdir, ".fastvuln.toml"), "[[ignored")
	writePolicyFixture(t, project, exception("GHSA-35jh", "", "2026-12-02"))
	writePolicyFixture(t, machine, exception("GHSA-35jh", "", "2026-12-03"))
	list, err := fastvuln.LoadPolicy(lockfile, c0)
	if err != nil || len(list) != 2 || list[0].Source != project || list[1].Source != machine {
		t.Fatalf("discovery = %+v, %v", list, err)
	}
	list, err = (fastvuln.PolicyOptions{Root: lockfile, NoProject: true}).Load(c0)
	if err != nil || len(list) != 1 || list[0].Source != machine {
		t.Fatalf("skip project policy = %+v, %v", list, err)
	}
	fresh := c0.Add(-time.Hour)
	rep, err := checkDB(t, &fresh).Check(context.Background(), []fastvuln.Query{
		{Ecosystem: "npm", Name: "lodash", Version: "3.0.0"},
	}, fastvuln.CheckOptions{PolicyRoot: lockfile})
	if err != nil || len(rep.Suppressed) != 1 || rep.Suppressed[0].Exception.Source != project {
		t.Fatalf("project precedence = %+v, %v", rep, err)
	}
	writePolicyFixture(t, machine, "[[invalid")
	if _, err := fastvuln.LoadPolicy(lockfile, c0); err == nil {
		t.Fatal("invalid machine policy ignored")
	}
	list, err = (fastvuln.PolicyOptions{Root: lockfile, File: project}).Load(c0)
	if err != nil || len(list) != 1 || list[0].Source != project {
		t.Fatalf("override = %+v, %v", list, err)
	}
	if _, err := (fastvuln.PolicyOptions{Root: lockfile, File: filepath.Join(root, "missing.toml")}).Load(c0); err == nil {
		t.Fatal("missing explicit policy ignored")
	}
}
