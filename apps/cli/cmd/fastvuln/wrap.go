package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// Wrappers: fastvuln npm|pip|uv <args> checks what the command is about to
// install, then runs the real tool with the same arguments. A command that
// installs nothing goes straight to the real tool (exec, no child process).
// An install is checked from the lockfile the tool will install from when
// that lockfile is current, which costs a few milliseconds; otherwise the
// tool resolves first without installing (npm --package-lock-only, uv lock,
// pip and uv pip --dry-run), and files that resolution rewrote are put back
// when the install is refused. The policy is the install hooks' one:
// malware, a vulnerability at or above FASTVULN_FATAL_SEVERITY (default
// high), a missing database, one without the ecosystem, a stale one (unless
// FASTVULN_ALLOW_STALE=1) and fastvuln failing refuse the install; lower
// vulnerabilities warn. FASTVULN_HOOK=0 skips the check for one command.

// installPlan is how one command's installs are found.
type installPlan struct {
	ecosystem string
	// lockfile, when set, is current and is what the command installs from.
	lockfile string
	// resolve, when set, asks the tool what it would install. It may rewrite
	// files (a lockfile, a manifest); restore puts them back.
	resolve    func(ctx context.Context) ([]fastvuln.Query, error)
	backup     []string // files resolve may rewrite, restored when refused
	policyFile string
}

func wrap(tool string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return wrapAs(tool, tool, "", args, stdin, stdout, stderr)
}

// wrapAs is wrap for a tool started under another name (a shim named pip3
// runs the real pip3 with the pip policy): name is what is looked up on PATH,
// tool is the policy, and shim is argv[0] for a shim invocation.
func wrapAs(name, tool, shim string, args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	l := startCommand(events.KindCheck, "install:"+tool, stderr)
	defer l.finish(&code)
	var policyFile string
	if shim != "" {
		var err error
		policyFile, err = shimPolicyFile(shim)
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: shim policy: %v\n", err)
			return l.fail(err)
		}
	}
	bin, err := realTool(name)
	if err != nil {
		l.ev.ErrorCode = errorCode(err)
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return 127
	}
	var plan *installPlan
	if !off(os.Getenv("FASTVULN_HOOK")) {
		if plan, err = planInstall(tool, bin, args); err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
	}
	if plan != nil {
		plan.policyFile = policyFile
		if code := checkInstall(l, plan, stderr); code != 0 {
			return code
		}
	}
	return execTool(bin, name, args, stdin, stdout, stderr, func() { l.finish(&code) })
}

// checkInstall applies the install policy to what plan finds; 0 lets the
// command run.
func checkInstall(l *cmdLog, plan *installPlan, stderr io.Writer) int {
	ctx := context.Background()
	saved, err := saveFiles(plan.backup)
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return l.fail(err)
	}
	refuse := func(code int) int {
		if err := saved.restore(); err != nil {
			fmt.Fprintf(stderr, "fastvuln: restore: %v\n", err)
		}
		return code
	}
	var queries []fastvuln.Query
	if plan.lockfile != "" {
		found, err := lockfile.Extract(ctx, plan.lockfile)
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		if len(found.Skipped) > 0 && found.Skipped[0].Reason == fastvuln.SkipUnreadable {
			fmt.Fprintf(stderr, "fastvuln: cannot read %s: %s\n", plan.lockfile, found.Skipped[0].Detail)
			l.ev.ErrorCode = events.ErrDisk
			return fastvuln.ExitNoAnswer
		}
		queries = found.Queries()
	} else {
		if queries, err = plan.resolve(ctx); err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return refuse(l.fail(err))
		}
	}
	rep, syncErr, err := installCheck(events.WithRecorder(ctx, l.rec), l, queries, plan.policyFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return refuse(l.fail(err))
	}
	l.answered(rep, syncErr)
	if msg := judge(rep, plan.ecosystem, stderr); msg != "" {
		fmt.Fprintln(stderr, msg)
		return refuse(fastvuln.ExitFindings)
	}
	if rep.Strict && rep.Summary.Unknown > 0 {
		fmt.Fprintln(stderr, "fastvuln: refusing unknown verdicts under FASTVULN_STRICT")
		return refuse(fastvuln.ExitNoAnswer)
	}
	return 0
}

// installCheck is check --sync for an install: the hooks' environment
// (FASTVULN_SYNC=0, FASTVULN_SYNC_TIMEOUT, FASTVULN_MAX_AGE,
// FASTVULN_CACHE_DIR, FASTVULN_OCI_REPO).
func installCheck(ctx context.Context, l *cmdLog, queries []fastvuln.Query, policyFile string, stderr io.Writer) (*fastvuln.Report, error, error) {
	maxAge, err := envDuration("FASTVULN_MAX_AGE", fastvuln.DefaultMaxAge)
	if err != nil {
		return nil, nil, err
	}
	timeout, err := envDuration("FASTVULN_SYNC_TIMEOUT", DefaultSyncTimeout)
	if err != nil {
		return nil, nil, err
	}
	db, err := openSources("", fastvuln.DefaultName)
	if err != nil {
		return nil, nil, err
	}
	syncOn, after, ref := !off(os.Getenv("FASTVULN_SYNC")), fastvuln.DefaultPollAfter, os.Getenv("FASTVULN_OCI_REPO")
	rf := refreshFlags{on: &syncOn, timeout: &timeout, pollAfter: &after, oci: ociFlags{ref: &ref}}
	synced, syncErr := rf.sync(ctx, l, db, maxAge, stderr)
	rep, err := db.Check(ctx, queries, db.options(fastvuln.CheckOptions{
		MaxAge: maxAge, Strict: on(os.Getenv("FASTVULN_STRICT")), PolicyFile: policyFile,
	}))
	if err != nil {
		return nil, nil, err
	}
	writeSuppressed(stderr, rep)
	rep.Sync = synced
	warnSources(stderr, rep)
	return rep, syncErr, nil
}

// judge returns why the install is refused, or "" and prints the warnings.
func judge(rep *fastvuln.Report, ecosystem string, stderr io.Writer) string {
	var missingOSV string
	switch rep.Database.Status {
	case localdb.Missing:
		missingOSV = databaseWarning(rep.Database)
	case localdb.Stale:
		if !on(os.Getenv("FASTVULN_ALLOW_STALE")) {
			return databaseWarning(rep.Database)
		}
		fmt.Fprintln(stderr, databaseWarning(rep.Database)+" (FASTVULN_ALLOW_STALE is set)")
	}
	fatal, err := fatalSeverity()
	if err != nil {
		if missingOSV != "" {
			return missingOSV
		}
		return "fastvuln: " + err.Error()
	}
	var blocked []string
	for _, r := range rep.Results {
		if missingOSV == "" && (r.Reason == fastvuln.ReasonNoDatabase || r.OSVUnavailable) {
			missingOSV = fmt.Sprintf("fastvuln: the local database has no %s data; sync from a stream that publishes it", ecosystem)
		}
		if r.Verdict == fastvuln.VerdictUnknown {
			fmt.Fprintf(stderr, "fastvuln: unknown verdict for %s %s@%s (%s)\n", r.Ecosystem, r.Name, r.Version, r.Reason)
		}
		for _, f := range r.Findings {
			what := fmt.Sprintf("%s vulnerability", f.Severity)
			if f.Kind == vulndb.KindMalware {
				what = "malicious package"
			}
			what = fmt.Sprintf("%s in %s@%s: %s", what, r.Name, r.Version, f.IDs[0])
			if link := f.URL(); link != "" {
				what += " " + link
			}
			if f.Kind == vulndb.KindMalware || fatal >= 0 && f.Severity >= vulndb.Severity(fatal) {
				blocked = append(blocked, what)
			} else {
				fmt.Fprintln(stderr, "fastvuln: "+what)
			}
		}
	}
	if len(blocked) > 0 {
		msg := "fastvuln blocked the install:\n  " + strings.Join(blocked, "\n  ")
		if missingOSV != "" {
			msg += "\n" + missingOSV
		}
		return msg
	}
	return missingOSV
}

// fatalSeverity is FASTVULN_FATAL_SEVERITY: -1 for none.
func fatalSeverity() (int, error) {
	switch v := os.Getenv("FASTVULN_FATAL_SEVERITY"); v {
	case "", "high":
		return int(vulndb.SeverityHigh), nil
	case "none":
		return -1, nil
	case "low":
		return int(vulndb.SeverityLow), nil
	case "medium":
		return int(vulndb.SeverityMedium), nil
	case "critical":
		return int(vulndb.SeverityCritical), nil
	default:
		return 0, fmt.Errorf("FASTVULN_FATAL_SEVERITY=%q: want none, low, medium, high or critical", v)
	}
}

func planInstall(tool, bin string, args []string) (*installPlan, error) {
	switch tool {
	case "npm":
		return planNpm(bin, args)
	case "pip":
		return planPip(bin, args)
	default:
		return planUv(bin, args)
	}
}

// --- npm ---

var npmInstall = []string{"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add",
	"ci", "clean-install", "ic", "install-clean", "isntall-clean", "update", "up", "upgrade", "udpate",
	"install-test", "it", "install-ci-test", "cit"}

// npmValueFlags take the next argument as their value.
var npmValueFlags = []string{"--registry", "--prefix", "-C", "--cache", "--userconfig", "--tag", "--workspace", "-w",
	"--omit", "--include", "--install-strategy", "--loglevel", "--before", "--save-prefix"}

func planNpm(bin string, args []string) (*installPlan, error) {
	sub, rest := subcommand(args, npmValueFlags)
	if !slices.Contains(npmInstall, sub) {
		return nil, nil
	}
	pkgs := positional(rest, npmValueFlags)
	global := slices.ContainsFunc(args, func(a string) bool { return a == "-g" || a == "--global" || a == "--location=global" })
	frozen := slices.Contains([]string{"ci", "clean-install", "ic", "install-clean", "isntall-clean", "install-ci-test", "cit"}, sub)
	plan := &installPlan{ecosystem: "npm"}
	if global {
		if len(pkgs) == 0 {
			return nil, nil // npm install -g alone installs nothing new
		}
		plan.resolve = func(ctx context.Context) ([]fastvuln.Query, error) {
			dir, err := os.MkdirTemp("", "fastvuln-npm-")
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(dir)
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}\n"), 0o600); err != nil {
				return nil, err
			}
			flags := slices.DeleteFunc(slices.Clone(rest), func(a string) bool { return a == "-g" || a == "--global" || a == "--location=global" })
			cmd := exec.CommandContext(ctx, bin, append([]string{"install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"}, flags...)...)
			cmd.Dir = dir
			if err := runQuiet(cmd); err != nil {
				return nil, err
			}
			return lockQueries(ctx, filepath.Join(dir, "package-lock.json"))
		}
		return plan, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	root := findUp(cwd, "package.json")
	if root == "" {
		return nil, nil // npm fails on its own
	}
	lock := filepath.Join(root, "npm-shrinkwrap.json")
	if !exists(lock) {
		lock = filepath.Join(root, "package-lock.json")
	}
	if frozen || len(pkgs) == 0 && sub != "update" && sub != "up" && sub != "upgrade" && sub != "udpate" && newer(lock, filepath.Join(root, "package.json")) {
		plan.lockfile = lock
		return plan, nil
	}
	plan.backup = []string{filepath.Join(root, "package.json"), lock}
	plan.resolve = func(ctx context.Context) ([]fastvuln.Query, error) {
		cmd := exec.CommandContext(ctx, bin, append(append([]string{sub}, rest...), "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error")...)
		if err := runQuiet(cmd); err != nil {
			return nil, err
		}
		return lockQueries(ctx, lock)
	}
	return plan, nil
}

// --- pip ---

func planPip(bin string, args []string) (*installPlan, error) {
	sub, rest := subcommand(args, []string{"--python", "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--use-feature", "--use-deprecated"})
	if sub != "install" || slices.Contains(rest, "--dry-run") {
		return nil, nil
	}
	return &installPlan{ecosystem: "PyPI", resolve: func(ctx context.Context) ([]fastvuln.Query, error) {
		report, err := os.CreateTemp("", "fastvuln-pip-*.json")
		if err != nil {
			return nil, err
		}
		_ = report.Close()
		defer os.Remove(report.Name())
		pre := args[:len(args)-len(rest)-1] // global options before "install"
		cmd := exec.CommandContext(ctx, bin, append(append(slices.Clone(pre), "install", "--dry-run", "--quiet", "--report", report.Name()), rest...)...)
		if err := runQuiet(cmd); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(report.Name())
		if err != nil {
			return nil, err
		}
		return pipReportQueries(data)
	}}, nil
}

// pipReportQueries reads pip's installation report: the index packages it
// would install. Direct URLs, directories and VCS checkouts have no
// registry version to look up.
func pipReportQueries(data []byte) ([]fastvuln.Query, error) {
	var report struct {
		Install []struct {
			IsDirect     bool `json:"is_direct"`
			DownloadInfo struct {
				DirInfo *json.RawMessage `json:"dir_info"`
				VCSInfo *json.RawMessage `json:"vcs_info"`
			} `json:"download_info"`
			Metadata struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"metadata"`
		} `json:"install"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("pip report: %w", err)
	}
	qs := make([]fastvuln.Query, 0, len(report.Install))
	for _, it := range report.Install {
		if it.IsDirect || it.DownloadInfo.DirInfo != nil || it.DownloadInfo.VCSInfo != nil {
			continue
		}
		qs = append(qs, fastvuln.Query{Ecosystem: "PyPI", Name: it.Metadata.Name, Version: it.Metadata.Version})
	}
	return qs, nil
}

// --- uv ---

// uvValueFlags take the next argument as their value.
var uvValueFlags = []string{"--directory", "--project", "--python", "-p", "--cache-dir", "--config-file", "--color",
	"--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--group", "--extra",
	"--package", "--with", "--with-requirements", "-r", "--requirements", "-c", "--constraints", "--constraint",
	"--overrides", "--override", "--target", "--prefix", "--env-file", "--resolution", "--prerelease", "--exclude-newer",
	"--index-strategy", "--keyring-provider", "--link-mode", "--compile-bytecode", "--refresh-package", "--reinstall-package",
	"--upgrade-package", "-P", "--no-binary-package", "--only-binary-package", "--optional", "--dev-group", "--branch", "--tag", "--rev"}

var uvWouldInstall = regexp.MustCompile(`(?m)^ \+ ([^\s=]+)==(\S+)\s*$`)

func planUv(bin string, args []string) (*installPlan, error) {
	sub, rest := subcommand(args, uvValueFlags)
	switch sub {
	case "pip":
		psub, prest := subcommand(rest, uvValueFlags)
		if psub != "install" && psub != "sync" || slices.Contains(prest, "--dry-run") {
			return nil, nil
		}
		pre := args[:len(args)-len(prest)-1]
		return &installPlan{ecosystem: "PyPI", resolve: func(ctx context.Context) ([]fastvuln.Query, error) {
			cmd := exec.CommandContext(ctx, bin, append(append(slices.Clone(pre), psub, "--dry-run"), prest...)...)
			var out bytes.Buffer
			cmd.Env = append(packageManagerEnv(), "FASTVULN_HOOK=0")
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Run(); err != nil {
				return nil, fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, out.String())
			}
			matches := uvWouldInstall.FindAllStringSubmatch(out.String(), -1)
			qs := make([]fastvuln.Query, 0, len(matches))
			for _, m := range matches {
				qs = append(qs, fastvuln.Query{Ecosystem: "PyPI", Name: m[1], Version: m[2]})
			}
			return qs, nil
		}}, nil
	case "sync", "run", "add":
	default:
		return nil, nil
	}
	if slices.Contains(rest, "--no-sync") || sub == "add" && slices.Contains(rest, "--frozen") {
		return nil, nil // nothing installed
	}
	dir, err := uvProjectDir(args)
	if err != nil {
		return nil, err
	}
	root := findUp(dir, "pyproject.toml")
	if root == "" {
		return nil, nil // a script or no project: uv decides alone
	}
	lockRoot := findUp(root, "uv.lock") // a workspace keeps one lockfile at its root
	if lockRoot == "" {
		lockRoot = root
	}
	lock := filepath.Join(lockRoot, "uv.lock")
	plan := &installPlan{ecosystem: "PyPI"}
	if sub != "add" && (slices.Contains(rest, "--frozen") || slices.Contains(rest, "--locked") || newer(lock, filepath.Join(root, "pyproject.toml"))) {
		if !exists(lock) {
			return nil, nil // --frozen without a lockfile: uv fails on its own
		}
		plan.lockfile = lock
		return plan, nil
	}
	plan.backup = []string{filepath.Join(root, "pyproject.toml"), lock}
	plan.resolve = func(ctx context.Context) ([]fastvuln.Query, error) {
		resolve := []string{"lock", "--quiet"}
		if sub == "add" {
			resolve = append([]string{"add", "--no-sync", "--quiet"}, rest...)
		}
		cmd := exec.CommandContext(ctx, bin, resolve...)
		cmd.Dir = root
		if err := runQuiet(cmd); err != nil {
			return nil, err
		}
		return lockQueries(ctx, lock)
	}
	return plan, nil
}

// uvProjectDir is the directory uv works in: --directory, then --project.
func uvProjectDir(args []string) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := cwd
	for _, name := range []string{"--directory", "--project"} {
		if v, ok := flagValue(args, name); ok {
			if !filepath.IsAbs(v) {
				v = filepath.Join(dir, v)
			}
			dir = v
		}
	}
	return dir, nil
}

// --- helpers ---

// subcommand returns the first positional argument and the arguments after
// it, skipping options and the values of valueFlags.
func subcommand(args, valueFlags []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return "", nil
		}
		if strings.HasPrefix(a, "-") {
			if slices.Contains(valueFlags, a) {
				i++
			}
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

// positional returns the arguments that are not options or option values.
func positional(args, valueFlags []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(out, args[i+1:]...)
		case strings.HasPrefix(a, "-"):
			if slices.Contains(valueFlags, a) {
				i++
			}
		default:
			out = append(out, a)
		}
	}
	return out
}

// flagValue finds --name value or --name=value.
func flagValue(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v, true
		}
	}
	return "", false
}

func lockQueries(ctx context.Context, path string) ([]fastvuln.Query, error) {
	found, err := lockfile.Extract(ctx, path)
	if err != nil {
		return nil, err
	}
	for _, s := range found.Skipped {
		if s.Reason == fastvuln.SkipUnreadable {
			return nil, fmt.Errorf("cannot read %s: %s", path, s.Detail)
		}
	}
	return found.Queries(), nil
}

// runQuiet runs a resolution step; its output is shown only when it fails.
func runQuiet(cmd *exec.Cmd) error {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = append(packageManagerEnv(), "FASTVULN_HOOK=0")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

// realTool finds tool on PATH, skipping this binary: a symlink named npm
// pointing at fastvuln must not call itself.
func realTool(tool string) (string, error) {
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	selfInfo, _ := os.Stat(self)
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			dir = "."
		}
		p, err := exec.LookPath(filepath.Join(dir, tool))
		if err != nil {
			continue
		}
		if r, err := filepath.EvalSymlinks(p); err == nil && r == self {
			continue
		}
		if info, err := os.Stat(p); err == nil && selfInfo != nil && os.SameFile(info, selfInfo) {
			continue // a hard link to this binary
		}
		return p, nil
	}
	return "", fmt.Errorf("%s is not on PATH", tool)
}

func findUp(dir, name string) string {
	for {
		if exists(filepath.Join(dir, name)) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// newer reports a written after b (both must exist).
func newer(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	return err == nil && !ai.ModTime().Before(bi.ModTime())
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

func off(v string) bool { return v == "0" || v == "false" || v == "no" }
func on(v string) bool  { return v == "1" || v == "true" || v == "yes" }

// savedFiles are files as they were before a resolution step.
type savedFiles map[string][]byte // nil content: the file did not exist

func saveFiles(paths []string) (savedFiles, error) {
	s := savedFiles{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			s[p] = nil
		case err != nil:
			return nil, err
		default:
			s[p] = data
		}
	}
	return s, nil
}

func (s savedFiles) restore() error {
	var errs []error
	for p, data := range s {
		if data == nil {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if cur, err := os.ReadFile(p); err == nil && bytes.Equal(cur, data) {
			continue
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
