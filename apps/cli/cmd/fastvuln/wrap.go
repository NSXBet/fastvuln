package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// Wrappers: fastvuln npm|pip|uv <args> checks what the command is about to
// install, then runs the real tool. Checked Python installs use wheels by
// default. A command that
// installs nothing goes straight to the real tool (exec, no child process).
// An install is checked from the lockfile the tool will install from when
// that lockfile is current, which costs a few milliseconds; otherwise the
// tool resolves first without installing (npm --package-lock-only, uv lock,
// pip and uv pip --dry-run), and files that resolution rewrote are put back
// when the install is refused. The policy is the install hooks' one:
// malware, a vulnerability at or above FASTVULN_FATAL_SEVERITY (default
// high), a missing database, one without the ecosystem, a stale one (unless
// FASTVULN_ALLOW_STALE=1) and fastvuln failing refuse the install; lower
// vulnerabilities warn. FASTVULN_HOOK=0 skips the pre-install check.
//
// With FASTVULN_PROXY=1 every command of a wrapped tool, the resolution
// step included, also runs behind the install proxy (proxy.go), as a child
// process: the proxy has to outlive it.

// installPlan is how one command's installs are found.
type installPlan struct {
	ecosystem string
	// lockfile, when set, is current and is what the command installs from.
	lockfile string
	// resolve, when set, asks the tool what it would install, running it
	// with env (nil: the default package manager environment). It may
	// rewrite files (a lockfile, a manifest); restore puts them back.
	resolve       func(ctx context.Context, env []string) ([]fastvuln.Query, error)
	backup        []string // files resolve may rewrite, restored when refused
	rollbackFinal *fileRollback
	npmAfter      savedFiles // post-preview identities and hashes
	npm           *npmReplay
	policyFile    string
	python        *pythonInstall
	pip           *pipReplay
	runner        *checkedRunner
}

type npmReplay struct {
	args     []string
	lockOnly bool
	noSave   bool
	original savedFiles
}

func wrap(tool string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return wrapAs(tool, tool, "", args, stdin, stdout, stderr)
}

// wrapAs is wrap for a tool started under another name (a shim named pip3
// runs the real pip3 with the pip policy): name is what is looked up on PATH,
// tool is the policy, and shim is argv[0] for a shim invocation.
func wrapAs(name, tool, shim string, args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	// These tools already have their own install behavior. With no
	// proxy, hand off before reading policy or recording a second check.
	if nativeCheckTool(tool) && !proxyWanted(tool) {
		bin, err := realTool(name)
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return 127
		}
		env := os.Environ()
		if on(os.Getenv("FASTVULN_PROXY")) {
			env = packageManagerEnv()
			if tool == "yarn" {
				if err := validateInheritedYarnProxy(bin, args, env); err != nil {
					fmt.Fprintf(stderr, "fastvuln: install proxy: %v\n", err)
					return fastvuln.ExitNoAnswer
				}
			}
		}
		return execTool(bin, name, args, env, stdin, stdout, stderr, func() {})
	}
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
	var npmInstallRequested bool
	if tool == "npm" {
		// Refuse before proxy configuration queries or an unchecked handoff.
		if err := npmPrefixRefusal(args); err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		sub, _, err := npmWrapCommand(args)
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		npmInstallRequested = slices.Contains(npmInstall, sub)
	}
	bin, err := realTool(name)
	if err != nil {
		l.ev.ErrorCode = errorCode(err)
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return 127
	}
	handoff := func() { l.finish(&code) }
	precheck, useProxy := !off(os.Getenv("FASTVULN_HOOK")), proxyWanted(tool)
	var npm *installproxy.NpmInstallSettings
	if npmInstallRequested {
		if err := npmLockRefusal(args); err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		settings, err := installproxy.ReadNpmInstallSettings(context.Background(), packageManagerEnv(), "", bin, args)
		if err != nil {
			// npm config refuses an implicit workspace selection on
			// some versions. Prefix can still report the actual root.
			if precheck {
				if _, rootErr := npmLocalProjectRoot(bin, args); errors.Is(rootErr, errNpmWorkspaceMember) {
					err = rootErr
				}
			}
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		if err := requireNpmInstallSettings(&settings); err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return l.fail(err)
		}
		npm = &settings
	}
	// An explicit pip proxy beats the proxy in the child environment. This
	// also applies to commands with no precheck and to nested wrappers.
	if tool == "pip" && on(os.Getenv("FASTVULN_PROXY")) && pipHasProxyFlag(args) {
		err := errors.New("pip --proxy would override the install proxy; configure your upstream via PIP_PROXY or pip.conf")
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		l.ev.Proxy = events.ProxyNoAnswer
		return l.fail(err)
	}
	if !precheck && !useProxy {
		return execTool(bin, name, args, packageManagerEnv(), stdin, stdout, stderr, handoff)
	}
	var db *installDB
	// With FASTVULN_PROXY=1 the resolution step and the real command both
	// run behind the install proxy (proxy.go), which refuses the download
	// of a package version the policy below refuses.
	var session *proxySession
	if useProxy {
		db = newInstallDB(l, stderr)
		db.policyFile = policyFile
		defer db.close()
		ctx, stop := signal.NotifyContext(db.ctx, forwardedSignals...)
		defer stop()
		db.ctx = ctx
		stderr = sharedWriter(stderr)
		db.stderr = stderr
		if session, err = startProxySession(tool, bin, args, db, stderr, npm); err != nil {
			fmt.Fprintf(stderr, "fastvuln: install proxy: %v\n", err)
			l.ev.Proxy = events.ProxyNoAnswer
			return l.fail(err)
		}
		defer session.close()
		if err := ctx.Err(); err != nil {
			fmt.Fprintf(stderr, "fastvuln: install proxy: %v\n", err)
			l.ev.Proxy = events.ProxyNoAnswer
			return l.fail(err)
		}
	}
	env := session.environ()
	ctx := context.Background()
	if db != nil {
		ctx = db.ctx
	}
	var rollback *fileRollback
	var restoreNpm bool
	if precheck {
		plan, err := planInstall(tool, bin, args, npm)
		if err == nil && npm != nil && (plan == nil || plan.lockfile == "" && plan.resolve == nil) {
			err = errors.New("cannot build a pre-install check plan for this npm command")
		}
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return session.finish(l, l.fail(err), false, stderr)
		}
		if plan != nil {
			if plan.runner != nil {
				defer plan.runner.close()
			}
			plan.policyFile = policyFile
			if code := checkInstallWithProxy(l, plan, db, env, session.through(stderr), session); code != 0 {
				return session.finish(l, code, false, stderr)
			}
			rollback = plan.rollbackFinal
			if plan.runner != nil {
				toolCode, childExit := plan.runner.run(ctx, env, stdin, stdout, stderr)
				if session != nil {
					l.ev.ChildExit = childExit
					if childExit == nil && len(session.proxy.Refusals()) != 0 {
						toolCode = fastvuln.ExitFindings
					}
				}
				return session.finish(l, toolCode, childExit != nil, stderr)
			}
			if replay := plan.npm; replay != nil {
				args = replay.args
				restoreNpm = replay.noSave
				if restoreNpm {
					defer func() {
						if err := replay.original.restore(plan.npmAfter, false); err != nil {
							fmt.Fprintf(stderr, "fastvuln: cannot restore npm preview inputs: %v\n", err)
							if code == 0 {
								code = l.fail(err)
							}
						}
					}()
				}
				if replay.lockOnly {
					return session.finish(l, 0, false, stderr)
				}
			}
			if plan.pip != nil {
				toolCode, childExit := plan.pip.run(ctx, bin, name, env, session, stdin, stdout, stderr)
				if session != nil {
					l.ev.ChildExit = childExit
				}
				return session.finish(l, toolCode, childExit != nil, stderr)
			}
			if plan.python != nil {
				args = plan.python.args
				if tool == "uv" && plan.resolve == nil && !plan.python.allowSource {
					// Some uv commands forward trailing flags to a child command.
					// A forwarded --no-build is not a uv build restriction.
					if env == nil {
						env = packageManagerEnv()
					}
					env = uvNoBuildEnv(slices.Clone(env))
				}
			}
		}
	}
	if env == nil {
		env = packageManagerEnv()
	}
	if session == nil && rollback == nil && !restoreNpm {
		return execTool(bin, name, args, env, stdin, stdout, stderr, handoff)
	}
	toolCode, childExit := runTool(ctx, bin, name, args, env, stdin, stdout, stderr)
	code = session.finish(l, toolCode, true, stderr)
	if session != nil {
		l.ev.ChildExit = childExit
	}
	if code != 0 && rollback != nil {
		// A final proxy refusal may fail a command even if its child
		// returned zero. Only keep the edits after the final verdict.
		rollback.before.restoreReporting(stderr, rollback.after, true)
	}
	return code
}

// checkInstall applies the install policy to what plan finds; 0 lets the
// command run.
func checkInstall(l *cmdLog, plan *installPlan, stderr io.Writer) int {
	return checkInstallWithProxy(l, plan, nil, nil, stderr, nil)
}

// env is the environment of the resolution step (nil: the default package
// manager environment). db is shared with the proxy when it is enabled.
func checkInstallWithProxy(l *cmdLog, plan *installPlan, db *installDB, env []string, stderr io.Writer, session *proxySession) int {
	if plan.python != nil && plan.python.allowSource {
		fmt.Fprintf(stderr, "fastvuln: warning: %s is set; source builds can run package code before the check\n", allowSourceBuild)
	}
	if plan.lockfile == "" && plan.resolve == nil {
		return 0 // Only the build restriction applies to this uv command.
	}
	ctx := context.Background()
	if db != nil {
		ctx = db.ctx
	}
	saved, err := saveFiles(plan.backup)
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return l.fail(err)
	}
	refuse := func(code int) int {
		expected := plan.npmAfter
		if plan.rollbackFinal != nil {
			expected = plan.rollbackFinal.after
		}
		saved.restoreReporting(stderr, expected, plan.ecosystem == "PyPI")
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
		queries, err = plan.resolve(ctx, env)
		if ctx.Err() != nil {
			fmt.Fprintf(stderr, "fastvuln: resolution interrupted: %v\n", ctx.Err())
			return refuse(l.fail(ctx.Err()))
		}
		if session != nil && len(session.proxy.Refusals()) != 0 {
			// Some resolvers tolerate a refused download and return success.
			// finish still decides between a finding and an unknown.
			return refuse(fastvuln.ExitFindings)
		}
		if err != nil {
			fmt.Fprintf(stderr, "fastvuln: %v\n", err)
			return refuse(l.fail(err))
		}
	}
	var rep *fastvuln.Report
	if db == nil {
		var syncErr error
		rep, syncErr, err = installCheck(events.WithRecorder(ctx, l.rec), l, queries, plan.policyFile, stderr)
		if err == nil {
			l.answered(rep, syncErr)
		}
	} else {
		rep, err = db.check(queries)
		if err == nil {
			err = ctx.Err()
		}
		if session != nil {
			session.precheck = rep
		}
		if err == nil {
			writeSuppressed(stderr, rep)
			warnSources(stderr, rep)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return refuse(l.fail(err))
	}
	var msg string
	if session != nil {
		msg, err = judgeProxy(rep, plan.ecosystem, stderr)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return refuse(l.fail(err))
		}
	} else {
		msg = judge(rep, plan.ecosystem, stderr)
	}
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return refuse(fastvuln.ExitFindings)
	}
	if rep.Strict && rep.Summary.Unknown > 0 {
		fmt.Fprintln(stderr, "fastvuln: refusing unknown verdicts under FASTVULN_STRICT")
		return refuse(fastvuln.ExitNoAnswer)
	}
	if plan.npm != nil {
		if err := plan.npmAfter.verifyCurrent(); err != nil {
			fmt.Fprintf(stderr, "fastvuln: npm preview inputs changed before install: %v\n", err)
			return refuse(l.fail(err))
		}
		plan.npm.original = saved
	}
	if plan.rollbackFinal != nil {
		plan.rollbackFinal.before = saved
	}
	return 0
}

// installCheck answers a non-proxy wrapper with the environment of the hooks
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
	rep, err := db.Check(ctx, queries, installOptions(db, maxAge, policyFile))
	if err != nil {
		return nil, nil, err
	}
	writeSuppressed(stderr, rep)
	rep.Sync = synced
	warnSources(stderr, rep)
	return rep, syncErr, nil
}

// installDB is opened and synced once. The proxy and its precheck share it.
type installDB struct {
	ctx        context.Context
	stderr     io.Writer
	policyFile string

	once   sync.Once
	err    error
	db     *localSources
	maxAge time.Duration
	// A proxy decision may refresh from a goroutine and outlive shutdown.
	// Publish its completed metrics without making the finalizer wait.
	refresh atomic.Pointer[installRefresh]

	// reading is held shared by every answer for as long as it reads the
	// database, and exclusively by close: the database is never closed
	// (its files unmapped) under a decision of the install proxy.
	reading  sync.RWMutex
	checker  *fastvuln.Checker
	checkErr error
	closed   bool
}

type installRefresh struct {
	attempt bool
	outcome string
	err     error
	sources []events.SourceSync
}

func installOptions(db *localSources, maxAge time.Duration, policyFile string) fastvuln.CheckOptions {
	return db.options(fastvuln.CheckOptions{
		MaxAge: maxAge, Strict: on(os.Getenv("FASTVULN_STRICT")), PolicyFile: policyFile,
	})
}

func newInstallDB(l *cmdLog, stderr io.Writer) *installDB {
	return &installDB{ctx: events.WithRecorder(context.Background(), l.rec), stderr: stderr}
}

// open opens the database and syncs it when due. A failed sync is reported
// and not fatal: the checks answer from the installed database and its
// freshness decides.
func (d *installDB) open() error {
	d.once.Do(func() {
		if d.err = d.ctx.Err(); d.err != nil {
			return
		}
		var timeout time.Duration
		if d.maxAge, d.err = envDuration("FASTVULN_MAX_AGE", fastvuln.DefaultMaxAge); d.err != nil {
			return
		}
		if timeout, d.err = envDuration("FASTVULN_SYNC_TIMEOUT", DefaultSyncTimeout); d.err != nil {
			return
		}
		if d.db, d.err = openSources("", fastvuln.DefaultName); d.err != nil {
			return
		}
		on, after, ref := !off(os.Getenv("FASTVULN_SYNC")), fastvuln.DefaultPollAfter, os.Getenv("FASTVULN_OCI_REPO")
		rf := refreshFlags{on: &on, timeout: &timeout, pollAfter: &after, oci: ociFlags{ref: &ref}}
		var refreshLog cmdLog
		if rep, err := rf.sync(d.ctx, &refreshLog, d.db, d.maxAge, d.stderr); rep != nil {
			d.refresh.Store(&installRefresh{
				attempt: refreshLog.ev.SyncAttempt, outcome: refreshLog.ev.Outcome,
				err: err, sources: refreshLog.ev.Sources,
			})
		}
	})
	return d.err
}

// check is check --sync for the pre-install check.
func (d *installDB) check(queries []fastvuln.Query) (*fastvuln.Report, error) {
	if err := d.open(); err != nil {
		return nil, err
	}
	return d.db.Check(d.ctx, queries, installOptions(d.db, d.maxAge, d.policyFile))
}

// recordMetrics folds the precheck and proxy into the wrapper's one event.
func (d *installDB) recordMetrics(l *cmdLog, rep *fastvuln.Report) {
	commandErr := l.ev.ErrorCode
	var syncErr error
	if r := d.refresh.Load(); r != nil {
		l.ev.SyncAttempt, l.ev.Outcome, l.ev.Sources, syncErr = r.attempt, r.outcome, r.sources, r.err
	}
	if rep != nil {
		l.answered(rep, syncErr)
	} else if syncErr != nil {
		l.ev.ErrorCode = errorCode(syncErr)
	}
	if commandErr != "" {
		l.ev.ErrorCode = commandErr
	}
}

// answer checks queries against one snapshot of the database kept open for
// the command: the install proxy asks once per download, from many
// goroutines. The wrapper records one event with all the answers.
func (d *installDB) answer(queries []fastvuln.Query) (*fastvuln.Report, error) {
	if err := d.open(); err != nil {
		return nil, err
	}
	d.reading.RLock()
	if d.checker == nil && d.checkErr == nil && !d.closed {
		// The first answer opens the snapshot, alone.
		d.reading.RUnlock()
		d.reading.Lock()
		if d.checker == nil && d.checkErr == nil && !d.closed {
			d.checker, d.checkErr = d.db.NewChecker(installOptions(d.db, d.maxAge, d.policyFile))
		}
		d.reading.Unlock()
		d.reading.RLock()
	}
	defer d.reading.RUnlock()
	switch {
	case d.closed:
		return nil, errInstallDBClosed
	case d.checkErr != nil:
		return nil, d.checkErr
	}
	return d.checker.CheckNpmAliases(queries)
}

var errInstallDBClosed = errors.New("the command is over")

// close waits for the answers being read, then closes the snapshot. An
// answer asked for later is an error, never a read of a closed database.
func (d *installDB) close() {
	d.reading.Lock()
	defer d.reading.Unlock()
	d.closed = true
	if d.checker != nil {
		_ = d.checker.Close()
		d.checker = nil
	}
}

// blockedHeader starts the message of an install refused for what it
// installs.
const blockedHeader = "fastvuln blocked the install:"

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
		msg := blockedHeader + "\n  " + strings.Join(blocked, "\n  ")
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

func planInstall(tool, bin string, args []string, npm *installproxy.NpmInstallSettings) (*installPlan, error) {
	switch tool {
	case "npm":
		return planNpm(bin, args, npm)
	case "npx":
		return planNpmRunner(pairedNpm(bin), "npx", args)
	case "pip":
		return planPip(bin, args)
	case "uv":
		return planUv(bin, args)
	case "uvx":
		return planUvRunner(pairedUv(bin), nil, args, false)
	default:
		return nil, nil
	}
}

// --- npm ---

var npmInstall = []string{"install", "ci", "update", "install-test", "install-ci-test"}

// npmValueFlags take the next argument as their value.
var npmValueFlags = []string{"--registry", "--prefix", "-C", "--cache", "--userconfig", "--globalconfig", "--tag", "--workspace", "-w",
	"--omit", "--include", "--install-strategy", "--loglevel", "--before", "--save-prefix", "--location"}

var npmBoolFlags = []string{
	"-g", "--global", "--no-global", "--local", "-local",
	"--save", "--no-save", "--package-lock", "--no-package-lock",
	"--workspaces", "--no-workspaces", "--ws", "-ws", "--no-ws",
	"--include-workspace-root", "--no-include-workspace-root", "--iwr", "-iwr",
	"--version", "-v", "--help", "--usage", "-h", "-H", "-?",
}

// Only skip leading options with known operand rules. Treating an
// unmodeled option as a switch can misread its value as the command.
// Stop at the real subcommand and leave its arguments to the planner.
func npmSubcommand(args []string) (string, []string, error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			command, err := canonicalNpmCommand(arg)
			return command, args[i+1:], err
		}
		flag, value, inline := strings.Cut(arg, "=")
		switch {
		case slices.Contains(npmValueFlags, flag):
			if !inline && i+1 < len(args) {
				i++
				value = args[i]
			}
			if value == "" || strings.HasPrefix(value, "-") {
				return "", nil, fmt.Errorf("npm option %q needs a value before the npm subcommand", flag)
			}
		case slices.Contains(npmBoolFlags, flag):
			if !inline && i+1 < len(args) {
				// npm accepts a separated explicit boolean. Do not
				// guess how a nullable flag will interpret "null".
				switch args[i+1] {
				case "true", "false":
					i++
				case "null":
					return "", nil, fmt.Errorf("unsupported null value for %q before the npm subcommand", flag)
				}
			}
			if inline && value != "true" && value != "false" {
				return "", nil, fmt.Errorf("unsupported value for %q before the npm subcommand; use true or false", flag)
			}
		default:
			return "", nil, fmt.Errorf("unsupported option %q before the npm subcommand", flag)
		}
	}
	return "", nil, nil
}

// npm runners model some leading flags the install parser does not, such
// as npm -p exec. Keep that routing only so the strict runner parser can
// validate the entire invocation. Never use it to allow an install.
func npmWrapCommand(args []string) (string, []string, error) {
	sub, rest, err := npmSubcommand(args)
	if err != nil {
		if runner := npmRunnerCommand(args); runner != "" {
			return runner, nil, nil
		}
	}
	return sub, rest, err
}

// npmPreviewOptions reads explicit routing flags on either side of the
// subcommand. A global preview runs locally in a scratch directory, so its
// argv must not keep flags that would redirect npm out of that directory.
func npmPreviewOptions(args []string) (global bool, localArgs []string) {
	var location string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			localArgs = append(localArgs, args[i:]...)
			break
		}
		start := i
		flag, value, inline := strings.Cut(args[i], "=")
		if !inline && slices.Contains(npmValueFlags, flag) && i+1 < len(args) && args[i+1] != "--" {
			i++
			value = args[i]
		}
		switch flag {
		case "-g", "--global", "--no-global", "--local", "-local":
			if !inline && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
				i++
				value = args[i]
			}
			global = (flag == "-g" || flag == "--global") != (value == "false")
		case "--location":
			location = value
		default:
			localArgs = append(localArgs, args[start:i+1]...)
		}
	}
	return global || location == "global", localArgs
}

// npm accepts prefix abbreviations and the short flag without a space.
// A prefix selects another project or global configuration before our check.
var errNpmPrefix = errors.New("npm prefix routing is not covered; remove the prefix override and run from the target directory")

func npmPrefixRefusal(args []string) error {
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if value != "" && (strings.EqualFold(name, "npm_config_prefix") || name == "PREFIX") {
			return errNpmPrefix
		}
	}
	for _, arg := range args {
		if arg == "--" {
			break
		}
		flag, _, _ := strings.Cut(arg, "=")
		if !strings.HasPrefix(flag, "-") {
			continue
		}
		long := strings.TrimLeft(flag, "-")
		for strings.HasPrefix(long, "no-") {
			long = strings.TrimPrefix(long, "no-")
		}
		// nopt also expands clusters of its one-letter aliases.
		short := strings.TrimLeft(flag, "-")
		const npmSingleLetterFlags = "?BCDEHLOPSacdfghlmnpqsvwy"
		cluster := strings.ContainsRune(short, 'C') && !strings.ContainsFunc(short, func(r rune) bool {
			return !strings.ContainsRune(npmSingleLetterFlags, r)
		})
		_, prefixAbbrev := strings.CutPrefix("prefix", long)
		if len(long) >= len("pre") && prefixAbbrev ||
			strings.HasPrefix(short, "C") || cluster {
			return errNpmPrefix
		}
	}
	return nil
}

var errNpmLockDisabled = errors.New("npm package-lock=false is not covered; enable package-lock and retry")

func npmLockRefusal(args []string) error {
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--no-package-lock" || arg == "--no-package-lock=true" || arg == "--package-lock=false" ||
			arg == "--package-lock" && i+1 < len(args) && args[i+1] == "false" {
			return errNpmLockDisabled
		}
	}
	return nil
}

func requireNpmInstallSettings(cfg *installproxy.NpmInstallSettings) error {
	if cfg != nil && cfg.LockDisabled {
		return errNpmLockDisabled
	}
	return nil
}

// A no-save or dry-run request applies to the real install. The preview must
// write a lock so we can judge the resolved versions; the caller restores it.
func npmLockPreview(args []string, noSave bool) []string {
	var preview []string
	end := slices.Index(args, "--")
	if end == -1 {
		end = len(args)
	}
	preview = append(preview, args[:end]...)
	preview = append(preview, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error")
	if noSave {
		preview = append(preview, "--save=true", "--dry-run=false")
	}
	return append(preview, args[end:]...)
}

func planNpm(bin string, args []string, cfg *installproxy.NpmInstallSettings) (*installPlan, error) {
	if err := npmPrefixRefusal(args); err != nil {
		return nil, err
	}
	sub, rest, err := npmWrapCommand(args)
	if err != nil {
		return nil, err
	}
	if sub == "exec" || sub == "init" {
		return planNpmRunner(bin, sub, args)
	}
	if !slices.Contains(npmInstall, sub) {
		return nil, nil
	}
	if err := npmLockRefusal(args); err != nil {
		return nil, err
	}
	if err := requireNpmInstallSettings(cfg); err != nil {
		return nil, err
	}
	pkgs := positional(rest, npmValueFlags)
	subIndex := len(args) - len(rest) - 1
	global, localArgs := npmPreviewOptions(slices.Delete(slices.Clone(args), subIndex, subIndex+1))
	noSave := false
	if cfg != nil {
		global, noSave = cfg.Global, cfg.SaveDisabled || cfg.DryRun
	}
	frozen := sub == "ci" || sub == "install-ci-test"
	plan := &installPlan{ecosystem: "npm"}
	if global {
		if len(pkgs) == 0 {
			return nil, errors.New("npm global install requires an explicit package to pre-check")
		}
		if cfg != nil && cfg.ConfigHidden {
			return nil, errors.New("cannot verify npm's user or global config path: npm redacts a UUID-like segment in it that matches more than one directory")
		}
		plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
			dir, err := os.MkdirTemp("", "fastvuln-npm-")
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(dir)
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}\n"), 0o600); err != nil {
				return nil, err
			}
			// The scratch project can replay a user or project npmrc
			// that made the real command global. Regain local preview
			// mode with CLI overrides, not by editing those files.
			flags := []string{"--global=false", "--location=project"}
			if cfg != nil {
				if err := copyNpmPreviewConfig(cfg, dir); err != nil {
					return nil, err
				}
				if cfg.UserConfig != "" {
					flags = append(flags, "--userconfig="+cfg.UserConfig)
				}
				if cfg.GlobalConfig != "" {
					flags = append(flags, "--globalconfig="+cfg.GlobalConfig)
				}
			}
			end := slices.Index(localArgs, "--")
			if end == -1 {
				end = len(localArgs)
			}
			preview := npmLockPreview(append([]string{"install"}, slices.Insert(slices.Clone(localArgs), end, flags...)...), noSave)
			cmd := resolutionCommand(ctx, bin, preview...)
			cmd.Dir = dir
			if err := runQuiet(cmd, env); err != nil {
				return nil, err
			}
			queries, err := lockQueries(ctx, filepath.Join(dir, "package-lock.json"))
			if err == nil && len(queries) == 0 {
				err = errors.New("npm global preview resolved no checkable package; specify the package to install")
			}
			return queries, err
		}
		return plan, nil
	}
	var root string
	if cfg != nil {
		var err error
		root, err = npmLocalProjectRoot(bin, args)
		if err != nil {
			return nil, err
		}
	} else {
		// Planner tests can supply a directory and lock without running npm.
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		root = findUp(cwd, "package.json")
	}
	if root == "" {
		return nil, errors.New("npm project has no package.json; run from a project with a package.json")
	}
	manifest := filepath.Join(root, "package.json")
	info, err := os.Stat(manifest)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("npm project root %q has no package.json; run from a project with a package.json", root)
	case err != nil:
		return nil, fmt.Errorf("cannot read npm project manifest %q: %w", manifest, err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("npm project manifest %q is not a regular file", manifest)
	}
	lock := filepath.Join(root, "npm-shrinkwrap.json")
	if !exists(lock) {
		lock = filepath.Join(root, "package-lock.json")
	}
	if frozen {
		plan.lockfile = lock
		return plan, nil
	}
	argv, replayArgs := slices.Clone(args), slices.Clone(args)
	// npm install can repair a lock or select a new version. After the
	// verdict, npm ci verifies the lock and won't install a different tree.
	replayArgs[subIndex] = "ci"
	if sub == "install-test" {
		// npm's explicit test phase still runs with --ignore-scripts.
		argv[subIndex] = "install"
		replayArgs[subIndex] = "install-ci-test"
	}
	// npm update already writes a lockfile with save=false, without
	// changing the manifest. Other commands need a preview-only save.
	preview := npmLockPreview(argv, noSave && sub != "update")
	members, err := npmWorkspaceManifests(root)
	if err != nil {
		return nil, err
	}
	plan.backup = append([]string{manifest, lock}, members...)
	plan.npm = &npmReplay{args: replayArgs, lockOnly: cfg != nil && cfg.LockOnly, noSave: noSave}
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		before, err := os.Lstat(lock)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		cmd := resolutionCommand(ctx, bin, preview...)
		runErr := runQuiet(cmd, env)
		var snapshotErr error
		plan.npmAfter, snapshotErr = savePreviewFiles(plan.backup)
		if err := errors.Join(runErr, snapshotErr); err != nil {
			return nil, err
		}
		after, err := os.Lstat(lock)
		if err != nil || !after.Mode().IsRegular() ||
			before != nil && (!os.SameFile(before, after) || before.ModTime().Equal(after.ModTime())) {
			return nil, fmt.Errorf("npm preview did not write a fresh lockfile at %s", lock)
		}
		return lockQueries(ctx, lock)
	}
	return plan, nil
}

func copyNpmPreviewConfig(cfg *installproxy.NpmInstallSettings, dir string) error {
	if cfg.ProjectConfig == "" {
		return nil
	}
	raw, err := os.ReadFile(cfg.ProjectConfig)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, ".npmrc"), raw, 0o600)
	}
	if err != nil {
		return errors.New("cannot copy the project npm configuration for the preview")
	}
	return nil
}

// --- uv ---

// uvValueFlags take the next argument as their value.
var uvValueFlags = []string{"--directory", "--project", "--python", "-p", "--cache-dir", "--config-file", "--color",
	"--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--group", "--extra",
	"--package", "--with", "--with-requirements", "-r", "--requirements", "-c", "--constraints", "--constraint",
	"--overrides", "--override", "--target", "--prefix", "--env-file", "--resolution", "--prerelease", "--exclude-newer",
	"--index-strategy", "--keyring-provider", "--link-mode", "--compile-bytecode", "--refresh-package", "--reinstall-package",
	"--upgrade-package", "-P", "--no-binary-package", "--only-binary-package", "--optional", "--dev-group", "--branch", "--tag", "--rev"}

func planUv(bin string, args []string) (*installPlan, error) {
	sub, rest, err := uvSubcommand(args)
	if err != nil {
		return nil, err
	}
	switch sub {
	case "pip":
		psub, prest, err := uvSubcommand(rest)
		if err != nil {
			return nil, err
		}
		if psub == "compile" {
			return planUvResolution(args, prest)
		}
		if psub != "install" && psub != "sync" {
			return nil, nil
		}
		dir, err := uvWorkingDir(args)
		if err != nil {
			return nil, err
		}
		mode := pythonRequirements
		if psub == "sync" {
			mode = pythonRequirementFiles
		}
		python, err := planPython("uv", args, prest, dir, mode)
		if err != nil {
			return nil, err
		}
		return &installPlan{ecosystem: "PyPI", python: python, resolve: func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
			if err := checkUvPreviewVersion(ctx, bin, env); err != nil {
				return nil, err
			}
			return uvProbe(ctx, bin, env, python.args, len(args)-len(prest), python, false)
		}}, nil
	case "remove":
		return planUvRemove(bin, args, rest)
	case "lock", "tree", "export", "check", "audit", "version", "build":
		return planUvResolution(args, rest)
	case "tool", "workspace":
		child, childArgs, err := uvSubcommand(rest)
		if err != nil {
			return nil, err
		}
		if sub == "tool" && child == "run" {
			return planUvRunner(bin, uvToolGlobals(args, rest, childArgs), childArgs, false)
		}
		if sub == "tool" && slices.Contains([]string{"install", "upgrade"}, child) ||
			sub == "workspace" && child == "metadata" {
			return planUvResolution(args, childArgs)
		}
		return nil, nil
	case "run":
		if uvHasOverlay(rest) {
			return planUvRunner(bin, args[:len(args)-len(rest)-1], rest, true)
		}
	case "sync", "add":
	default:
		// uv venv --seed already disallows builds in uv itself.
		return nil, nil
	}
	if sub == "add" && (slices.Contains(rest, "--no-sync") || slices.Contains(rest, "--frozen")) {
		return planUvResolution(args, rest)
	}
	projectArgs := args
	var runOpts, runCommand []string
	if sub == "run" {
		runOpts, runCommand, err = uvRunArgs(rest)
		if err != nil {
			return nil, err
		}
		if on(os.Getenv("UV_NO_PROJECT")) {
			return nil, uvRunScriptRefusal()
		}
		projectArgs = args[:len(args)-len(runCommand)]
	}
	dir, err := uvWorkingDir(projectArgs)
	if err != nil {
		return nil, err
	}
	if sub == "run" {
		if err := checkUvRunScript(dir, runOpts, runCommand); err != nil {
			return nil, err
		}
		if uvRunNoSync(runOpts) {
			return nil, nil
		}
	}
	root := findUp(uvDir(dir, projectArgs, "--project", "UV_PROJECT"), "pyproject.toml")
	if root == "" {
		if sub == "run" {
			return planUvRun(bin, args, runOpts, runCommand, dir, "")
		}
		if sub == "sync" {
			return nil, pythonWrapperRefusal("uv sync requires a project; script environments are not checked")
		}
		return planUvResolution(args, rest) // uv can still resolve script or workspace inputs.
	}
	lockRoot := findUp(root, "uv.lock") // a workspace keeps one lockfile at its root
	if lockRoot == "" {
		lockRoot = root
	}
	if sub == "sync" || sub == "run" {
		lockRoot = root
		// An ancestor project may own the workspace lock even before it exists.
		if findUp(filepath.Dir(root), "pyproject.toml") != "" {
			lockRoot, err = uvWorkspaceDir(bin, root)
			if err != nil {
				return nil, err
			}
		}
	}
	lock := filepath.Join(lockRoot, "uv.lock")
	switch sub {
	case "sync":
		return planUvSync(bin, args, rest, dir, lock)
	case "run":
		return planUvRun(bin, args, runOpts, runCommand, dir, lock)
	}
	python, err := planPython("uv", args, rest, dir, pythonRequirements)
	if err != nil {
		return nil, err
	}
	plan := &installPlan{ecosystem: "PyPI", python: python}
	plan.backup = []string{filepath.Join(root, "pyproject.toml"), lock}
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		pre := len(args) - len(rest)
		resolve := append(slices.Clone(python.args[:pre]), "--no-sync", "--quiet")
		cmd := resolutionCommand(ctx, bin, append(resolve, python.args[pre:]...)...)
		if err := runQuiet(cmd, env); err != nil {
			return nil, python.resolveError(err)
		}
		if !python.allowSource {
			if err := checkUvLockSources(lock, nil); err != nil {
				return nil, err
			}
		}
		return lockQueries(ctx, lock)
	}
	return plan, nil
}

func planUvResolution(args, rest []string) (*installPlan, error) {
	dir, err := uvWorkingDir(args)
	if err != nil {
		return nil, err
	}
	python, err := planPython("uv", args, rest, dir, pythonProject)
	if err != nil {
		return nil, err
	}
	return &installPlan{python: python}, nil
}

func uvWorkingDir(args []string) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return uvDir(cwd, args, "--directory", "UV_WORKING_DIR"), nil
}

func uvDir(base string, args []string, flag, env string) string {
	dir, ok := flagValue(args, flag)
	if !ok {
		dir = os.Getenv(env)
	}
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(base, dir)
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

func resolutionCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	// Descendants can hold the resolver's output pipes open after a signal.
	// Do not let that prevent cleanup for a command using the proxy.
	if ctx.Done() != nil {
		cmd.WaitDelay = time.Second
	}
	return cmd
}

// runQuiet runs a resolution step; its output is shown only when it fails.
func runQuiet(cmd *exec.Cmd, env []string) error {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = resolutionEnv(env)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func resolutionEnv(env []string) []string {
	if env == nil {
		env = packageManagerEnv()
	} else {
		env = slices.Clone(env)
	}
	return append(env, "FASTVULN_HOOK=0")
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
