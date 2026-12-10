package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

var pipGlobalValues = strings.Fields("--python --log --proxy --retries --timeout --exists-action --trusted-host --cert --client-cert --cache-dir --keyring-provider --resume-retries")
var pipGlobalSwitches = strings.Fields("-h --help -v --verbose -q --quiet -V --version --debug --isolated --require-virtualenv --no-input --no-proxy-env --no-cache-dir --disable-pip-version-check --no-color")
var pipInstallValues = strings.Fields("-i --index-url --extra-index-url -f --find-links --no-binary --only-binary -t --target --prefix --root --src --platform --python-version --implementation --abi --upgrade-strategy --report --progress-bar --root-user-action --all-releases --only-final --refresh-package --uploaded-prior-to")
var pipInstallSwitches = strings.Fields("--no-index --pre --prefer-binary --no-deps --only-deps --user -U --upgrade -I --ignore-installed --force-reinstall --ignore-requires-python --break-system-packages --compile --no-compile --no-warn-script-location --no-warn-conflicts --require-hashes --no-require-hashes --dry-run")
var pipRequirementFlags = strings.Fields("-r --requirement -c --constraint")
var pipSourceValues = strings.Fields("-e --editable --group --requirements-from-script --build-constraint -C --config-settings")
var pipSourceSwitches = strings.Fields("--no-build-isolation --use-pep517 --no-use-pep517 --check-build-dependencies")

func planPip(bin string, args []string) (*installPlan, error) {
	sub, rest := pipSubcommand(args)
	if sub != "install" {
		return nil, nil
	}
	pre := args[:len(args)-len(rest)-1] // Global options before install.
	allowSource := os.Getenv(allowSourceBuild) == "1"
	if _, _, err := pipArgs(pre, true, allowSource, nil); err != nil {
		return nil, err
	}
	python, err := planPython("pip", args, rest, "", pythonRequirements)
	if err != nil {
		return nil, err
	}
	inputs := pipInputs{byName: make(map[string][][]pipHash), byURL: make(map[string][][]pipHash)}
	probeArgs, replayOpts, err := pipArgs(python.args[len(pre)+1:], false, allowSource, &inputs)
	if err != nil {
		return nil, err
	}
	replay := &pipReplay{
		args:     append(append(slices.Clone(pre), "install"), replayOpts...),
		download: append(append(slices.Clone(pre), "download"), pipDownloadOptions(replayOpts)...),
		inputs:   inputs,
	}
	return &installPlan{ecosystem: "PyPI", python: python, pip: replay, resolve: func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		configOpts := pre
		if slices.Contains(replayOpts, "--isolated") && !slices.Contains(pre, "--isolated") {
			configOpts = append(slices.Clone(pre), "--isolated")
		}
		cfg, err := readPipConfig(ctx, bin, configOpts, env)
		if err != nil {
			return nil, err
		}
		replay.config = cfg
		report, err := os.CreateTemp("", "fastvuln-pip-*.json")
		if err != nil {
			return nil, err
		}
		_ = report.Close()
		defer os.Remove(report.Name())
		probe := append(slices.Clone(pre), "install", "--dry-run", "--quiet", "--report", report.Name())
		if err := runQuiet(resolutionCommand(ctx, bin, append(probe, probeArgs...)...), env); err != nil {
			return nil, python.resolveError(err)
		}
		data, err := os.ReadFile(report.Name())
		if err != nil {
			return nil, err
		}
		queries, archives, err := pipReport(data, allowSource, inputs)
		replay.archives = archives
		return queries, err
	}}, nil
}

type pipReplay struct {
	args     []string
	download []string
	config   pipConfig
	inputs   pipInputs
	archives []pipArchive
}

type pipArchive struct {
	name, version, url, sha256 string
	editable                   bool
}

func (p *pipReplay) run(ctx context.Context, bin, name string, env []string, session *proxySession, stdin io.Reader, stdout, stderr io.Writer) (int, *int) {
	// Run as a child so the private install plan is removed even if pip fails.
	dir, err := os.MkdirTemp("", "fastvuln-pip-*")
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: create pip install plan: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	defer os.RemoveAll(dir)
	staged, err := p.stage(ctx, bin, dir, env)
	if session != nil && len(session.proxy.Refusals()) != 0 {
		// Do not replay even if the downloader tolerated a refused request.
		// The session reports the decision and classifies the exit once.
		return fastvuln.ExitFindings, nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	requirements, constraints := filepath.Join(dir, "requirements.txt"), filepath.Join(dir, "constraints.txt")
	var reqs, versions strings.Builder
	editable, source := false, false
	for _, archive := range staged {
		editable = editable || archive.editable
		u, _ := url.Parse(archive.url) // Validated by pipReport or constructed in stage.
		source = source || archive.editable || !strings.HasSuffix(strings.ToLower(u.Path), ".whl")
	}
	if source {
		// Trusted builds may still need the original index for build dependencies.
		for _, line := range p.inputs.transport {
			fmt.Fprintln(&reqs, line)
		}
	}
	for _, archive := range staged {
		switch {
		case archive.editable:
			fmt.Fprintf(&reqs, "-e %s\n", archive.url)
		case editable:
			// pip prohibits editables in hash mode. The private staged files
			// were already hashed. URL hashes also let pip check them on read.
			u, _ := url.Parse(archive.url)
			if u.Fragment != "" {
				u.Fragment += "&"
			}
			u.Fragment += "sha256=" + archive.sha256
			fmt.Fprintf(&reqs, "%s @ %s\n", archive.name, u.String())
		default:
			fmt.Fprintf(&reqs, "%s @ %s --hash=sha256:%s\n", archive.name, archive.url, archive.sha256)
		}
		fmt.Fprintf(&versions, "%s==%s\n", archive.name, archive.version)
	}
	if err := os.WriteFile(requirements, []byte(reqs.String()), 0o600); err != nil {
		fmt.Fprintf(stderr, "fastvuln: cannot write pip install plan: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	if err := os.WriteFile(constraints, []byte(versions.String()), 0o600); err != nil {
		fmt.Fprintf(stderr, "fastvuln: cannot write pip version constraints: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	args := append(slices.Clone(p.args), "--no-deps", "--force-reinstall", "-r", requirements, "-c", constraints)
	if !editable {
		args = append(args, "--require-hashes")
	}
	if !source {
		args = append(args, "--no-index")
	}
	if env == nil {
		env = packageManagerEnv()
	}
	return runTool(ctx, bin, name, args, env, stdin, stdout, stderr)
}

var pipReportName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
var pipReportVersion = regexp.MustCompile(`^[0-9vV][A-Za-z0-9._!+-]*$`)

// pipReport builds both the check queries and the exact archive requirements.
// Do not let a new resolution pick different packages after the check.
func pipReport(data []byte, allowSource bool, inputs pipInputs) ([]fastvuln.Query, []pipArchive, error) {
	var report struct {
		Version string `json:"version"`
		Install []struct {
			IsDirect     bool `json:"is_direct"`
			DownloadInfo struct {
				URL          string                   `json:"url"`
				Subdirectory string                   `json:"subdirectory"`
				DirInfo      *struct{ Editable bool } `json:"dir_info"`
				VCSInfo      *json.RawMessage         `json:"vcs_info"`
				Archive      struct {
					Hashes map[string]string `json:"hashes"`
				} `json:"archive_info"`
			} `json:"download_info"`
			Metadata struct{ Name, Version string } `json:"metadata"`
		} `json:"install"`
	}
	if err := json.Unmarshal(data, &report); err != nil || report.Version != "1" || report.Install == nil {
		return nil, nil, pythonWrapperRefusal("unrecognized pip install report; use pip with report format 1")
	}
	queries := make([]fastvuln.Query, 0, len(report.Install))
	archives := make([]pipArchive, 0, len(report.Install))
	for _, item := range report.Install {
		download := item.DownloadInfo
		direct := item.IsDirect || download.DirInfo != nil || download.VCSInfo != nil
		if direct && !allowSource {
			return nil, nil, sourceRefusal("pip reported a direct reference")
		}
		editable := download.DirInfo != nil && download.DirInfo.Editable
		if download.DirInfo != nil && !editable || download.VCSInfo != nil {
			return nil, nil, pythonWrapperRefusal("cannot pin a pip directory or VCS checkout to a checked archive")
		}
		name, version := item.Metadata.Name, item.Metadata.Version
		u, err := url.Parse(download.URL)
		if !pipReportName.MatchString(name) || !pipReportVersion.MatchString(version) || err != nil ||
			!(u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "file") ||
			(u.Scheme != "file" && u.Host == "") || strings.Contains(download.URL, "\\") || strings.Contains(download.URL, "${") ||
			strings.ContainsFunc(download.URL, func(r rune) bool {
				return unicode.IsSpace(r) || unicode.IsControl(r)
			}) {
			return nil, nil, pythonWrapperRefusal("cannot pin an invalid archive entry in the pip install report")
		}
		if !allowSource && !strings.HasSuffix(strings.ToLower(u.Path), ".whl") {
			return nil, nil, sourceRefusal("pip reported a source archive")
		}
		if editable {
			if u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") || !strings.HasPrefix(u.Path, "/") ||
				u.Fragment != "" || u.RawQuery != "" {
				return nil, nil, pythonWrapperRefusal("pip can only replay an editable from a local directory")
			}
			if len(inputs.pins(name, u)) > 0 {
				return nil, nil, pythonWrapperRefusal("cannot enforce a hash pin for an editable directory; install a hashed archive instead")
			}
			archives = append(archives, pipArchive{name: name, version: version, url: download.URL, editable: true})
			continue
		}
		hash := download.Archive.Hashes["sha256"]
		pins := inputs.pins(name, u)
		if direct && len(inputs.byURL) > 0 && len(pins) == 0 {
			return nil, nil, pythonWrapperRefusal("cannot associate a direct pip archive with the user's URL pins; use a named archive requirement")
		}
		if _, err := parsePipHash("sha256:" + hash); err != nil && len(pins) == 0 {
			return nil, nil, pythonWrapperRefusal(fmt.Sprintf("pip reported no SHA-256 hash for %s; use an index that supplies artifact hashes", name))
		}
		if download.Subdirectory != "" {
			// pip reports this separately from url. It is already the raw
			// fragment value, so re-encoding it can select a different path.
			fragment := "subdirectory=" + download.Subdirectory
			setPipFragment(u, fragment)
			if u.EscapedFragment() != fragment || strings.ContainsAny(download.Subdirectory, "&#") || strings.Contains(download.Subdirectory, "${") {
				return nil, nil, pythonWrapperRefusal("cannot preserve the pip archive's subdirectory in the install plan")
			}
		}
		archives = append(archives, pipArchive{name: name, version: version, url: u.String(), sha256: hash})
		if !direct {
			queries = append(queries, fastvuln.Query{Ecosystem: "PyPI", Name: name, Version: version})
		}
	}
	return queries, archives, nil
}

func pipSubcommand(args []string) (string, []string) {
	values := slices.Concat(pipGlobalValues, []string{"--use-feature", "--use-deprecated"})
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1], args[i+2:]
			}
			break
		}
		if !strings.HasPrefix(arg, "-") {
			return arg, args[i+1:]
		}
		if strings.HasPrefix(arg, "--") && !strings.Contains(arg, "=") &&
			slices.ContainsFunc(values, func(flag string) bool { return strings.HasPrefix(flag, arg) }) {
			i++ // Find install even after a pip abbreviation the gate will reject.
		}
	}
	return "", nil
}

func pipHasProxyFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		flag, _, _ := strings.Cut(arg, "=")
		// pip's optparse accepts unique long-option abbreviations. --p
		// is always ambiguous with --python, a global pip option.
		switch flag {
		case "--pr", "--pro", "--prox", "--proxy":
			return true
		}
	}
	return false
}

// pipArgs separates resolver inputs from the options that still apply to the
// pinned install. Never pass original requirements or constraints to replay.
func pipArgs(args []string, global, allowSource bool, inputs *pipInputs) (probe, replay []string, err error) {
	values, switches := pipGlobalValues, pipGlobalSwitches
	if !global {
		values = slices.Concat(values, pipInstallValues, pipRequirementFlags)
		switches = slices.Concat(switches, pipInstallSwitches)
		if allowSource {
			values = append(values, pipSourceValues...)
			switches = append(switches, pipSourceSwitches...)
		}
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && !global {
			for _, requirement := range args[i+1:] {
				if err := inputs.requirement(requirement); err != nil {
					return nil, nil, err
				}
			}
			probe = append(probe, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if global {
				return nil, nil, pythonWrapperRefusal("cannot read pip global options")
			}
			if err := inputs.requirement(arg); err != nil {
				return nil, nil, err
			}
			probe = append(probe, arg)
			continue
		}
		start := i
		key, value, inline := pythonToolOption("pip", arg)
		switch {
		case slices.Contains(values, key):
			if !inline {
				i++
				if i >= len(args) {
					return nil, nil, pythonWrapperRefusal(fmt.Sprintf("pip option %s needs a value", key))
				}
				value = args[i]
			}
		case slices.Contains(switches, key) && !inline:
		case arg == "-vv" || arg == "-vvv" || arg == "-qq" || arg == "-qqq":
		case slices.Contains(pipSourceValues, key), slices.Contains(pipSourceSwitches, key):
			return nil, nil, sourceRefusal("unsupported pip input " + key)
		default:
			return nil, nil, pythonWrapperRefusal(fmt.Sprintf("unsupported pip option %s; use full option names and separate short flags", key))
		}
		if slices.Contains(pipRequirementFlags, key) {
			if err := inputs.file("", value, make(map[string]bool)); err != nil {
				return nil, nil, err
			}
		}
		if key != "--report" {
			probe = append(probe, args[start:i+1]...)
		}
		if !slices.Contains(pipRequirementFlags, key) && !slices.Contains([]string{"-e", "--editable", "--group", "--requirements-from-script", "--only-deps"}, key) {
			replay = append(replay, args[start:i+1]...)
		}
	}
	return probe, replay, nil
}

// withoutOption drops an option with a value, leaving arguments after -- alone.
func withoutOption(args []string, option string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return append(out, args[i:]...)
		}
		if arg == option {
			i++
		} else if !strings.HasPrefix(arg, option+"=") {
			out = append(out, arg)
		}
	}
	return out
}
