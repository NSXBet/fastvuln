package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"
)

// The background sync: a user-level systemd timer (Linux) or launchd agent
// (macOS) that runs `fastvuln sync --min-interval 0 --trigger timer` every
// --interval, so an install rarely has to sync in front of its check.
const (
	unitName    = "fastvuln-sync"
	launchLabel = "dev.fastvuln.sync"
	systemdOSV  = "Environment=FASTVULN_SOURCES=osv"
	launchdOSV  = "<key>FASTVULN_SOURCES</key><string>osv</string>"
)

type serviceFiles struct {
	files map[string]string // path -> content
	start [][]string        // commands that enable it
	stop  [][]string        // commands that disable it
}

type serviceParams struct {
	Bin, CacheDir, OCI string
	Interval, Jitter   string
	IntervalSeconds    int
	Home               string
	OSVOnly            bool
}

func service(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "install" && args[0] != "uninstall" && args[0] != "print") {
		fmt.Fprintln(stderr, "usage: fastvuln service <install|uninstall|print> [flags]")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("service "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	interval := fs.Duration("interval", 10*time.Minute, "how often the background sync runs (at least 1m)")
	cacheDir := fs.String("cache-dir", os.Getenv("FASTVULN_CACHE_DIR"), "database root the sync writes (default $FASTVULN_CACHE_DIR, else the user cache dir)")
	ociRef := fs.String("oci", os.Getenv("FASTVULN_OCI_REPO"), "stream to sync from (default $FASTVULN_OCI_REPO, else ghcr.io/nsxbet/fastvuln-bundle:current)")
	jsonOut := fs.Bool("json", false, "print what was done as JSON on stdout")
	if code, ok := parseFlags(fs, args[1:]); !ok {
		return code
	}
	if *interval < time.Minute {
		fmt.Fprintln(stderr, "service: --interval must be at least 1m")
		return 2
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "service: %v\n", err)
		return 1
	}
	var osvOnly bool
	if action != "uninstall" {
		if names, set := os.LookupEnv("FASTVULN_SOURCES"); set {
			withAikido, err := enabledAikido(names)
			if err != nil {
				fmt.Fprintf(stderr, "service: %v\n", err)
				return 2
			}
			osvOnly = !withAikido
		} else if path := serviceUnitPath(runtime.GOOS, home); path != "" {
			data, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "service: could not read installed source settings: %v\n", err)
				return 1
			}
			for line := range strings.SplitSeq(string(data), "\n") {
				if line = strings.TrimSpace(line); line == systemdOSV || line == launchdOSV {
					osvOnly = true
					break
				}
			}
		}
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "service: %v\n", err)
		return 1
	}
	// The timer runs this binary long after this command: pin a path that lasts.
	bin, err := hookBin(action, filepath.Join(cfg, "fastvuln"), stderr)
	if err != nil {
		fmt.Fprintf(stderr, "service: %v\n", err)
		return 1
	}
	p := serviceParams{
		Bin: bin, CacheDir: *cacheDir, OCI: *ociRef, Home: home, OSVOnly: osvOnly,
		Interval: systemdSpan(*interval), Jitter: systemdSpan(*interval / 5), IntervalSeconds: int(interval.Seconds()),
	}
	sf, err := serviceFor(runtime.GOOS, p)
	if err != nil {
		fmt.Fprintf(stderr, "service: %v\n", err)
		return 1
	}
	result := serviceResult{Action: action, Bin: bin, IntervalSeconds: p.IntervalSeconds, Files: slices.Sorted(maps.Keys(sf.files))}
	switch action {
	case "print":
		if *jsonOut {
			result.Contents = sf.files
			writeJSON(stdout, result)
			return 0
		}
		for path, content := range sf.files {
			fmt.Fprintf(stdout, "# %s\n%s\n", path, content)
		}
		return 0
	case "install":
		for path, content := range sf.files {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				fmt.Fprintf(stderr, "service: %v\n", err)
				return 1
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				fmt.Fprintf(stderr, "service: %v\n", err)
				return 1
			}
			fmt.Fprintf(stderr, "wrote %s\n", path)
		}
		if !runAll(sf.start, stderr) {
			return 1
		}
		fmt.Fprintf(stderr, "background sync every %s; check it with `fastvuln status` and `fastvuln stats`\n", *interval)
		if *jsonOut {
			writeJSON(stdout, result)
		}
		return 0
	default: // uninstall
		runAll(sf.stop, stderr) // best effort: it may not be loaded
		for path := range sf.files {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				fmt.Fprintf(stderr, "service: %v\n", err)
				return 1
			}
			fmt.Fprintf(stderr, "removed %s\n", path)
		}
		if *jsonOut {
			writeJSON(stdout, result)
		}
		return 0
	}
}

// serviceResult is what `service --json` prints: the unit files, the binary
// they run and how often, and for `print` what the files hold.
type serviceResult struct {
	Action          string            `json:"action"`
	Bin             string            `json:"bin"`
	IntervalSeconds int               `json:"interval_seconds"`
	Files           []string          `json:"files"`
	Contents        map[string]string `json:"contents,omitempty"`
}

func runAll(cmds [][]string, stderr io.Writer) bool {
	for _, c := range cmds {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdout, cmd.Stderr = stderr, stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(stderr, "service: %s: %v\n", strings.Join(c, " "), err)
			return false
		}
	}
	return true
}

// systemdSpan writes d as a systemd time span ("10min", "90s").
func systemdSpan(d time.Duration) string {
	if d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + "min"
	}
	return strconv.Itoa(int(d/time.Second)) + "s"
}

func serviceUnitPath(goos, home string) string {
	switch goos {
	case "linux":
		return filepath.Join(home, ".config", "systemd", "user", unitName+".service")
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", launchLabel+".plist")
	default:
		return ""
	}
}

func serviceFor(goos string, p serviceParams) (*serviceFiles, error) {
	render := func(t string) string {
		var b bytes.Buffer
		template.Must(template.New("").Parse(t)).Execute(&b, p) //nolint:errcheck // fixed templates over plain strings
		return b.String()
	}
	switch goos {
	case "linux":
		unit := serviceUnitPath(goos, p.Home)
		return &serviceFiles{
			files: map[string]string{
				unit: render(systemdService),
				filepath.Join(filepath.Dir(unit), unitName+".timer"): render(systemdTimer),
			},
			start: [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", unitName + ".timer"}},
			stop:  [][]string{{"systemctl", "--user", "disable", "--now", unitName + ".timer"}},
		}, nil
	case "darwin":
		plist := serviceUnitPath(goos, p.Home)
		domain := "gui/" + strconv.Itoa(os.Getuid())
		return &serviceFiles{
			files: map[string]string{plist: render(launchdPlist)},
			start: [][]string{{"launchctl", "bootstrap", domain, plist}},
			stop:  [][]string{{"launchctl", "bootout", domain + "/" + launchLabel}},
		}, nil
	}
	return nil, fmt.Errorf("no background service for %s: run `fastvuln sync --min-interval 0 --trigger timer` from the system scheduler", goos)
}

const systemdService = `[Unit]
Description=fastvuln: keep the local vulnerability database current
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
{{if .CacheDir}}Environment=FASTVULN_CACHE_DIR={{.CacheDir}}
{{end}}{{if .OCI}}Environment=FASTVULN_OCI_REPO={{.OCI}}
{{end}}{{if .OSVOnly}}` + systemdOSV + `
{{end}}ExecStart={{.Bin}} sync --min-interval 0 --trigger timer
Nice=10
`

const systemdTimer = `[Unit]
Description=fastvuln: sync the vulnerability database every {{.Interval}}

[Timer]
OnBootSec=1min
OnUnitActiveSec={{.Interval}}
RandomizedDelaySec={{.Jitter}}
Persistent=true

[Install]
WantedBy=timers.target
`

const launchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.fastvuln.sync</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Bin}}</string><string>sync</string><string>--min-interval</string><string>0</string><string>--trigger</string><string>timer</string>
  </array>
{{if or .CacheDir .OCI .OSVOnly}}  <key>EnvironmentVariables</key>
  <dict>
{{if .CacheDir}}    <key>FASTVULN_CACHE_DIR</key><string>{{.CacheDir}}</string>
{{end}}{{if .OCI}}    <key>FASTVULN_OCI_REPO</key><string>{{.OCI}}</string>
{{end}}{{if .OSVOnly}}    ` + launchdOSV + `
{{end}}  </dict>
{{end}}  <key>StartInterval</key><integer>{{.IntervalSeconds}}</integer>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
`
