// Command fastvuln checks package versions and lockfiles against a local,
// offline OSV database and enabled local malware feeds.
//
//	fastvuln sync                        keep the local database current
//	fastvuln check <eco> <pkg> <version> check one version (or --stdin for a batch)
//	fastvuln scan [dir]                  check every lockfile under dir
//
// Building and publishing the database is fastvuln-build's job.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

// defaultVersion is what version holds when no release build set it.
const defaultVersion = "dev"

// version is set by the release build (-ldflags "-X main.version=…"). A
// "go install …@vX.Y.Z" passes no ldflags, so currentVersion also reads the
// module version the Go toolchain stamped into the binary.
var version = defaultVersion

const usage = `usage: fastvuln <command> [flags]

commands:
  sync      download or refresh the local database (at most once an hour)
  check     check package versions: <ecosystem> <package> <version>, or --stdin
  scan      check every lockfile under a directory (or one lockfile)
  policy    list or validate scoped exceptions
  status    the local database: data age (publisher) and last sync (this machine)
  stats     metrics of past syncs and checks, per phase (--since 24h, --json, --events)
  trace     the phases of the last commands (--last 1, --kind check|sync, --json|--otlp)
  service   install, uninstall or print the background sync (systemd user timer, launchd agent)
  hook      install, uninstall or print a package manager's native install hook (pnpm, poetry, composer)
  shims     install, uninstall or print a directory of package manager shims
            for PATH (or mise.toml) instead of aliases
  npm, uv, pip
            run the package manager, checking what it installs first:
            fastvuln npm install, fastvuln uv sync, fastvuln pip install -r …
  npx, uvx, pnpm, yarn, bun, poetry
            run behind the install proxy when FASTVULN_PROXY=1; else unchanged
  version   print the version (--json)

exit codes of check and scan:
  0  clean (an unknown verdict, e.g. an ecosystem fastvuln does not support,
     counts as clean unless --strict)
  1  a vulnerable or malicious package
  2  no answer: no database, a stale one, one without a queried ecosystem, an
     unreadable lockfile, an invalid policy, or under --strict an unknown
     verdict or a skipped entry
flags go before the arguments.
`

func main() {
	if name, tool := shimTool(os.Args[0]); tool != "" {
		os.Exit(wrapAs(name, tool, os.Args[0], os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "sync":
		os.Exit(syncCommand(os.Args[2:], os.Stdout, os.Stderr))
	case "check":
		runCheck(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "policy":
		os.Exit(policy(os.Args[2:], os.Stdout, os.Stderr))
	case "status":
		os.Exit(status(os.Args[2:], os.Stdout, os.Stderr))
	case "stats":
		os.Exit(stats(os.Args[2:], os.Stdout, os.Stderr))
	case "trace":
		os.Exit(trace(os.Args[2:], os.Stdout, os.Stderr))
	case "service":
		os.Exit(service(os.Args[2:], os.Stdout, os.Stderr))
	case "hook":
		os.Exit(hook(os.Args[2:], os.Stdout, os.Stderr))
	case "shims":
		os.Exit(shims(os.Args[2:], os.Stdout, os.Stderr))
	case "npm", "pip", "uv", "npx", "uvx", "pnpm", "yarn", "bun", "poetry":
		os.Exit(wrap(os.Args[1], os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "version", "--version":
		if len(os.Args) > 2 && os.Args[2] == "--json" {
			writeJSON(os.Stdout, struct {
				Version string `json:"version"`
			}{currentVersion()})
			return
		}
		fmt.Println("fastvuln", currentVersion())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "fastvuln: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

// currentVersion is the version of this binary: the ldflags value of a
// release archive, else the module version of a "go install" build.
func currentVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return resolveVersion(version, nil)
	}
	return resolveVersion(version, info)
}

// resolveVersion prefers the ldflags value. Only when that is still the
// default does it use the module version recorded in the build info, without
// the leading "v" so that a release archive and a "go install" of the same tag
// print the same thing (GoReleaser's .Version has no "v" either). A build from
// a checkout records "(devel)", which says nothing, so it stays "dev".
func resolveVersion(ldflags string, info *debug.BuildInfo) string {
	if ldflags != defaultVersion || info == nil {
		return ldflags
	}
	mod := info.Main.Version
	if mod == "" || mod == "(devel)" {
		return ldflags
	}
	return strings.TrimPrefix(mod, "v")
}

// ociFlags select a bundle stream on an OCI registry.
type ociFlags struct{ ref *string }

func addOCIFlags(fs *flag.FlagSet) ociFlags {
	return ociFlags{ref: fs.String("oci", os.Getenv("FASTVULN_OCI_REPO"), "OCI registry stream to sync from (default $FASTVULN_OCI_REPO, else ghcr.io/nsxbet/fastvuln-bundle:current); credentials from $FASTVULN_OCI_USERNAME / $FASTVULN_OCI_PASSWORD, else for a private ghcr.io stream $GH_TOKEN, $GITHUB_TOKEN or the gh CLI login")}
}
