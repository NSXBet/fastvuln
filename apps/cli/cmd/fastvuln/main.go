// Command fastvuln checks package versions and lockfiles against a local,
// offline copy of the OSV vulnerability and malware database.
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
	"log/slog"
	"os"
)

// version is set at release time (-ldflags "-X main.version=…").
var version = "dev"

const usage = `usage: fastvuln <command> [flags]

commands:
  sync      download or refresh the local database (at most once an hour)
  check     check package versions: <ecosystem> <package> <version>, or --stdin
  scan      check every lockfile under a directory (or one lockfile)
  status    the local database: data age (publisher) and last sync (this machine)
  stats     metrics of past syncs and checks (--since 24h, --json, --events)
  service   install, uninstall or print the background sync (systemd user timer, launchd agent)
  hook      install, uninstall or print a package manager's native install hook (pnpm, poetry)
  shims     install, uninstall or print a directory of npm, pip, pip3 and uv shims
            that check first; put it on PATH (or in mise.toml) instead of aliases
  npm, pip, uv
            run the package manager, checking what it installs first:
            fastvuln npm install, fastvuln uv sync, fastvuln pip install -r …
  version   print the version

exit codes of check and scan:
  0  clean (an unknown verdict, e.g. an ecosystem fastvuln does not support,
     counts as clean unless --strict)
  1  a vulnerable or malicious package
  2  no answer: no database, a stale one, one without a queried ecosystem, an
     unreadable lockfile, or under --strict an unknown verdict or a skipped
     entry
flags go before the arguments.
`

func main() {
	if name, tool := shimTool(os.Args[0]); tool != "" {
		os.Exit(wrapAs(name, tool, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "sync":
		runSync(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "status":
		os.Exit(status(os.Args[2:], os.Stdout, os.Stderr))
	case "stats":
		os.Exit(stats(os.Args[2:], os.Stdout, os.Stderr))
	case "service":
		os.Exit(service(os.Args[2:], os.Stdout, os.Stderr))
	case "hook":
		os.Exit(hook(os.Args[2:], os.Stdout, os.Stderr))
	case "shims":
		os.Exit(shims(os.Args[2:], os.Stdout, os.Stderr))
	case "npm", "pip", "uv":
		os.Exit(wrap(os.Args[1], os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "version", "--version":
		fmt.Println("fastvuln", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "fastvuln: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

// ociFlags select a bundle stream on an OCI registry.
type ociFlags struct{ ref *string }

func addOCIFlags(fs *flag.FlagSet) ociFlags {
	return ociFlags{ref: fs.String("oci", os.Getenv("FASTVULN_OCI_REPO"), "OCI registry stream to sync from (default $FASTVULN_OCI_REPO, else the public stream); credentials from $FASTVULN_OCI_USERNAME / $FASTVULN_OCI_PASSWORD")}
}

func fail(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
	os.Exit(1)
}
