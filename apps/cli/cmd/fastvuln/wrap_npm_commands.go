package main

import (
	"fmt"
	"slices"
	"strings"
)

// npm 11.21.3 command spellings from lib/utils/cmd-list.js. Both commands
// and aliases count as separate candidates when determining whether
// a prefix is unique.
var npmCommands = []string{
	"access", "adduser", "approve-scripts", "audit", "bugs", "cache",
	"ci", "completion", "config", "dedupe", "deny-scripts", "deprecate",
	"diff", "dist-tag", "docs", "doctor", "edit", "exec",
	"explain", "explore", "find-dupes", "fund", "get", "help",
	"help-search", "init", "install", "install-ci-test", "install-scripts", "install-test",
	"link", "ll", "login", "logout", "ls", "org",
	"outdated", "owner", "pack", "ping", "pkg", "prefix",
	"profile", "prune", "publish", "query", "rebuild", "repo",
	"restart", "root", "run", "sbom", "search", "set",
	"shrinkwrap", "stage", "star", "stars", "start", "stop",
	"team", "test", "token", "trust", "undeprecate", "uninstall",
	"unpublish", "unstar", "update", "version", "view", "whoami",
}

var npmCommandAliases = map[string]string{
	"author":             "owner",
	"home":               "docs",
	"issues":             "bugs",
	"info":               "view",
	"show":               "view",
	"find":               "search",
	"add":                "install",
	"unlink":             "uninstall",
	"remove":             "uninstall",
	"rm":                 "uninstall",
	"r":                  "uninstall",
	"un":                 "uninstall",
	"rb":                 "rebuild",
	"list":               "ls",
	"ln":                 "link",
	"create":             "init",
	"i":                  "install",
	"it":                 "install-test",
	"cit":                "install-ci-test",
	"u":                  "update",
	"up":                 "update",
	"c":                  "config",
	"s":                  "search",
	"se":                 "search",
	"tst":                "test",
	"t":                  "test",
	"ddp":                "dedupe",
	"v":                  "view",
	"run-script":         "run",
	"clean-install":      "ci",
	"clean-install-test": "install-ci-test",
	"x":                  "exec",
	"why":                "explain",
	"la":                 "ll",
	"verison":            "version", //nolint:misspell // Intentional npm alias.
	"ic":                 "ci",
	"innit":              "init",
	"in":                 "install",
	"ins":                "install",
	"inst":               "install",
	"insta":              "install",
	"instal":             "install",
	"isnt":               "install",
	"isnta":              "install",
	"isntal":             "install",
	"isntall":            "install",
	"install-clean":      "ci",
	"isntall-clean":      "ci",
	"hlep":               "help",
	"dist-tags":          "dist-tag",
	"upgrade":            "update",
	"udpate":             "update",
	"rum":                "run",
	"sit":                "install-ci-test",
	"urn":                "run",
	"ogr":                "org",
	"add-user":           "adduser",
}

var npmCommandAbbreviations = func() map[string]string {
	abbrevs := make(map[string]string)
	add := func(spelling, canonical string) {
		for i := 1; i < len(spelling); i++ {
			prefix := spelling[:i]
			if _, found := abbrevs[prefix]; found {
				abbrevs[prefix] = ""
			} else {
				abbrevs[prefix] = canonical
			}
		}
	}
	for _, cmd := range npmCommands {
		add(cmd, cmd)
	}
	for alias, cmd := range npmCommandAliases {
		add(alias, cmd)
	}
	return abbrevs
}()

func canonicalNpmCommand(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	// npm translates every ASCII uppercase letter to a dash followed
	// by its lowercase form before testing exact matches.
	var spelling strings.Builder
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if 'A' <= b && b <= 'Z' {
			spelling.WriteByte('-')
			b += 'a' - 'A'
		}
		spelling.WriteByte(b)
	}
	name := spelling.String()
	if slices.Contains(npmCommands, name) {
		return name, nil
	}
	if cmd := npmCommandAliases[name]; cmd != "" {
		return cmd, nil
	}
	if cmd := npmCommandAbbreviations[name]; cmd != "" {
		return cmd, nil
	}
	return "", fmt.Errorf("cannot canonicalize npm subcommand %q; use its full command name", raw)
}
