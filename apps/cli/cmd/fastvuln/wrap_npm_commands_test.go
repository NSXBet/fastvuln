package main

import "testing"

func TestCanonicalNpmAliases(t *testing.T) {
	byCommand := map[string][]string{
		"adduser":         {"add-user"},
		"bugs":            {"issues"},
		"ci":              {"clean-install", "ic", "install-clean", "isntall-clean"},
		"config":          {"c"},
		"dedupe":          {"ddp"},
		"dist-tag":        {"dist-tags"},
		"docs":            {"home"},
		"exec":            {"x"},
		"explain":         {"why"},
		"help":            {"hlep"},
		"init":            {"create", "innit"},
		"install":         {"add", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall"},
		"install-ci-test": {"cit", "clean-install-test", "sit"},
		"install-test":    {"it"},
		"link":            {"ln"},
		"ll":              {"la"},
		"ls":              {"list"},
		"org":             {"ogr"},
		"owner":           {"author"},
		"rebuild":         {"rb"},
		"run":             {"run-script", "rum", "urn"},
		"search":          {"find", "s", "se"},
		"test":            {"t", "tst"},
		"uninstall":       {"unlink", "remove", "rm", "r", "un"},
		"update":          {"u", "up", "upgrade", "udpate"},
		"version":         {"verison"}, //nolint:misspell // Intentional npm alias.
		"view":            {"info", "show", "v"},
	}
	seen := make(map[string]bool)
	for want, aliases := range byCommand {
		for _, alias := range aliases {
			if seen[alias] {
				t.Fatalf("duplicate test for %q", alias)
			}
			seen[alias] = true
			got, err := canonicalNpmCommand(alias)
			if err != nil || got != want {
				t.Errorf("%q resolved to %q, %v, want %q", alias, got, err, want)
			}
		}
	}
	for alias := range npmCommandAliases {
		if !seen[alias] {
			t.Errorf("missing test for %q", alias)
		}
	}
}

func TestCanonicalNpmAbbreviations(t *testing.T) {
	known := map[string]string{
		"install":          "install",
		"instal":           "install",
		"install-cl":       "ci",
		"install-ci":       "install-ci-test",
		"install-scr":      "install-scripts",
		"install-t":        "install-test",
		"installTest":      "install-test",
		"installT":         "install-test",
		"cleanInstallTest": "install-ci-test",
		"upd":              "update",
		"runScript":        "run",
		"rebu":             "rebuild",
		"c":                "config",
	}
	for raw, want := range known {
		got, err := canonicalNpmCommand(raw)
		if err != nil || got != want {
			t.Errorf("%q resolved to %q, %v, want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"install-c", "clean-in", "ad", "install-unrecognized"} {
		if got, err := canonicalNpmCommand(raw); err == nil || got != "" {
			t.Errorf("%q resolved to %q, %v, want refusal", raw, got, err)
		}
	}
}
