package main

import (
	"regexp"
	"slices"
	"strings"
)

var npmRunnerValues = strings.Fields("--registry --cache --userconfig --globalconfig --tag --before --loglevel --omit --include --install-strategy --package --call -c --prefix -C --workspace -w --location --script-shell --proxy --https-proxy --noproxy --cafile")
var npxRunnerValues = append(slices.Clone(npmRunnerValues), "-p")
var npmRunnerForwardValues = strings.Fields("--registry --cache --userconfig --globalconfig --tag --before --loglevel --omit --include --install-strategy --cafile")
var npmRunnerForwardSwitches = strings.Fields("--offline --prefer-offline --prefer-online --legacy-peer-deps --strict-peer-deps --engine-strict --no-audit --no-fund --ignore-scripts --no-ignore-scripts --quiet -q --silent -s --verbose -d")

func npmRunnerAlias(s string) string {
	switch s {
	case "x", "exe", "exec":
		return "exec"
	case "ini", "init", "inn", "inni", "innit", "cr", "cre", "crea", "creat", "create":
		return "init"
	}
	return ""
}

// npmRunnerCommand recognizes runner aliases even if an unsupported option
// before the command has an ambiguous value. The strict parser then refuses.
func npmRunnerCommand(args []string) string {
	unknown := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		key, _, inline := strings.Cut(arg, "=")
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return npmRunnerAlias(args[i+1])
			}
			return ""
		case slices.Contains(npmRunnerValues, key):
			if !inline {
				i++
			}
		case !inline && npmRunnerSplitBoolean(key, args[i+1:]):
			i++
		case strings.HasPrefix(arg, "-"):
			unknown = unknown || (!npmRunnerBoolean(key) && !npmParseable(key) && !slices.Contains(npmRunnerForwardSwitches, key))
		default:
			if kind := npmRunnerAlias(arg); kind != "" || !unknown {
				return kind
			}
		}
	}
	return ""
}

func npmRunnerBoolean(key string) bool {
	return slices.Contains([]string{"-y", "--yes", "--no-yes", "--no-install", "--version", "-v", "--help", "-h"}, key)
}

func npmParseable(key string) bool {
	return key == "-p" || key == "--parseable" || key == "--no-parseable"
}

func npmRunnerSplitBoolean(key string, following []string) bool {
	if len(following) == 0 || following[0] != "true" && following[0] != "false" {
		return false
	}
	switch key {
	case "--offline", "--prefer-offline", "--prefer-online", "--legacy-peer-deps",
		"--strict-peer-deps", "--engine-strict", "--no-audit", "--no-fund", "--ignore-scripts", "--no-ignore-scripts":
		return true
	}
	return npmRunnerBoolean(key) || npmParseable(key)
}

type npmRunnerArgs struct {
	specs, child, config []string
	bin                  string
	yes                  *bool
	implicit             bool
}

// npx sends every token following its first positional argument to the
// package. npm parses its own options up to the explicit -- terminator.
func parseNpmRunner(kind string, args []string) (npmRunnerArgs, error) {
	var out npmRunnerArgs
	var positionals []string
	command := kind == "npx"
	values := npmRunnerValues
	if kind == "npx" {
		values = npxRunnerValues
	}
	printOnly := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		key, value, inline := strings.Cut(arg, "=")
		if arg == "--" {
			if !command {
				return out, runnerRefusal("ambiguous npm command before the option terminator")
			}
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			if !command {
				if npmRunnerAlias(arg) != kind {
					return out, runnerRefusal("ambiguous npm runner command")
				}
				command = true
				continue
			}
			positionals = append(positionals, arg)
			if kind == "npx" {
				positionals = append(positionals, args[i+1:]...)
				break
			}
			continue
		}
		if slices.Contains(values, key) && !inline {
			i++
			if i >= len(args) {
				return out, runnerRefusal("missing npm runner option value for " + key)
			}
			value = args[i]
		} else if kind != "npx" && !inline && npmRunnerSplitBoolean(key, args[i+1:]) {
			i++
			value = args[i]
			arg = key + "=" + value
		}
		switch {
		case key == "--call" || key == "-c":
			return out, runnerRefusal("npm runner shell strings (--call) are not checked")
		case key == "--package" || key == "-p" && kind == "npx":
			out.specs = append(out.specs, value)
		case kind != "npx" && npmParseable(key):
			// npm's boolean shorthand affects npm's own listing format.
			// npx uses the same spelling for a package spec instead.
		case npmRunnerBoolean(key):
			switch key {
			case "--version", "-v", "--help", "-h":
				printOnly = true
			default:
				yes := value != "false"
				if key == "--no-install" || key == "--no-yes" {
					yes = kind != "npx" && value == "false"
				}
				out.yes = &yes
			}
		case slices.Contains(npmRunnerForwardValues, key):
			if value == "" || strings.HasPrefix(value, "-") {
				return out, runnerRefusal("invalid npm runner option value for " + key)
			}
			out.config = append(out.config, key+"="+value)
		case slices.Contains(npmRunnerForwardSwitches, key):
			out.config = append(out.config, arg)
		default:
			return out, runnerRefusal("cannot verify npm runner option " + key)
		}
	}
	if printOnly {
		if len(positionals) == 0 && len(out.specs) == 0 {
			return npmRunnerArgs{}, nil
		}
		return out, runnerRefusal("ambiguous npm runner version or help option")
	}
	if kind == "init" {
		// Bare init only writes a manifest. Explicit --package together
		// with an initializer changes libnpmexec's own spec selection.
		if len(positionals) == 0 && len(out.specs) == 0 {
			return npmRunnerArgs{}, nil
		}
		if len(positionals) == 0 || len(out.specs) != 0 {
			return out, runnerRefusal("ambiguous npm initializer package")
		}
		spec, err := npmInitializer(positionals[0])
		if err != nil {
			return out, err
		}
		out.specs = []string{spec}
		out.child = positionals[1:]
		return out, nil
	}
	if len(positionals) == 0 {
		return out, runnerRefusal("npm runner requires an explicit executable")
	}
	out.child = positionals[1:]
	if len(out.specs) == 0 {
		out.specs = []string{positionals[0]}
		out.implicit = true
	} else {
		out.bin = positionals[0]
		if !runnerBinName.MatchString(out.bin) {
			return out, runnerRefusal("cannot identify the npm executable owner")
		}
	}
	return out, nil
}

var (
	runnerBinName  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	npmRunnerName  = regexp.MustCompile(`^(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	npmRunnerRange = regexp.MustCompile(`^[a-zA-Z0-9_.*+~^<>=| -]+$`)
)

func npmRunnerSpec(spec string) (name, version string, err error) {
	start := 0
	if strings.HasPrefix(spec, "@") {
		start++
	}
	name, version, has := strings.Cut(spec[start:], "@")
	name = spec[:start] + name
	if !npmRunnerName.MatchString(name) || has && (!npmRunnerRange.MatchString(version) || strings.TrimSpace(version) == "") ||
		!has && strings.HasSuffix(strings.ToLower(name), ".tgz") {
		return "", "", sourceRefusal("direct or unsupported npm requirement refused")
	}
	return name, version, nil
}

func npmInitializer(spec string) (string, error) {
	if strings.HasPrefix(spec, "@") && !strings.Contains(spec, "/") {
		scope, version, has := strings.Cut(spec[1:], "@")
		spec = "@" + scope + "/create"
		if has {
			spec += "@" + version
		}
		_, _, err := npmRunnerSpec(spec)
		return spec, err
	}
	name, version, err := npmRunnerSpec(spec)
	if err != nil {
		return "", err
	}
	scope, base, scoped := strings.Cut(name, "/")
	if !scoped {
		base, scope = scope, ""
	} else {
		scope += "/"
	}
	spec = scope + "create-" + base
	if version != "" {
		spec += "@" + version
	}
	return spec, nil
}
