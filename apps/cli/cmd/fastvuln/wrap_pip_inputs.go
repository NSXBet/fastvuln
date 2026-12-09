package main

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type pipHash struct{ algorithm, digest string }

type pipInputs struct {
	byName    map[string][][]pipHash
	byURL     map[string][][]pipHash
	transport []string
}

var pipRequirementStart = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s|\[|[=<>!~(;@]|$)`)
var pipNamedURL = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?\s*@\s*(\S+)$`)

func pipNameKey(name string) string {
	return strings.ToLower(pythonNameSeparator.ReplaceAllString(name, "-"))
}

func pipFileURL(path string) *url.URL {
	path = filepath.ToSlash(path)
	if runtime.GOOS == "windows" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &url.URL{Scheme: "file", Path: path}
}

func pipOriginKey(u *url.URL) string {
	base := *u
	base.User, base.Fragment, base.RawFragment, base.RawPath = nil, "", "", ""
	if base.Scheme == "file" && base.Host == "localhost" {
		base.Host = ""
	}
	return base.String()
}

func parsePipHash(value string) (pipHash, error) {
	alg, digest, _ := strings.Cut(strings.Trim(value, "\"'"), ":")
	var size int
	switch alg {
	case "sha256":
		size = 32
	case "sha384":
		size = 48
	case "sha512":
		size = 64
	}
	b, err := hex.DecodeString(digest)
	if size == 0 || err != nil || len(b) != size {
		return pipHash{}, pythonWrapperRefusal("cannot verify a pip hash pin; use a full SHA-256, SHA-384, or SHA-512 digest")
	}
	return pipHash{alg, strings.ToLower(digest)}, nil
}

func pipRequirementsCertError() error {
	return pythonWrapperRefusal("pip does not support --cert in requirements files; pass --cert FILE on the command line")
}

func (p *pipInputs) file(dir, path string, seen map[string]bool) error {
	return walkRequirementLines(dir, path, seen, func(dir, line string) error {
		if !strings.HasPrefix(line, "-") {
			return p.requirement(line)
		}
		first, value, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		key, inline, hasValue := pythonToolOption("pip", first)
		if hasValue {
			if strings.TrimSpace(value) != "" {
				return pythonWrapperRefusal("use one pip option per requirements line")
			}
			value = inline
		}
		value = strings.TrimSpace(value)
		quoted := len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0]
		if quoted {
			value = value[1 : len(value)-1]
		}
		if strings.ContainsAny(value, "\r\n'\"\\") || !quoted && strings.ContainsAny(value, " \t") {
			return pythonWrapperRefusal("use one pip option per requirements line")
		}
		switch key {
		case "-r", "--requirement", "-c", "--constraint":
			return p.file(dir, value, seen)
		case "-e", "--editable":
			return p.requirement(value)
		case "--no-index":
			if value != "" {
				return pythonWrapperRefusal("use one pip option per requirements line")
			}
			p.transport = append(p.transport, key)
		case "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host":
			if value == "" || strings.ContainsAny(value, " \t\r\n\"'\\") || strings.Contains(value, "${") {
				return pythonWrapperRefusal("use one inspectable transport value per pip requirements line")
			}
			if key == "-f" || key == "--find-links" {
				// pip first looks for a local path relative to this requirements file.
				if !filepath.IsAbs(value) && exists(filepath.Join(dir, value)) {
					abs, err := filepath.Abs(filepath.Join(dir, value))
					if err != nil {
						return err
					}
					value = pipFileURL(abs).String()
				}
			}
			p.transport = append(p.transport, fmt.Sprintf("%s %s", key, value))
		case "--cert":
			return pipRequirementsCertError()
		case "--require-hashes", "--no-require-hashes", "--pre", "--prefer-binary":
			if value != "" {
				return pythonWrapperRefusal("use one pip option per requirements line")
			}
		case "--only-binary", "--no-binary", "--all-releases", "--only-final", "--use-feature":
			// These can change the preview but do not select the exact archive again.
		default:
			return pythonWrapperRefusal(fmt.Sprintf("cannot inspect pip requirements option %s; use full option names", key))
		}
		return nil
	})
}

func (p *pipInputs) requirement(text string) error {
	fields := strings.Fields(text)
	var hashes []pipHash
	spec := text
	for i := range fields {
		// pip splits the requirement from its options at the first dash token.
		if !strings.HasPrefix(fields[i], "-") {
			continue
		}
		spec = strings.Join(fields[:i], " ")
		for i < len(fields) {
			arg := fields[i]
			key, value, inline := pythonToolOption("pip", arg)
			if !inline {
				i++
				if i == len(fields) {
					return pythonWrapperRefusal("pip requirement option needs a value")
				}
				value = fields[i]
			}
			switch key {
			case "--hash":
				h, err := parsePipHash(value)
				if err != nil {
					return err
				}
				hashes = append(hashes, h)
			case "--config-settings", "-C":
			default:
				return pythonWrapperRefusal("cannot inspect a pip requirement option; use full option names and one value per option")
			}
			i++
		}
		break
	}
	// A user-provided URL fragment is also an authority, not index metadata.
	base := spec
	// URL requirements use a whitespace-delimited marker, so a semicolon
	// inside a URL is not part of a marker.
	if strings.Contains(base, "://") {
		base, _, _ = strings.Cut(base, " ;")
	} else {
		base, _, _ = strings.Cut(base, ";")
	}
	name := pipRequirementStart.FindStringSubmatch(strings.TrimSpace(base))
	input := strings.TrimSpace(base)
	link := pipNamedURL.FindStringSubmatch(input)
	if len(link) > 0 {
		input = link[1]
	}
	u, _ := url.Parse(input)
	if filepath.IsAbs(input) {
		u = nil // An absolute Windows filename can look like a URL scheme.
	}
	if u != nil && u.Scheme != "" {
		for _, fragment := range strings.Split(u.Fragment, "&") {
			alg, digest, ok := strings.Cut(fragment, "=")
			if ok && slices.Contains([]string{"sha256", "sha384", "sha512", "sha224", "sha1", "md5"}, alg) {
				h, err := parsePipHash(alg + ":" + digest)
				if err != nil {
					return err
				}
				hashes = append(hashes, h)
			}
		}
	}
	if len(hashes) == 0 {
		return nil
	}
	if len(name) > 0 && (len(link) > 0 || (u == nil || u.Scheme == "") && checkRegistryRequirement(base) == nil) {
		key := pipNameKey(name[1])
		p.byName[key] = append(p.byName[key], hashes)
		return nil
	}
	if u == nil || u.Scheme == "" {
		// Unlike -r/-c and -f, archive paths are relative to pip's cwd.
		abs, err := filepath.Abs(input)
		if err != nil {
			return err
		}
		u = pipFileURL(abs)
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "file" {
		return pythonWrapperRefusal("cannot match a pip hash pin to its archive; use a named archive requirement")
	}
	key := pipOriginKey(u)
	p.byURL[key] = append(p.byURL[key], hashes)
	return nil
}
