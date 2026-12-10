package main

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

func (p pipInputs) pins(name string, u *url.URL) [][]pipHash {
	return slices.Concat(p.byName[pipNameKey(name)], p.byURL[pipOriginKey(u)])
}

func pipDownloadOptions(opts []string) []string {
	values := slices.Concat(pipGlobalValues, pipInstallValues, pipSourceValues)
	downloadValues := slices.Concat(pipGlobalValues, strings.Fields("-i --index-url --extra-index-url -f --find-links --no-binary --only-binary "+
		"--platform --python-version --implementation --abi --progress-bar --all-releases --only-final --uploaded-prior-to --build-constraint -C --config-settings"))
	downloadSwitches := slices.Concat(pipGlobalSwitches, pipSourceSwitches, strings.Fields("--no-index --pre --prefer-binary --ignore-requires-python -vv -vvv -qq -qqq"))
	var out []string
	for i := 0; i < len(opts); i++ {
		start := i
		key, _, inline := pythonToolOption("pip", opts[i])
		if !inline && slices.Contains(values, key) {
			i++ // Already validated by pipArgs.
		}
		if slices.Contains(downloadValues, key) || slices.Contains(downloadSwitches, key) {
			out = append(out, opts[start:i+1]...)
		}
	}
	return out
}

// stage downloads only the selected archive URLs. Original user pins take
// precedence over the index's advertised hash in the installation report.
// Every subsequent install input is a private file hashed by fastvuln.
func (p *pipReplay) stage(ctx context.Context, bin, dir string, env []string) ([]pipArchive, error) {
	staged := slices.Clone(p.archives)
	type download struct {
		i       int
		base    string
		pins    [][]pipHash
		project string
	}
	downloads := make([]download, 0, len(staged))
	var reqs strings.Builder
	for _, line := range p.inputs.transport {
		fmt.Fprintln(&reqs, line)
	}
	seen := make(map[string]bool)
	for i, archive := range staged {
		if archive.editable {
			continue
		}
		u, _ := url.Parse(archive.url) // Validated by pipReport.
		pins := p.inputs.pins(archive.name, u)
		if len(pins) == 0 {
			hash, err := parsePipHash("sha256:" + archive.sha256)
			if err != nil {
				return nil, err
			}
			pins = [][]pipHash{{hash}}
		}
		base := path.Base(u.Path)
		if !filepath.IsLocal(base) || base == "." || strings.ContainsAny(base, "\\/") || seen[strings.ToLower(base)] {
			return nil, pythonWrapperRefusal("cannot safely name a staged pip archive")
		}
		seen[strings.ToLower(base)] = true
		// Do not let a report URL's hash fragment become an additional
		// accepted digest. Keep only the subproject selection if present.
		var subdir string
		for part := range strings.SplitSeq(u.EscapedFragment(), "&") {
			if strings.HasPrefix(part, "subdirectory=") {
				subdir = part
				break
			}
		}
		setPipFragment(u, subdir)
		fmt.Fprintf(&reqs, "%s @ %s", archive.name, u.String())
		for _, set := range pins {
			for _, pin := range set {
				fmt.Fprintf(&reqs, " --hash=%s:%s", pin.algorithm, pin.digest)
			}
		}
		fmt.Fprintln(&reqs)
		downloads = append(downloads, download{i: i, base: base, pins: pins, project: subdir})
	}
	if len(downloads) == 0 {
		return staged, nil
	}
	request := filepath.Join(dir, "download.txt")
	if err := os.WriteFile(request, []byte(reqs.String()), 0o600); err != nil {
		return nil, fmt.Errorf("write pip download plan: %w", err)
	}
	dest := filepath.Join(dir, "archives")
	args := append(slices.Clone(p.download), "--no-deps", "--require-hashes", "--dest", dest, "-r", request)
	cmd := resolutionCommand(ctx, bin, args...)
	if config := p.config.downloadINI(); config != "" {
		file := filepath.Join(dir, "pip-download.ini")
		if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
			return nil, fmt.Errorf("write pip download configuration: %w", err)
		}
		// Preserve the proxy URL, trust bundle, and bypass rules; only the
		// config file changes for this downloader.
		if env == nil {
			env = packageManagerEnv()
		}
		env = append(slices.Clone(env), "PIP_CONFIG_FILE="+file)
	}
	if err := runQuiet(cmd, env); err != nil {
		return nil, fmt.Errorf("could not stage the checked pip archives: %w", err)
	}
	for _, item := range downloads {
		file := filepath.Join(dest, item.base)
		hash, err := sealPipArchive(file, item.pins)
		if err != nil {
			return nil, fmt.Errorf("verify pip archive for %s: %w", staged[item.i].name, err)
		}
		u := pipFileURL(file)
		setPipFragment(u, item.project)
		staged[item.i].url, staged[item.i].sha256 = u.String(), hash
	}
	return staged, nil
}

func setPipFragment(u *url.URL, escaped string) {
	u.RawFragment = escaped
	u.Fragment, _ = url.PathUnescape(escaped) // An escaped fragment from URL.EscapedFragment.
}

func sealPipArchive(file string, pins [][]pipHash) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("expected a regular archive file")
	}
	h256, h384, h512 := sha256.New(), sha512.New384(), sha512.New()
	if _, err := io.Copy(io.MultiWriter(h256, h384, h512), f); err != nil {
		return "", err
	}
	actual := map[string]string{"sha256": hex.EncodeToString(h256.Sum(nil)), "sha384": hex.EncodeToString(h384.Sum(nil)), "sha512": hex.EncodeToString(h512.Sum(nil))}
	// pip accepted one of the digests passed to download. Require a match
	// in every originating pin set, not just the union used for transport.
	for _, set := range pins {
		if !slices.ContainsFunc(set, func(pin pipHash) bool { return actual[pin.algorithm] == pin.digest }) {
			return "", pythonWrapperRefusal("pip archive does not match its hash pins; use a requirements file for the selected platform and version")
		}
	}
	return actual["sha256"], nil
}
