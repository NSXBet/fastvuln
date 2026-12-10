package installproxy

import (
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// Kind says which artifact layouts a host serves.
type Kind int

// Kinds of intercepted hosts.
const (
	KindAny  Kind = iota // either layout, for fixtures serving both registries
	KindNpm              // an npm registry: /<name>/-/<file>-<version>.tgz
	KindPyPI             // a Python index or file host: wheels and sdists by file name
)

// Artifact is a package version a request would download.
type Artifact struct {
	Ecosystem string // "npm" or "PyPI", as OSV names them
	Name      string
	Version   string
}

// Class is what a request path is.
type Class int

// Classes of request paths on an intercepted host.
const (
	// NotArtifact is everything that installs nothing: a packument, an
	// index page, wheel metadata, an audit endpoint. It is forwarded.
	NotArtifact Class = iota
	// IsArtifact is a package file; the candidates say which.
	IsArtifact
	// Ambiguous is a package file whose name or version cannot be read, or
	// a path a registry could read differently than this parser. It is
	// refused: an unreadable download must not pass as a clean one.
	Ambiguous
)

// Classify maps the path of a request on an intercepted host to the package
// versions it would download. path is the URL path decoded once
// (url.URL.Path).
//
// The file name of a source distribution does not say where the name ends
// and the version starts ("foo-2-1.0.tar.gz" is foo-2 at 1.0 or foo at
// 2-1.0), so Classify gives every reading: the caller refuses the download
// when any of them is refused.
func Classify(kind Kind, path string) (Class, []Artifact) {
	if hostilePath(path) {
		return Ambiguous, nil
	}
	// A server may serve a file with or without a slash after its name:
	// both are the file.
	path = strings.TrimRight(path, "/")
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	lower := strings.ToLower(segs[len(segs)-1])
	if kind != KindPyPI && strings.HasSuffix(lower, ".tgz") {
		c, found := npmTarball(segs)
		if c == NotArtifact && kind == KindNpm {
			c = Ambiguous // a tarball outside /<name>/-/ on an npm registry
		}
		if c != NotArtifact {
			return c, found
		}
	}
	if kind != KindNpm {
		return pypiFile(kind, segs)
	}
	if strings.HasSuffix(lower, ".whl") || hasExtension(lower, sdistExtensions) || hasExtension(lower, otherArchiveExtensions) {
		return Ambiguous, nil
	}
	return NotArtifact, nil
}

func hasExtension(file string, extensions []string) bool {
	return slices.ContainsFunc(extensions, func(ext string) bool { return strings.HasSuffix(file, ext) })
}

// hostilePath reports a path that a server may resolve to another one than
// its segments say: dot segments, a backslash, a control character, or an
// escape that survived one decoding (%252f is "%2f" here and may be "/"
// upstream).
func hostilePath(path string) bool {
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
		if c == '%' && i+2 < len(path) && isHex(path[i+1]) && isHex(path[i+2]) {
			return true
		}
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// hasEmptySegment reports "//" inside the path: a server that collapses it
// would see other segments than this parser.
func hasEmptySegment(segs []string) bool {
	for _, s := range segs[:len(segs)-1] {
		if s == "" {
			return true
		}
	}
	return false
}

// npmTarball reads [prefix…/][@scope/]<name>/-/<name>-<version>.tgz. The
// name comes from the path, so a version containing "-" (1.0.0-beta.1) is
// not a question. Segments before the name are the path prefix of a
// registry that is not at the root of its host.
func npmTarball(segs []string) (Class, []Artifact) {
	n := len(segs)
	if n < 3 || segs[n-2] != "-" {
		return NotArtifact, nil
	}
	if hasEmptySegment(segs) {
		return Ambiguous, nil
	}
	name, file := segs[n-3], segs[n-1]
	if !validNpmName(name) || strings.HasPrefix(name, "@") {
		return Ambiguous, nil
	}
	version, ok := strings.CutPrefix(file[:len(file)-len(".tgz")], name+"-")
	if !ok || !validNpmVersion(version) {
		return Ambiguous, nil
	}
	if n >= 4 && strings.HasPrefix(segs[n-4], "@") {
		if !validNpmName(segs[n-4][1:]) {
			return Ambiguous, nil
		}
		name = segs[n-4] + "/" + name
	}
	// The download check looks up indexed case variants of this name.
	return IsArtifact, []Artifact{{Ecosystem: "npm", Name: name, Version: version}}
}

// validNpmName accepts what the registry has ever accepted as one name
// segment: URL-safe characters, not starting with a dot.
func validNpmName(s string) bool {
	if s == "" || len(s) > 214 || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && !strings.ContainsRune("-._~!'()*", rune(c)) {
			return false
		}
	}
	return true
}

func validNpmVersion(s string) bool {
	if len(s) > 256 {
		return false
	}
	s = strings.TrimPrefix(s, "v")
	core := s
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		core = s[:i]
	}
	// The Go SemVer parser accepts incomplete versions such as v1.2.
	return strings.Count(core, ".") == 2 && semver.IsValid("v"+s)
}

// The advisory comparator also accepts legacy versions. Registry artifact
// names must carry a PEP 440 version, not something that merely sorts.
var pypiVersion = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

func validPyPIVersion(s string) bool {
	return len(s) <= 256 && pypiVersion.MatchString(s)
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// sdistExtensions are the source distribution archives pip accepts from an
// index.
var sdistExtensions = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.lzma", ".tar.lz", ".tar.z", ".tgz", ".tbz", ".txz", ".tlz", ".zip", ".tar"}

// Non-npm archives would otherwise pass as registry metadata.
var otherArchiveExtensions = []string{".gz", ".bz", ".bz2", ".tbz2", ".xz", ".lz", ".lzma", ".z", ".zst", ".tzst", ".7z", ".rar"}

// pypiFile reads the last segment as a wheel or a source distribution. The
// directories before it carry no meaning (files.pythonhosted.org puts a
// hash there).
func pypiFile(kind Kind, segs []string) (Class, []Artifact) {
	file := segs[len(segs)-1]
	lower := strings.ToLower(file)
	if strings.HasSuffix(lower, ".metadata") {
		return NotArtifact, nil // PEP 658: the metadata of a file, not the file
	}
	if strings.HasSuffix(lower, ".whl") {
		// {name}-{version}[-{build}]-{python}-{abi}-{platform}.whl; name and
		// version are escaped, so neither holds a "-".
		parts := strings.Split(file[:len(file)-len(".whl")], "-")
		if len(parts) != 5 && len(parts) != 6 || hasEmptySegment(segs) {
			return Ambiguous, nil
		}
		// The escaping writes "-" as "_". PEP 440 reads both the same,
		// except that only "1.0-1" is a post release: "-" loses nothing.
		version := strings.ReplaceAll(parts[1], "_", "-")
		if !validPyPIName(parts[0]) || !validPyPIVersion(version) {
			return Ambiguous, nil
		}
		return IsArtifact, []Artifact{{Ecosystem: "PyPI", Name: NormalizePyPI(parts[0]), Version: version}}
	}
	for _, ext := range sdistExtensions {
		if !strings.HasSuffix(lower, ext) {
			continue
		}
		stem := file[:len(file)-len(ext)]
		var found []Artifact
		for i := 0; i < len(stem); i++ {
			if stem[i] != '-' {
				continue
			}
			name, version := stem[:i], stem[i+1:]
			if validPyPIName(name) && validPyPIVersion(version) {
				found = append(found, Artifact{Ecosystem: "PyPI", Name: NormalizePyPI(name), Version: version})
			}
		}
		switch {
		case len(found) > 0 && hasEmptySegment(segs):
			return Ambiguous, nil
		case len(found) > 0:
			return IsArtifact, found
		case kind == KindPyPI:
			return Ambiguous, nil // an archive on a Python file host that names no version
		}
		return NotArtifact, nil // some other archive on a host that serves more than packages
	}
	return NotArtifact, nil
}

// validPyPIName is the name rule of the packaging specifications: letters,
// digits, "-", "_" and ".", starting and ending with a letter or digit.
func validPyPIName(s string) bool {
	if s == "" || len(s) > 214 || !isAlnum(s[0]) || !isAlnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// NormalizePyPI is PEP 503 normalisation: lower case, runs of "-", "_" and
// "." as one "-".
func NormalizePyPI(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}
