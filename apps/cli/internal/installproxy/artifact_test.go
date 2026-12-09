package installproxy

import (
	"net/url"
	"slices"
	"testing"
)

func npm(name, version string) Artifact {
	return Artifact{Ecosystem: "npm", Name: name, Version: version}
}

func pypi(name, version string) Artifact {
	return Artifact{Ecosystem: "PyPI", Name: name, Version: version}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind Kind
		raw  string // the request path as a client sends it, still escaped
		want Class
		arts []Artifact
	}{
		// npm tarballs
		{"npm tarball", KindNpm, "/lodash/-/lodash-4.17.20.tgz", IsArtifact, []Artifact{npm("lodash", "4.17.20")}},
		{"scoped", KindNpm, "/@babel/core/-/core-7.24.0.tgz", IsArtifact, []Artifact{npm("@babel/core", "7.24.0")}},
		{"scoped, slash escaped", KindNpm, "/@babel%2fcore/-/core-7.24.0.tgz", IsArtifact, []Artifact{npm("@babel/core", "7.24.0")}},
		{"scoped, at escaped", KindNpm, "/%40babel/core/-/core-7.24.0.tgz", IsArtifact, []Artifact{npm("@babel/core", "7.24.0")}},
		{"prerelease version holds dashes", KindNpm, "/next/-/next-15.0.0-canary.1-rc.2.tgz", IsArtifact, []Artifact{npm("next", "15.0.0-canary.1-rc.2")}},
		{"build metadata", KindNpm, "/x/-/x-1.0.0+build.5.tgz", IsArtifact, []Artifact{npm("x", "1.0.0+build.5")}},
		{"name holds dashes and digits", KindNpm, "/left-pad-2/-/left-pad-2-1.3.0.tgz", IsArtifact, []Artifact{npm("left-pad-2", "1.3.0")}},
		{"legacy upper case name is kept", KindNpm, "/JSONStream/-/JSONStream-1.3.5.tgz", IsArtifact, []Artifact{npm("JSONStream", "1.3.5")}},
		{"registry under a path prefix", KindAny, "/api/npm/main/@scope/pkg/-/pkg-2.0.0.tgz", IsArtifact, []Artifact{npm("@scope/pkg", "2.0.0")}},
		{"prefix that is not a scope", KindAny, "/npm/fv-evil/-/fv-evil-1.0.0.tgz", IsArtifact, []Artifact{npm("fv-evil", "1.0.0")}},
		{"query string is not part of the path", KindNpm, "/lodash/-/lodash-4.17.20.tgz?cache=1", IsArtifact, []Artifact{npm("lodash", "4.17.20")}},

		{"a slash after the file name is the same file", KindNpm, "/evil/-/evil-1.0.0.tgz/", IsArtifact, []Artifact{npm("evil", "1.0.0")}},
		{"two slashes after a wheel", KindPyPI, "/packages/ab/evil-1.0-py3-none-any.whl//", IsArtifact, []Artifact{pypi("evil", "1.0")}},

		// npm, not artifacts
		{"packument with a slash", KindNpm, "/lodash/", NotArtifact, nil},
		{"packument", KindNpm, "/lodash", NotArtifact, nil},
		{"scoped packument", KindNpm, "/@babel%2fcore", NotArtifact, nil},
		{"version manifest", KindNpm, "/lodash/4.17.20", NotArtifact, nil},
		{"bulk advisories", KindNpm, "/-/npm/v1/security/advisories/bulk", NotArtifact, nil},
		{"search", KindNpm, "/-/v1/search", NotArtifact, nil},
		{"root", KindNpm, "/", NotArtifact, nil},
		{"wheel layout on an npm registry is ambiguous", KindNpm, "/x/requests-2.31.0-py3-none-any.whl", Ambiguous, nil},

		// npm, hostile
		{"dot segments", KindNpm, "/safe/-/../../evil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"escaped dot segments", KindNpm, "/safe/-/%2e%2e/evil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"single dot segment", KindNpm, "/./evil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"double escaped slash", KindNpm, "/@scope%252fevil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"double escaped dots on a packument", KindNpm, "/%252e%252e/evil", Ambiguous, nil},
		{"backslash", KindNpm, "/safe%5c..%5cevil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"control character", KindNpm, "/evil%00/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"newline", KindNpm, "/evil/-/evil-1.0.0.tgz%0a", Ambiguous, nil},
		{"empty segment before the name", KindNpm, "/@scope//evil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"file is not the package", KindNpm, "/safe/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"no version", KindNpm, "/evil/-/evil-.tgz", Ambiguous, nil},
		{"version is not one", KindNpm, "/evil/-/evil-latest.tgz", Ambiguous, nil},
		{"invalid semver starts with a digit", KindNpm, "/evil/-/evil-1.0.0+oops+oops.tgz", Ambiguous, nil},
		{"incomplete semver", KindNpm, "/evil/-/evil-1.0.tgz", Ambiguous, nil},
		{"version with a space", KindNpm, "/evil/-/evil-1.0.0%20x.tgz", Ambiguous, nil},
		{"scope without a name", KindNpm, "/@/evil/-/evil-1.0.0.tgz", Ambiguous, nil},
		{"name starts with a dot", KindNpm, "/.evil/-/.evil-1.0.0.tgz", Ambiguous, nil},
		{"tarball outside the layout", KindNpm, "/evil-1.0.0.tgz", Ambiguous, nil},
		{"gzip archive on npm is ambiguous", KindNpm, "/evil/-/evil-1.0.0.tar.gz", Ambiguous, nil},
		{"filename case does not match path", KindNpm, "/Lodash/-/lodash-4.17.20.tgz", Ambiguous, nil},
		{"upper case extension", KindNpm, "/evil/-/evil-1.0.0.TGZ", IsArtifact, []Artifact{npm("evil", "1.0.0")}},

		// PyPI wheels
		{"wheel", KindPyPI, "/packages/ab/cd/ef01/requests-2.31.0-py3-none-any.whl", IsArtifact, []Artifact{pypi("requests", "2.31.0")}},
		{"wheel with a build tag", KindPyPI, "/packages/x/numpy-1.26.4-1-cp312-cp312-manylinux_2_17_x86_64.whl", IsArtifact, []Artifact{pypi("numpy", "1.26.4")}},
		{"wheel name is normalised", KindPyPI, "/p/Flask_SQLAlchemy.Lite-3.0-py3-none-any.whl", IsArtifact, []Artifact{pypi("flask-sqlalchemy-lite", "3.0")}},
		{"wheel odd casing", KindPyPI, "/p/PyYAML-5.3-cp38-cp38-win_amd64.WHL", IsArtifact, []Artifact{pypi("pyyaml", "5.3")}},
		{"wheel local version", KindPyPI, "/p/torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl", IsArtifact, []Artifact{pypi("torch", "2.1.0+cu118")}},
		{"wheel escaped plus", KindPyPI, "/p/torch-2.1.0%2Bcu118-cp311-cp311-linux_x86_64.whl", IsArtifact, []Artifact{pypi("torch", "2.1.0+cu118")}},
		{"wheel post release written with an underscore", KindPyPI, "/p/pkg-1.0_1-py3-none-any.whl", IsArtifact, []Artifact{pypi("pkg", "1.0-1")}},
		{"wheel epoch", KindPyPI, "/p/pkg-1!2.0-py3-none-any.whl", IsArtifact, []Artifact{pypi("pkg", "1!2.0")}},
		{"wheel on a local index", KindAny, "/files/fv_evil-1.0.0-py3-none-any.whl", IsArtifact, []Artifact{pypi("fv-evil", "1.0.0")}},

		// PyPI source distributions
		{"sdist", KindPyPI, "/packages/ab/cd/requests-2.31.0.tar.gz", IsArtifact, []Artifact{pypi("requests", "2.31.0")}},
		{"sdist zip", KindPyPI, "/p/PyYAML-5.3.zip", IsArtifact, []Artifact{pypi("pyyaml", "5.3")}},
		{"sdist legacy path", KindPyPI, "/packages/source/p/pkg/pkg-1.0.tar.bz2", IsArtifact, []Artifact{pypi("pkg", "1.0")}},
		{"sdist name with a dash", KindPyPI, "/p/my-package-1.0.tar.gz", IsArtifact, []Artifact{pypi("my-package", "1.0")}},
		{"sdist name ending in a number: only valid readings", KindPyPI, "/p/foo-2-1.0.tar.gz", IsArtifact, []Artifact{pypi("foo-2", "1.0")}},
		{"sdist version containing a dash: every reading", KindPyPI, "/p/pkg-1.0-1.tar.gz", IsArtifact, []Artifact{pypi("pkg", "1.0-1"), pypi("pkg-1-0", "1")}},
		{"sdist v prefix", KindPyPI, "/p/pkg-v1.0.tar.gz", IsArtifact, []Artifact{pypi("pkg", "v1.0")}},
		{"sdist tgz on a host of any kind", KindAny, "/files/pkg-1.0.tgz", IsArtifact, []Artifact{pypi("pkg", "1.0")}},

		// PyPI, not artifacts
		{"wheel metadata", KindPyPI, "/packages/ab/requests-2.31.0-py3-none-any.whl.metadata", NotArtifact, nil},
		{"sdist metadata", KindPyPI, "/packages/ab/requests-2.31.0.tar.gz.metadata", NotArtifact, nil},
		{"simple index", KindPyPI, "/simple/requests/", NotArtifact, nil},
		{"simple index of a name with a dot", KindPyPI, "/simple/zope.interface/", NotArtifact, nil},
		{"json api", KindPyPI, "/pypi/requests/2.31.0/json", NotArtifact, nil},
		{"some other archive on a host of any kind", KindAny, "/downloads/tool.zip", NotArtifact, nil},
		{"npm tarball name on a Python host is an sdist reading", KindPyPI, "/lodash/-/lodash-4.17.20.tgz", IsArtifact, []Artifact{pypi("lodash", "4.17.20")}},

		// PyPI, hostile
		{"wheel with too few parts", KindPyPI, "/p/evil-1.0.whl", Ambiguous, nil},
		{"wheel with too many parts", KindPyPI, "/p/evil-1.0-1-2-py3-none-any.whl", Ambiguous, nil},
		{"wheel without a version", KindPyPI, "/p/evil--py3-none-any.whl", Ambiguous, nil},
		{"wheel version is not one", KindPyPI, "/p/evil-latest-py3-none-any.whl", Ambiguous, nil},
		{"invalid PEP 440 starts with a digit", KindPyPI, "/p/evil-1.0oops-py3-none-any.whl", Ambiguous, nil},
		{"sdist with invalid PEP 440", KindPyPI, "/p/evil-1.0oops.tar.gz", Ambiguous, nil},
		{"wheel name with a slash escaped twice", KindPyPI, "/p/a%252fevil-1.0-py3-none-any.whl", Ambiguous, nil},
		{"wheel traversal", KindPyPI, "/p/../q/evil-1.0-py3-none-any.whl", Ambiguous, nil},
		{"wheel behind an empty segment", KindPyPI, "/p//evil-1.0-py3-none-any.whl", Ambiguous, nil},
		{"wheel name with a tilde", KindPyPI, "/p/ev~il-1.0-py3-none-any.whl", Ambiguous, nil},
		{"sdist without a version on a Python host", KindPyPI, "/p/evil.tar.gz", Ambiguous, nil},
		{"sdist whose version is a word", KindPyPI, "/p/evil-latest.zip", Ambiguous, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse("https://host" + tc.raw)
			if err != nil {
				t.Fatalf("the test path does not parse: %v", err)
			}
			class, arts := Classify(tc.kind, u.Path)
			if class != tc.want || !slices.Equal(arts, tc.arts) {
				t.Fatalf("Classify(%q) = %d %+v; want %d %+v", u.Path, class, arts, tc.want, tc.arts)
			}
		})
	}
}

func TestNormalizePyPI(t *testing.T) {
	for in, want := range map[string]string{
		"requests":            "requests",
		"PyYAML":              "pyyaml",
		"Flask_SQLAlchemy":    "flask-sqlalchemy",
		"zope.interface":      "zope-interface",
		"a-_.b":               "a-b",
		"ruamel.yaml.clib":    "ruamel-yaml-clib",
		"typing_extensions":   "typing-extensions",
		"Jinja2":              "jinja2",
		"backports.zoneinfo_": "backports-zoneinfo",
	} {
		if got := NormalizePyPI(in); got != want {
			t.Errorf("NormalizePyPI(%q) = %q; want %q", in, got, want)
		}
	}
}
