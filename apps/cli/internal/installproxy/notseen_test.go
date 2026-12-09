package installproxy

import (
	"net/http"
	"strings"
	"testing"
)

// The tests of this file show what the proxy does not judge. They pass
// when a refused package gets through, on purpose: each is a limit that
// the documentation states, pinned so that a change to it is noticed.

// A host that is not in the list is a tunnel, even when it is the
// intercepted registry under another name: here, its address.
func TestNotSeenTheRegistryUnderAnotherName(t *testing.T) {
	reg := newNamedRegistry(t, "registry.test", "127.0.0.1")
	d := &decider{}
	p := start(t, Config{
		Hosts:  []Host{{Name: "registry.test", Port: reg.port(t), Kind: KindNpm}},
		Decide: d.decide,
		Roots:  roots(reg),
		dial:   dialTo(reg),
	})
	c := client(t, p, reg)
	byName := "https://registry.test:" + reg.port(t)
	if resp, _ := get(t, c, byName+"/evil/-/evil-1.0.0.tgz"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("by its name: status %d; want the refusal", resp.StatusCode)
	}
	resp, body := get(t, c, reg.URL+"/evil/-/evil-1.0.0.tgz") // https://127.0.0.1:port
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(body, "evil-1.0.0.tgz") {
		t.Fatalf("by its address: status %d body %q", resp.StatusCode, body)
	}
	if !resp.TLS.PeerCertificates[0].Equal(reg.Certificate()) {
		t.Error("the request by address was intercepted after all")
	}
	if d.count() != 1 || len(p.Refusals()) != 1 {
		t.Errorf("%d decisions, %d refusals; want one of each, for the request by name", d.count(), len(p.Refusals()))
	}
}

// On an intercepted host, a path that is not a package file name is
// forwarded without a decision: that is what metadata looks like, and a
// registry that hands out package files under such a path is not judged.
// A package file whose name cannot be read is refused instead.
func TestNotSeenAPathThatIsNotAPackageFileName(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	host := reg.host(t)
	host.Kind = KindNpm
	p := start(t, Config{Hosts: []Host{host}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)
	for _, path := range []string{
		"/evil",                              // the packument
		"/-/npm/v1/security/advisories/bulk", // an API of the registry
		"/download/@scope/evil/1.0.0/0123456789abcdef", // a tarball without a file name
	} {
		if resp, _ := get(t, c, reg.URL+path); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d; want it forwarded", path, resp.StatusCode)
		}
	}
	if d.count() != 0 || len(p.Refusals()) != 0 || len(reg.paths()) != 3 {
		t.Errorf("%d decisions, %d refusals, the registry saw %v", d.count(), len(p.Refusals()), reg.paths())
	}
	// The other side of the line: a tarball by its extension, somewhere
	// the proxy cannot read a name and a version from.
	if resp, _ := get(t, c, reg.URL+"/download/evil-1.0.0.tgz"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a tarball outside the layout: status %d; want it refused", resp.StatusCode)
	}
}

// The decision is on the name and the version in the path. The proxy does
// not open the file.
func TestNotSeenWhatIsInsideTheFile(t *testing.T) {
	reg := newRegistry(t, true)
	reg.serves("/npm/clean/-/clean-1.0.0.tgz", "the bytes of evil-1.0.0")
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	resp, body := get(t, client(t, p), reg.URL+"/npm/clean/-/clean-1.0.0.tgz")
	if resp.StatusCode != http.StatusOK || body != "the bytes of evil-1.0.0" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if d.count() != 1 || d.asked[0][0] != npm("clean", "1.0.0") {
		t.Errorf("decided on %+v; want clean@1.0.0, by the name alone", d.asked)
	}
}

// A redirect out of an intercepted host. The proxy forwards redirects as a
// registry sends them; what matters is whether the next request is judged.
func TestRedirects(t *testing.T) {
	reg, other := newRegistry(t, true), newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p, other)

	// To the same host: the client comes back, and the package file it is
	// sent to is judged like any other.
	reg.redirects("/npm/latest/evil", reg.URL+"/npm/evil/-/evil-1.0.0.tgz")
	if resp, _ := get(t, c, reg.URL+"/npm/latest/evil"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("redirect to a package file on the same host: status %d; want the refusal", resp.StatusCode)
	}
	if len(p.Unchecked()) != 0 {
		t.Errorf("a redirect inside the intercepted host was reported: %v", p.Unchecked())
	}

	// The decision on a package URL does not cover an unlisted host.
	reg.redirects("/npm/clean/-/clean-1.0.0.tgz", other.URL+"/blob/0123?sig=signature")
	if resp, _ := get(t, c, reg.URL+"/npm/clean/-/clean-1.0.0.tgz"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a judged file redirected to storage: status %d", resp.StatusCode)
	}
	if len(other.paths()) != 0 {
		t.Errorf("the redirect reached an unlisted host: %v", other.paths())
	}
	if len(p.Unchecked()) != 0 {
		t.Errorf("a judged download was reported as unchecked: %v", p.Unchecked())
	}

	// Not seen: a path that was not judged, redirected to a host that is
	// not intercepted. The download goes through a tunnel. It does not go
	// unsaid: the proxy records it and the wrapper prints it.
	reg.redirects("/npm/download/evil", other.URL+"/npm/evil/-/evil-1.0.0.tgz?sig=signature")
	before := d.count()
	resp, body := get(t, c, reg.URL+"/npm/download/evil?token=secret")
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(body, "evil-1.0.0.tgz") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	get(t, c, reg.URL+"/npm/download/evil") // twice: reported once
	if d.count() != before {
		t.Errorf("the redirected download was judged (%d decisions more)", d.count()-before)
	}
	want := reg.URL + "/npm/download/evil redirects to " + strings.TrimPrefix(other.URL, "https://") + ", which the install proxy does not intercept"
	if got := p.Unchecked(); len(got) != 1 || got[0] != want {
		t.Errorf("unchecked:\n%q\nwant:\n%q", got, want)
	}
}
