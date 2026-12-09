package installproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// rootOf parses the certificate clients are told to trust.
func rootOf(t *testing.T, a *Authority) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(a.CertPEM())
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("CertPEM is not one certificate: %q", a.CertPEM())
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// verify checks a chain the proxy would present as a server certificate
// for name, as a client that trusts the root alone would.
func verify(t *testing.T, a *Authority, chain *tls.Certificate, name string) error {
	t.Helper()
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(rootOf(t, a))
	cert, err := x509.ParseCertificate(chain.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range chain.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		inters.AddCert(c)
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func TestAuthorityShape(t *testing.T) {
	a, err := NewAuthority([]string{"registry.npmjs.org", "pypi.org"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(a.CertPEM()), "PRIVATE KEY") {
		t.Fatal("a private key is in the PEM")
	}
	root := rootOf(t, a)
	if !root.IsCA || root.KeyUsage != x509.KeyUsageCertSign || root.CheckSignatureFrom(root) != nil {
		t.Errorf("the root is not a self-signed authority: IsCA=%v KeyUsage=%v", root.IsCA, root.KeyUsage)
	}
	// The constraints are on the intermediate: a client must read them
	// there, and need not read them on the certificate it was told to trust.
	if len(root.PermittedDNSDomains)+len(root.ExcludedDNSDomains)+len(root.PermittedIPRanges)+len(root.ExcludedIPRanges) != 0 {
		t.Errorf("the root carries name constraints: the tests would not show that the intermediate's are read")
	}
	c := a.inter
	if c.CheckSignatureFrom(root) != nil {
		t.Error("the intermediate is not signed by the root")
	}
	if !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign {
		t.Errorf("not a leaf-only authority: IsCA=%v MaxPathLenZero=%v KeyUsage=%v", c.IsCA, c.MaxPathLenZero, c.KeyUsage)
	}
	if !c.PermittedDNSDomainsCritical || len(c.PermittedDNSDomains) != 2 || c.PermittedDNSDomains[0] != "registry.npmjs.org" {
		t.Errorf("name constraints: critical=%v permitted=%v", c.PermittedDNSDomainsCritical, c.PermittedDNSDomains)
	}
	if len(c.ExcludedIPRanges) != 2 {
		t.Errorf("IP addresses are not excluded: %v", c.ExcludedIPRanges)
	}
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		t.Errorf("key is not ECDSA P-256: %T", c.PublicKey)
	}
	if left := time.Until(c.NotAfter); left > certLifetime || left < certLifetime-time.Hour {
		t.Errorf("valid for %s", left)
	}
	if _, err := NewAuthority(nil); err == nil {
		t.Error("an authority for no host was made")
	}
	// Two commands never share a key.
	b, err := NewAuthority([]string{"registry.npmjs.org"})
	if err != nil {
		t.Fatal(err)
	}
	if a.interKey.Equal(b.interKey) || rootOf(t, b).PublicKey.(*ecdsa.PublicKey).Equal(root.PublicKey) {
		t.Error("two authorities share a key")
	}
}

// The process keeps no key that can sign under the root directly: the two
// it holds are the intermediate's and the leaves'.
func TestTheRootKeyIsNotKept(t *testing.T) {
	a, err := NewAuthority([]string{"registry.npmjs.org"})
	if err != nil {
		t.Fatal(err)
	}
	root := rootOf(t, a)
	for name, key := range map[string]*ecdsa.PrivateKey{"interKey": a.interKey, "leafKey": a.leafKey} {
		if key.PublicKey.Equal(root.PublicKey) {
			t.Errorf("%s is the key of the root", name)
		}
	}
	// So an authority without constraints cannot be made under the root:
	// one signed with the key that is kept is an authority below the
	// intermediate, which its path length forbids.
	rogueKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rogueTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "rogue"},
		NotBefore:             a.inter.NotBefore,
		NotAfter:              a.inter.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTmpl, a.inter, &rogueKey.PublicKey, a.interKey)
	if err != nil {
		t.Fatal(err)
	}
	rogue, _ := x509.ParseCertificate(rogueDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(8),
		Subject:      pkix.Name{CommonName: "registry.npmjs.org"},
		NotBefore:    a.inter.NotBefore,
		NotAfter:     a.inter.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"registry.npmjs.org"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rogue, &a.leafKey.PublicKey, rogueKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := &tls.Certificate{Certificate: [][]byte{leafDER, rogueDER, a.inter.Raw}}
	if err := verify(t, a, chain, "registry.npmjs.org"); err == nil {
		t.Error("a second authority below the intermediate was accepted")
	}
}

// Leaf signs a configured host and nothing else, exactly.
func TestLeafRefusesHostsItWasNotMadeFor(t *testing.T) {
	a, err := NewAuthority([]string{"registry.npmjs.org", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"registry.npmjs.org", "127.0.0.1"} {
		chain, err := a.Leaf(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if len(chain.Certificate) != 2 {
			t.Errorf("%s: the chain has %d certificates; want the leaf and the intermediate", host, len(chain.Certificate))
		}
		if err := verify(t, a, chain, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{
		"sub.registry.npmjs.org", // the name constraint permits it; Leaf does not
		"npmjs.org",
		"github.com",
		"127.0.0.2",
		"::1",
		"10.1.2.3",
		"Registry.npmjs.org",
		"registry.npmjs.org.",
		"",
	} {
		if chain, err := a.Leaf(host); err == nil || chain != nil {
			t.Errorf("Leaf(%q) signed a certificate for a host that is not intercepted", host)
		}
	}
	// What the name constraint alone would let through, and why Leaf has
	// to check: RFC 5280 makes a permitted DNS name cover its subdomains.
	wide, err := a.sign("sub.registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, a, wide, "sub.registry.npmjs.org"); err != nil {
		t.Errorf("a subdomain of a permitted name is expected to verify, and Leaf to be what refuses it: %v", err)
	}
}

// Whatever the intermediate signs, a client accepts it for the intercepted
// hosts only. sign is used because Leaf would refuse first.
func TestNameConstraintsRejectOtherHosts(t *testing.T) {
	a, err := NewAuthority([]string{"registry.npmjs.org", "files.pythonhosted.org"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		ok   bool
	}{
		{"registry.npmjs.org", true},
		{"files.pythonhosted.org", true},
		{"github.com", false},
		{"npmjs.org", false},               // the parent of a permitted host
		{"evilregistry.npmjs.org", false},  // a sibling whose name ends the same
		{"registry.npmjs.org.evil", false}, // the permitted name as a prefix
		{"10.1.2.3", false},                // no IP address at all
		{"::1", false},
	} {
		chain, err := a.sign(tc.host)
		if err != nil {
			t.Fatalf("%s: %v", tc.host, err)
		}
		err = verify(t, a, chain, tc.host)
		if tc.ok && err != nil {
			t.Errorf("%s: a permitted host is refused: %v", tc.host, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: a client would accept a certificate for a host that is not intercepted", tc.host)
		}
	}
}

func TestNameConstraintsForAnAddress(t *testing.T) {
	a, err := NewAuthority([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for host, ok := range map[string]bool{"127.0.0.1": true, "127.0.0.2": false, "registry.npmjs.org": false, "localhost": false} {
		chain, err := a.sign(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if err := verify(t, a, chain, host); (err == nil) != ok {
			t.Errorf("%s: verify = %v; want accepted = %v", host, err, ok)
		}
	}
}

// A real handshake, the way a package manager meets the proxy: the client
// has the root only and gets the intermediate from the handshake.
func TestLeafHandshake(t *testing.T) {
	a, err := NewAuthority([]string{"registry.npmjs.org"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.CertPEM())
	for host, ok := range map[string]bool{"registry.npmjs.org": true, "example.com": false} {
		chain, err := a.sign(host)
		if err != nil {
			t.Fatal(err)
		}
		if again, _ := a.sign(host); again != chain {
			t.Errorf("%s: signed twice", host)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*chain}})
			_ = s.Handshake()
			_ = s.Close()
		}()
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: host})
		if err == nil {
			_ = c.Close()
		}
		_ = ln.Close()
		if (err == nil) != ok {
			t.Errorf("%s: handshake = %v; want success = %v", host, err, ok)
		}
	}
}
