package installproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"
)

// certLifetime is how long the certificates of one command are valid. The
// keys that signed them are gone when the command exits, so this only has
// to outlast the command (a long `npm run dev` included).
const certLifetime = 7 * 24 * time.Hour

// Authority is the certificate authority of one command, in two levels:
//
//   - a root, which is what clients are told to trust. Its key signs one
//     certificate, the intermediate, and is dropped before NewAuthority
//     returns: nothing can be signed under the root directly, by this
//     process or by anything that reads its memory later;
//   - an intermediate, whose key stays in this process (never on disk) and
//     signs the certificates the proxy presents. Its certificate carries
//     critical X.509 name constraints naming the intercepted hosts, and a
//     path length of zero.
//
// The constraints sit on the intermediate and not on the root because a
// client must process the constraints of every certificate in the path
// below its trust anchor (RFC 5280, section 6.1), while it need not process
// those of the anchor itself. A client that trusts the root therefore
// accepts this authority for the intercepted hosts and for nothing else,
// whatever this process signs.
//
// A permitted DNS name also permits its subdomains, which is wider than the
// list of hosts. Leaf closes that: it signs a configured host and nothing
// else.
type Authority struct {
	rootPEM  []byte
	inter    *x509.Certificate
	interKey *ecdsa.PrivateKey
	hosts    []string

	mu      sync.Mutex
	leafKey *ecdsa.PrivateKey
	leaves  map[string]*tls.Certificate
}

// NewAuthority makes the authority for hosts: DNS names or IP addresses,
// lower case, without ports.
func NewAuthority(hosts []string) (*Authority, error) {
	if len(hosts) == 0 {
		return nil, errors.New("no host to intercept")
	}
	now := time.Now()
	notBefore, notAfter := now.Add(-time.Minute), now.Add(certLifetime)

	// rootKey does not leave this function.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootSerial, err := newSerial()
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: "fastvuln install proxy root (one command, key destroyed)"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1, // the intermediate, and no authority below it
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("root certificate: %w", err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	interSerial, err := newSerial()
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:                interSerial,
		Subject:                     pkix.Name{CommonName: "fastvuln install proxy (one command, key never stored)"},
		NotBefore:                   notBefore,
		NotAfter:                    notAfter,
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true, // it signs leaves, never another authority
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			interTmpl.PermittedIPRanges = append(interTmpl.PermittedIPRanges, singleIP(ip))
			continue
		}
		interTmpl.PermittedDNSDomains = append(interTmpl.PermittedDNSDomains, h)
	}
	// A name type without a constraint is unconstrained: close the ones
	// left open, so the authority is good for the listed hosts only.
	if len(interTmpl.PermittedIPRanges) == 0 {
		interTmpl.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
	}
	if len(interTmpl.PermittedDNSDomains) == 0 {
		interTmpl.ExcludedDNSDomains = []string{""} // the empty name: every DNS name
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("intermediate certificate: %w", err)
	}
	// The one signature of the root is made. Go offers no way to wipe an
	// ecdsa key (since Go 1.26 the key lives in internal state that writing
	// to the deprecated D field does not reach), so what matters is that
	// nothing refers to the key from here on.
	rootKey = nil

	inter, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Authority{
		rootPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
		inter:    inter,
		interKey: interKey,
		hosts:    slices.Clone(hosts),
		leafKey:  leafKey,
		leaves:   map[string]*tls.Certificate{},
	}, nil
}

// CertPEM is the root certificate: what a client trusts, and the only part
// of the authority that leaves the process besides the chain the proxy
// presents in a handshake.
func (a *Authority) CertPEM() []byte { return a.rootPEM }

// Leaf returns the certificate chain the proxy presents as host (the leaf,
// then the intermediate), signing the leaf on first use. host must be one
// of the hosts the authority was made for, exactly: not a subdomain of one,
// not another address.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	if !slices.Contains(a.hosts, host) {
		return nil, fmt.Errorf("%s is not a host this proxy intercepts: no certificate for it", host)
	}
	return a.sign(host)
}

// sign signs a leaf for host without asking whether it may. Leaf is the
// only caller outside the tests, which use it to present what a client must
// reject.
func (a *Authority) sign(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaves[host]; ok {
		return c, nil
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             a.inter.NotBefore,
		NotAfter:              a.inter.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.inter, &a.leafKey.PublicKey, a.interKey)
	if err != nil {
		return nil, fmt.Errorf("certificate for %s: %w", host, err)
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.inter.Raw}, PrivateKey: a.leafKey}
	a.leaves[host] = c
	return c, nil
}

func singleIP(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
