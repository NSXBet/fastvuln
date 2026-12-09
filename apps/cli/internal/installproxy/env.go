package installproxy

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// ActiveEnv is set in the environment of a command run behind a proxy, to
// the proxy's URL. A wrapper started inside that command (a lifecycle script
// calling npx) sees it and starts no second proxy.
const ActiveEnv = "FASTVULN_PROXY_ACTIVE"

// noProxyNothing is a NO_PROXY entry that covers no host (.invalid never
// resolves, RFC 2606).
const noProxyNothing = "nothing.fastvuln.invalid"

// systemBundles are where a system keeps its root certificates as one PEM
// file (the list of crypto/x509).
var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Arch, Gentoo
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
	"/etc/ssl/cert.pem",                                 // Alpine, macOS, the BSDs
	"/usr/local/etc/ssl/cert.pem",                       // FreeBSD
	"/etc/openssl/certs/ca-certificates.crt",            // NetBSD
}

// Env reads a process environment given as "KEY=value" strings; the last
// assignment of a key wins, as it does for a process.
type Env []string

// Get returns the value of key, "" when unset.
func (e Env) Get(key string) string {
	v, _ := e.lookup(key)
	return v
}

func (e Env) lookup(key string) (string, bool) {
	for i := len(e) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(e[i], key+"="); ok {
			return v, true
		}
	}
	return "", false
}

func (e Env) noProxy(tool string) string {
	switch tool {
	case "npm", "npx":
		// npm's agent folds names as it walks process.env, last wins.
		for i := len(e) - 1; i >= 0; i-- {
			key, v, _ := strings.Cut(e[i], "=")
			if strings.EqualFold(key, "no_proxy") {
				return v
			}
		}
		return ""
	case "pip", "poetry", "bun":
		// Requests and Bun prefer a nonempty lowercase value.
		return e.first("no_proxy", "NO_PROXY")
	case "pnpm":
		if v, ok := e.lookup("no_proxy"); ok {
			return v
		}
		return e.Get("NO_PROXY")
	case "uv", "uvx":
		if v, ok := e.lookup("NO_PROXY"); ok {
			return v
		}
		return e.Get("no_proxy")
	default:
		return e.first("NO_PROXY", "no_proxy")
	}
}

// first returns the first key that is set to something.
func (e Env) first(keys ...string) string {
	for _, k := range keys {
		if v := e.Get(k); v != "" {
			return v
		}
	}
	return ""
}

// The variables that replace the roots a tool trusts with one file. Behind
// the proxy each of them names a file that holds what the tool trusted
// before and, after it, the authority. "Before" is decided per variable,
// the way the tool that reads it decides: the file the user had set, else
// the file of the variable the tool falls back to, else the system roots.
// So a bundle of the user (a company root, the root of a private registry)
// stays what its tool trusts, and is not widened to the system roots.
//
// For Poetry, the unset Requests variable uses its interpreter's bundle.
// The phase 1 pip/uv replacement variables still fall back to system roots.
var replacedTrust = []struct {
	name     string
	fallback []string // other variables the tool reads when name is unset
}{
	{"SSL_CERT_FILE", nil},                                         // OpenSSL, uv, Go, Ruby
	{"CURL_CA_BUNDLE", []string{"SSL_CERT_FILE"}},                  // curl, and git through it
	{"REQUESTS_CA_BUNDLE", []string{"CURL_CA_BUNDLE"}},             // requests
	{"PIP_CERT", []string{"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"}}, // pip (after cert in pip.conf)
}

// Trust is the certificate files a child reads to trust the proxy. Only
// public certificates are in them.
type Trust struct {
	Dir string
	// CA holds what NODE_EXTRA_CA_CERTS already named, then the authority:
	// that variable adds to the roots of Node.
	CA string
	// Files maps a variable that replaces the roots of a tool to the file
	// it is set to (see replacedTrust). npm_config_cafile is among them
	// only when the user has a cafile: without one npm trusts the roots of
	// Node, which CA adds to.
	Files map[string]string
}

// WriteTrust writes the files into a new directory only this user can
// read. Remove deletes it.
func WriteTrust(env Env, user Settings, tool string, caPEM []byte) (*Trust, error) {
	// base is the file whose content comes before the authority, per
	// variable; "" stands for the system roots.
	base := map[string]string{}
	for _, v := range replacedTrust {
		if tool == "yarn" || v.name == "SSL_CERT_FILE" &&
			(tool == "bun" || env.Get("NODE_USE_SYSTEM_CA") == "1" || strings.Contains(env.Get("NODE_OPTIONS"), "--use-system-ca")) {
			continue
		}
		candidates := []string{env.Get(v.name)}
		if v.name == "PIP_CERT" {
			candidates = append(candidates, user.Pip.CAFile)
		}
		for _, f := range v.fallback {
			candidates = append(candidates, env.Get(f))
		}
		if v.name == "REQUESTS_CA_BUNDLE" && tool == "pip" {
			candidates = append(candidates, user.Pip.CAFile)
		}
		base[v.name] = firstReadable(candidates)
	}
	if f := firstReadable([]string{user.Npm.CAFile}); f != "" && tool != "pnpm" && tool != "yarn" {
		base["npm_config_cafile"] = f
	}
	if user.Manager.CAFile != "" {
		switch tool {
		case "pnpm":
			base["npm_config_cafile"] = user.Manager.CAFile
		case "yarn":
			base["YARN_HTTPS_CA_FILE_PATH"] = user.Manager.CAFile
		}
	}
	if tool == "poetry" {
		// Requests uses certifi by default. Do not substitute an unrelated
		// SSL_CERT_FILE for an unset REQUESTS_CA_BUNDLE.
		base["REQUESTS_CA_BUNDLE"] = env.first("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
		if base["REQUESTS_CA_BUNDLE"] == "" && len(user.DefaultRoots) == 0 {
			return nil, errors.New("cannot reproduce Poetry's default Requests trust")
		}
	}

	dir, err := os.MkdirTemp("", "fastvuln-proxy-")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Trust, error) {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fail(err)
	}
	t := &Trust{Dir: dir, CA: filepath.Join(dir, "ca.pem"), Files: map[string]string{}}
	extra, _ := readBundle(env.Get("NODE_EXTRA_CA_CERTS"))
	if err := os.WriteFile(t.CA, joinPEM(extra, caPEM), 0o600); err != nil {
		return fail(err)
	}
	// One file per distinct base: most often a single one, the system
	// roots.
	type rootBase struct {
		path    string
		bundled bool
	}
	written := map[rootBase]string{}
	for _, name := range slices.Sorted(maps.Keys(base)) {
		from := rootBase{path: base[name], bundled: name == "REQUESTS_CA_BUNDLE" && tool == "poetry" && base[name] == ""}
		path, ok := written[from]
		if !ok {
			var roots []byte
			switch {
			case from.bundled:
				roots = user.DefaultRoots
			case from.path == "":
				roots, err = systemRootsPEM()
			default:
				roots, err = readBundle(from.path)
			}
			if err != nil {
				return fail(err)
			}
			path = filepath.Join(dir, fmt.Sprintf("roots-%d.pem", len(written)))
			if err := os.WriteFile(path, joinPEM(roots, caPEM), 0o600); err != nil {
				return fail(err)
			}
			written[from] = path
		}
		t.Files[name] = path
	}
	return t, nil
}

// Remove deletes the directory.
func (t *Trust) Remove() error { return os.RemoveAll(t.Dir) }

// firstReadable returns the first file of paths that holds a certificate,
// "" when none does: a variable that names a missing file is as good as
// unset.
func firstReadable(paths []string) string {
	for _, f := range paths {
		if f == "" {
			continue
		}
		if data, err := readBundle(f); err == nil && bytes.Contains(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return f
		}
	}
	return ""
}

func systemRootsPEM() ([]byte, error) {
	if f := firstReadable(systemBundles); f != "" {
		return readBundle(f)
	}
	return nil, fmt.Errorf("no root certificate bundle found on this system (%s); set SSL_CERT_FILE to one", runtime.GOOS)
}

func readBundle(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular certificate bundle file", path)
	}
	return os.ReadFile(path)
}

// RootPool verifies intercepted registries as the wrapped tool would. An
// explicit replacement is exclusive, unlike Node's additive extra roots.
func RootPool(env Env, user Settings, tool string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	add := func(path, setting string) error {
		data, err := readBundle(path)
		if err != nil {
			return fmt.Errorf("%s: %w", setting, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return fmt.Errorf("%s: no PEM certificates in %q", setting, path)
		}
		return nil
	}
	var path, setting string
	switch tool {
	case "npm", "npx":
		path, setting = user.Npm.CAFile, "npm cafile"
	case "pip":
		// Requests applies its environment to each request, ahead of the
		// verify path pip put on the session.
		for _, key := range []string{"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"} {
			if path = env.Get(key); path != "" {
				setting = key
				break
			}
		}
		if path == "" {
			path, setting = user.Pip.CAFile, "pip cert"
		}
	case "uv", "uvx":
		path, setting = env.Get("SSL_CERT_FILE"), "SSL_CERT_FILE"
	case "pnpm", "yarn":
		path, setting = user.Manager.CAFile, tool+" cafile"
	case "poetry":
		path, setting = env.first("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"), "Requests CA bundle"
	}
	if path != "" {
		return pool, add(path, setting)
	}
	switch tool {
	case "npm", "npx", "pnpm", "yarn", "bun", "poetry":
		if !pool.AppendCertsFromPEM(user.DefaultRoots) {
			return nil, fmt.Errorf("cannot reproduce %s default TLS roots", tool)
		}
		return pool, nil
	}
	// x509.SystemCertPool also reads SSL_CERT_FILE and SSL_CERT_DIR from
	// our process. They must not leak into another tool's default trust.
	system, err := systemRootsPEM()
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(system) {
		return nil, errors.New("no PEM certificates in the system root bundle")
	}
	return pool, nil
}

func joinPEM(parts ...[]byte) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		p = bytes.TrimSpace(p)
		if len(p) == 0 {
			continue
		}
		b.Write(p)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ChildEnv returns env changed so that a package manager started with it
// sends its requests through the proxy at proxyURL and trusts the
// authority for the intercepted hosts. Every descendant of the command
// inherits it (install scripts, git, compilers), so it changes as little
// as that takes:
//
//   - the proxy variables in both cases, and the ones npm, pnpm, Yarn and
//     pip read as their own setting (a proxy in .npmrc or pip.conf would
//     otherwise win over the environment). The proxy the user had is where
//     the install proxy sends what it receives (UpstreamProxy);
//   - NO_PROXY, and npm's own noproxy setting, without the entries that
//     cover an intercepted host. The other entries stay: those hosts are
//     still reached directly;
//   - NODE_EXTRA_CA_CERTS, which adds to the roots of Node, pointing at the
//     authority after what it already named;
//   - the variables that replace the roots of a tool, each pointing at what
//     the tool trusted before plus the authority (Trust.Files);
//   - NODE_USE_ENV_PROXY, without which fetch in Node ignores the proxy.
func ChildEnv(env Env, proxyURL string, trust *Trust, hosts []Host, user Settings) []string {
	out := slices.Clone([]string(env))
	set := func(value string, keys ...string) {
		for _, k := range keys {
			out = setEnv(out, k, value)
		}
	}
	if user.Manager.noProxyTool == "yarn" {
		// Yarn's Git subprocess does not use Yarn's proxy settings.
		// Leave the user's generic routing and trust settings alone.
		set(proxyURL, "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY", ActiveEnv)
		set(trust.CA, "NODE_EXTRA_CA_CERTS")
		if path := trust.Files["YARN_HTTPS_CA_FILE_PATH"]; path != "" {
			set(path, "YARN_HTTPS_CA_FILE_PATH")
		}
		return out
	}
	set(proxyURL, "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
		"npm_config_proxy", "npm_config_https_proxy", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY", "PIP_PROXY", ActiveEnv)
	// Preserve each spelling for descendants, which need not be the same
	// tool and may choose a different spelling when both are present.
	for i, kv := range out {
		key, value, _ := strings.Cut(kv, "=")
		if strings.EqualFold(key, "no_proxy") {
			var kept string
			if user.Manager.noProxyTool == "bun" {
				entries := strings.Join(bunNoProxyEntries(value), ",")
				kept = rewriteNoProxy(entries, hosts, func(entry string, host Host) bool {
					return bunNoProxyCovers(entry, host.Name, host.Port)
				})
			} else {
				kept = RewriteNoProxy(value, hosts)
			}
			if kept == "" && value != "" {
				// Removing every entry must not activate a different list.
				kept = noProxyNothing
			}
			out[i] = key + "=" + kept
		}
	}
	// npm reads noproxy from its own configuration first. It skips a
	// configuration variable that is empty, and a noproxy in .npmrc naming
	// the registry would then stand: give it a value that names no host.
	npmPolicy, npmConfig := "npm", user.Npm
	if user.Manager.noProxyTool == "pnpm" {
		npmPolicy, npmConfig = "pnpm", user.Manager
	}
	npmNoProxy := env.noProxy(npmPolicy)
	if npmConfig.NoProxySet {
		npmNoProxy = npmConfig.NoProxy
	}
	if npmNoProxy = rewriteNoProxy(npmNoProxy, hosts, func(entry string, host Host) bool {
		return npmNoProxyCovers(entry, host.Name)
	}); npmNoProxy == "" {
		npmNoProxy = noProxyNothing
	}
	set(npmNoProxy, "npm_config_noproxy")
	if npmPolicy == "pnpm" {
		set(npmNoProxy, "npm_config_no_proxy")
	}
	set("1", "NODE_USE_ENV_PROXY")
	set(trust.CA, "NODE_EXTRA_CA_CERTS")
	for _, name := range slices.Sorted(maps.Keys(trust.Files)) {
		set(trust.Files[name], name)
	}
	return out
}

// setEnv assigns key in env, dropping earlier assignments. npm reads its
// npm_config_ variables in any case, so those are dropped in any case.
func setEnv(env []string, key, value string) []string {
	same := func(k string) bool { return k == key }
	if strings.HasPrefix(key, "npm_config_") || runtime.GOOS == "windows" {
		same = func(k string) bool { return strings.EqualFold(k, key) }
	}
	env = slices.DeleteFunc(env, func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return same(k)
	})
	return append(env, key+"="+value)
}

// RewriteNoProxy removes entries that overlap an intercepted authority.
// An entry for another port on the same host can stay in the child.
func RewriteNoProxy(noProxy string, hosts []Host) string {
	return rewriteNoProxy(noProxy, hosts, func(entry string, host Host) bool {
		return noProxyCovers(entry, host.Name, host.Port)
	})
}

func rewriteNoProxy(noProxy string, hosts []Host, covers func(string, Host) bool) string {
	entries := strings.Split(noProxy, ",")
	kept := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || slices.ContainsFunc(hosts, func(h Host) bool { return covers(entry, h) }) {
			continue
		}
		kept = append(kept, entry)
	}
	return strings.Join(kept, ",")
}

// noProxyCovers reports whether a NO_PROXY entry applies to host: "*", the
// host itself, a domain it is under (with or without the leading dot or
// "*."), its IP address or a CIDR block holding it. An empty port on either
// side means all ports; otherwise the ports must match.
func noProxyCovers(entry, host, port string) bool {
	entry, host = strings.TrimSpace(entry), normalizeHost(host)
	if h, p, err := net.SplitHostPort(entry); err == nil {
		if p != "" && port != "" && p != port {
			return false
		}
		entry = h
	}
	entry = normalizeHost(entry)
	if entry == "*" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if _, block, err := net.ParseCIDR(entry); err == nil {
			return block.Contains(ip)
		}
	}
	entry = strings.TrimPrefix(strings.TrimPrefix(entry, "*"), ".")
	entry = strings.TrimSuffix(strings.TrimPrefix(entry, "["), "]")
	if entry == "" {
		return false
	}
	if a, b := net.ParseIP(entry), net.ParseIP(host); a != nil && b != nil {
		return a.Equal(b)
	}
	return host == entry || strings.HasSuffix(host, "."+entry)
}

func hostSuffix(host, suffix string) bool {
	return suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix))
}

// npm's agent compares hostname segments, dropping empty segments from
// the rule. A port, wildcard or CIDR is not special to that matcher.
func npmNoProxyCovers(entry, host string) bool {
	labels := strings.FieldsFunc(strings.TrimSpace(entry), func(r rune) bool { return r == '.' })
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + ip.String() + "]"
	}
	return hostSuffix(strings.ToLower(host), strings.Join(labels, "."))
}

// Requests applies a port-qualified rule only to a hostname and only
// when the URL specifies the port. IPv4 rules are addresses or networks.
func pipNoProxyCovers(entry, host, port string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	host = strings.ToLower(host)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		if subnet, err := netip.ParsePrefix(entry); err == nil && subnet.Contains(ip) {
			return true
		}
		return hostSuffix(host, strings.TrimLeft(entry, "."))
	}
	entry = strings.TrimLeft(entry, ".")
	return hostSuffix(host, entry) || port != "" && hostSuffix(host+":"+port, entry)
}

// uv's HTTP client matches either IP addresses/networks or DNS suffixes.
// It ignores the URL port and does not parse a port in the bypass list.
func uvNoProxyCovers(entry, host string) bool {
	entry = strings.TrimSpace(entry)
	if ip, err := netip.ParseAddr(host); err == nil {
		if addr, err := netip.ParseAddr(entry); err == nil {
			return addr == ip
		}
		subnet, err := netip.ParsePrefix(entry)
		return err == nil && subnet.Contains(ip)
	}
	return entry == "*" || hostSuffix(strings.ToLower(host), strings.TrimPrefix(strings.ToLower(entry), "."))
}

// Bun splits on commas and ASCII whitespace. IP literals match only exact
// IPs or CIDRs, not suffixes. A port is a numeric comparison.
func bunNoProxyEntries(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) })
}

func bunNoProxyCovers(entry, host, port string) bool {
	if entry == "*" {
		return true
	}
	addr, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	if subnet, err := netip.ParsePrefix(entry); err == nil {
		if ipErr != nil {
			return false
		}
		if subnet.Addr().Is4In6() && subnet.Bits() >= 96 {
			subnet = netip.PrefixFrom(subnet.Addr().Unmap(), subnet.Bits()-96)
		}
		return subnet.Contains(addr.Unmap())
	}
	if name, token, err := net.SplitHostPort(entry); err == nil {
		p, err := strconv.ParseUint(token, 10, 16)
		if err != nil || port != "" && strconv.FormatUint(p, 10) != port {
			return false
		}
		entry = name
	}
	entry = strings.TrimPrefix(strings.TrimPrefix(entry, "*."), ".")
	entry = normalizeHost(strings.Trim(entry, "[]"))
	if ipErr == nil {
		ip, err := netip.ParseAddr(entry)
		return err == nil && addr.Unmap() == ip.Unmap()
	}
	return hostSuffix(normalizeHost(host), entry)
}

// UpstreamProxy is the proxy the user already had: the install proxy
// reaches every host through it, the intercepted ones and the tunnelled
// ones, so it keeps its meaning. tool is the configuration of the wrapped
// tool: its own proxy setting wins over the environment, as it does for the
// tool. The result is nil when there is no proxy or when the tool would
// honor a matching NO_PROXY entry.
func UpstreamProxy(env Env, tool ToolConfig) (func(scheme, authority string) *url.URL, error) {
	parse := func(name, v string) (*url.URL, error) {
		if v == "" {
			return nil, nil
		}
		raw := v
		if !strings.Contains(v, "://") {
			v = "http://" + v
		}
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			// Not %q of the value: a proxy URL may hold a password.
			return nil, fmt.Errorf("%s is not a proxy URL (%d characters)", name, len(raw))
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("%s: a %s proxy is not supported behind the install proxy", name, u.Scheme)
		}
		return u, nil
	}
	httpsValue := env.first("HTTPS_PROXY", "https_proxy")
	httpValue := env.first("HTTP_PROXY", "http_proxy")
	if tool.Proxy != "" {
		httpsValue, httpValue = tool.Proxy, tool.Proxy
	}
	switch tool.noProxyTool {
	case "pnpm":
		httpsValue = env.first("https_proxy", "HTTPS_PROXY")
		if tool.Proxy != "" {
			httpsValue = tool.Proxy
		}
		httpValue = httpsValue
		if httpValue == "" {
			httpValue = env.first("http_proxy", "HTTP_PROXY", "proxy", "PROXY")
		}
	case "yarn":
		// Yarn's HTTP client uses its own proxy settings, not the
		// common proxy variables (including NO_PROXY).
		httpsValue, httpValue = tool.Proxy, tool.HTTPProxy
	case "bun":
		httpsValue = env.first("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
		httpValue = env.first("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")
	case "poetry":
		httpsValue = env.first("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
		httpValue = env.first("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")
	}
	if tool.HTTPProxy != "" {
		httpValue = tool.HTTPProxy
	}
	httpsSetting, httpSetting := "HTTPS_PROXY", "HTTP_PROXY"
	if tool.Proxy != "" {
		httpsSetting, httpSetting = "the proxy setting of the tool", "the proxy setting of the tool"
	}
	httpsProxy, err1 := parse(httpsSetting, httpsValue)
	httpProxy, err2 := parse(httpSetting, httpValue)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if tool.noProxyTool == "pip" && tool.Proxy != "" {
		// pip disables Requests' trust_env when it sets an explicit
		// proxy, so environment NO_PROXY does not apply to either scheme.
		return func(_, _ string) *url.URL { return httpsProxy }, nil
	}
	list := env.noProxy(tool.noProxyTool)
	if tool.NoProxySet {
		list = tool.NoProxy
	}
	noProxy := strings.Split(list, ",")
	if tool.noProxyTool == "bun" {
		noProxy = bunNoProxyEntries(list)
	}
	return func(scheme, authority string) *url.URL {
		host, port, err := net.SplitHostPort(authority)
		if err != nil {
			host, port = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]"), ""
		}
		if slices.ContainsFunc(noProxy, func(e string) bool {
			switch tool.noProxyTool {
			case "npm", "npx", "pnpm":
				return npmNoProxyCovers(e, host)
			case "pip", "poetry":
				return list == "*" || pipNoProxyCovers(e, host, port)
			case "yarn":
				return false
			case "bun":
				if port == "" {
					port = defaultPort(scheme)
				}
				return bunNoProxyCovers(e, host, port)
			case "uv", "uvx":
				return uvNoProxyCovers(e, host)
			default:
				if port == "" {
					port = defaultPort(scheme)
				}
				return noProxyCovers(e, host, port)
			}
		}) {
			return nil
		}
		if scheme == "https" {
			return httpsProxy
		}
		return httpProxy
	}, nil
}
