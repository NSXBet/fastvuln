package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

type checkedRunner struct {
	dir    string
	launch func(context.Context, []string) (runnerCommand, error)
}

type runnerCommand struct {
	path      string
	args, env []string
}

var runnerBenchmarkPhase func(string) // only set by the E2E build

func (r *checkedRunner) close() {
	if r.dir != "" {
		_ = os.RemoveAll(r.dir)
	}
}

func (r *checkedRunner) run(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, *int) {
	if env == nil {
		env = packageManagerEnv()
	}
	if runnerBenchmarkPhase != nil {
		runnerBenchmarkPhase("staging")
	}
	cmd, err := r.launch(ctx, env)
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	if runnerBenchmarkPhase != nil {
		runnerBenchmarkPhase("execution")
	}
	return runTool(ctx, cmd.path, cmd.path, cmd.args, cmd.env, stdin, stdout, stderr)
}

func runnerRefusal(reason string) error {
	return fmt.Errorf("%s; set FASTVULN_HOOK=0 to run without the check", reason)
}

func runnerEnv(env []string, key, value string) []string {
	env = slices.DeleteFunc(env, func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return strings.EqualFold(k, key)
	})
	return append(env, key+"="+value)
}

func runnerPath(env []string, bin string) []string {
	return runnerEnv(slices.Clone(env), "PATH", bin+string(os.PathListSeparator)+installproxy.Env(env).Get("PATH"))
}

func runnerOrigin(scheme, authority string) string {
	u := &url.URL{Scheme: scheme, Host: authority}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

type runnerRegistry struct {
	origins map[string]bool
	env     []string
	proxy   *installproxy.Proxy
}

func openRunnerRegistry(env []string, upstream installproxy.ToolConfig, indexes []string) (*runnerRegistry, error) {
	if env == nil {
		env = packageManagerEnv()
	}
	r := &runnerRegistry{origins: make(map[string]bool)}
	for _, index := range indexes {
		u, err := url.Parse(index)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
			return nil, runnerRefusal("cannot verify the resolver's registry origin")
		}
		r.origins[runnerOrigin(u.Scheme, u.Host)] = true
	}
	out := slices.Clone(env)
	if parent := installproxy.Env(env).Get(installproxy.ActiveEnv); parent != "" && parent == installproxy.Env(env).Get("HTTPS_PROXY") {
		// The parent still applies the optional artifact policy. Do not
		// let a user's NO_PROXY override it on the way to the registry.
		upstream = installproxy.ToolConfig{Proxy: parent, NoProxySet: true}
		for _, name := range []string{"NO_PROXY", "no_proxy"} {
			out = runnerEnv(out, name, "")
		}
	}
	via, err := installproxy.UpstreamProxy(installproxy.Env(out), upstream)
	if err != nil {
		return nil, err
	}
	r.proxy, err = installproxy.Start(installproxy.Config{
		Permit:   func(scheme, authority string) bool { return r.origins[runnerOrigin(scheme, authority)] },
		Upstream: via,
	})
	if err != nil {
		return nil, err
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "npm_config_proxy", "npm_config_https_proxy"} {
		out = runnerEnv(out, key, r.proxy.URL())
		// libcurl and reqwest accept lowercase variants too.
		if !strings.HasPrefix(key, "npm_") {
			out = append(out, strings.ToLower(key)+"="+r.proxy.URL())
		}
	}
	out = runnerEnv(out, "NO_PROXY", "fastvuln-no-bypass.invalid")
	out = append(out, "no_proxy=fastvuln-no-bypass.invalid")
	out = runnerEnv(out, "npm_config_noproxy", "fastvuln-no-bypass.invalid")
	// A manager's Git subprocess does not have to honor HTTP proxy
	// settings. No Git protocol is part of a registry-only preview.
	out = runnerEnv(out, "GIT_ALLOW_PROTOCOL", "none")
	r.env = out
	return r, nil
}

func (r *runnerRegistry) allows(archive string) bool {
	u, err := url.Parse(archive)
	return err == nil && u.User == nil && r.origins[runnerOrigin(u.Scheme, u.Host)]
}

func (r *runnerRegistry) close() { _ = r.proxy.Close() }

func (r *runnerRegistry) check(err error) error {
	if refusals := r.proxy.Refusals(); len(refusals) != 0 {
		return runnerRefusal(strings.TrimPrefix(refusals[0].Reason, "fastvuln: "))
	}
	return err
}

// runnerLocalPath accepts only descendants, including through symlinks.
func runnerLocalPath(root, candidate string) (string, error) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(base, target)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return "", runnerRefusal("the selected executable or package escapes its checked directory")
	}
	return target, nil
}
