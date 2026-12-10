//go:build fastvuln_e2e

package installproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

func init() {
	dial := defaultProxyDial
	defaultProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err == nil && strings.EqualFold(host, "localhost") {
			// The fixture listens on IPv4. Never send even localhost
			// through a resolver that could return another address.
			host, address = "127.0.0.1", net.JoinHostPort("127.0.0.1", port)
		}
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || ipErr != nil || !ip.Unmap().IsLoopback() {
			// A connection error is not enough: a package manager can
			// ignore failures from an auxiliary endpoint.
			const message = "test network guard blocked a non-loopback request"
			if path := os.Getenv("FASTVULN_E2E_NETWORK_VIOLATION"); path != "" {
				_ = os.WriteFile(path, []byte(message+"\n"), 0o600)
			}
			_, _ = fmt.Fprintln(os.Stderr, message)
			panic(message)
		}
		return dial(ctx, network, address)
	}
}
