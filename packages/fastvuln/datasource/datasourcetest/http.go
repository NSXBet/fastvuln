// Package datasourcetest provides a loopback-only transport for feed tests.
package datasourcetest

import (
	"fmt"
	"net"
	"net/http"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// GuardMessage is checked by the E2E harness even for expected failures.
const GuardMessage = "test network guard blocked a non-loopback request"

// LoopbackTransport rejects external hosts before a proxy or DNS can use them.
func LoopbackTransport(blocked func(error)) http.RoundTripper {
	transport := &http.Transport{}
	return transportFunc(func(req *http.Request) (*http.Response, error) {
		host := req.URL.Hostname()
		ip := net.ParseIP(host)
		if !ip.IsLoopback() {
			err := fmt.Errorf("%s: %s", GuardMessage, host)
			blocked(err)
			return nil, err
		}
		return transport.RoundTrip(req)
	})
}
