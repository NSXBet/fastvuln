//go:build fastvuln_e2e

package main

import (
	"net/http"
	"os"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource/datasourcetest"
)

func init() {
	transport := datasourcetest.LoopbackTransport(func(err error) { panic(err) })
	http.DefaultTransport = transport
	aikidoConfig = func() fastvuln.Aikido {
		return fastvuln.Aikido{
			BaseURL: os.Getenv("FASTVULN_TEST_AIKIDO_URL"),
			Client:  &http.Client{Transport: transport, Timeout: 20 * time.Second},
		}
	}
}
