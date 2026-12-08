package ocistore

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/bundlestore"
	"github.com/NSXBet/fastvuln/internal/bundlestore/backendtest"
)

// The conformance suite against a real registry (registry:3 in CI): the
// status codes, digest headers and upload flow are the registry's, not the
// fake's. Runs only when FASTVULN_OCI_TEST_REGISTRY is set, e.g.
// http://127.0.0.1:5000; credentials, if the registry needs them, from
// FASTVULN_OCI_USERNAME / FASTVULN_OCI_PASSWORD.
func TestIntegrationRealRegistry(t *testing.T) {
	registry := os.Getenv("FASTVULN_OCI_TEST_REGISTRY")
	if registry == "" {
		t.Skip("FASTVULN_OCI_TEST_REGISTRY not set")
	}
	run := time.Now().Format("20060102t150405.000000000")
	n := 0
	backendtest.Run(t, func(t *testing.T) bundlestore.Backend {
		n++
		b, err := Parse(fmt.Sprintf("%s/it/%s/s%d:current", strings.TrimSuffix(registry, "/"), run, n))
		if err != nil {
			t.Fatal(err)
		}
		b.Username, b.Password = os.Getenv("FASTVULN_OCI_USERNAME"), os.Getenv("FASTVULN_OCI_PASSWORD")
		return b
	})
}
