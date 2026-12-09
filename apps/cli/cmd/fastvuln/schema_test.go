package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

// checkOutputSchema fails t unless b is valid against
// docs/schema/check-output.v1.json, the published contract of check --json
// and scan --json.
func checkOutputSchema(t testing.TB, b []byte) {
	t.Helper()
	schemaOnce.Do(func() { schema, schemaErr = loadSchema("check-output.v1.json") })
	validateOutputSchema(t, schema, schemaErr, b)
}

func validateOutputSchema(t testing.TB, schema *jsonschema.Schema, loadErr error, b []byte) {
	t.Helper()
	if loadErr != nil {
		t.Fatalf("schema: %v", loadErr)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("output does not match its schema: %v\n%s", err, b)
	}
}

// loadSchema compiles docs/schema/<name> from the repository root, the
// nearest directory with go.work.
func loadSchema(name string) (*jsonschema.Schema, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, os.ErrNotExist
		}
		dir = parent
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	return c.Compile(filepath.Join(dir, "docs", "schema", name))
}
