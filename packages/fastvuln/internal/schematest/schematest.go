// Package schematest checks JSON output against the published schemas in
// docs/schema, for tests.
package schematest

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	once     sync.Once
	compiled *jsonschema.Schema
	errLoad  error
)

// CheckOutput fails t unless b is valid against
// docs/schema/check-output.v1.json (the output of check --json and scan
// --json).
func CheckOutput(t testing.TB, b []byte) {
	t.Helper()
	once.Do(func() { compiled, errLoad = load("check-output.v1.json") })
	if errLoad != nil {
		t.Fatalf("schema: %v", errLoad)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := compiled.Validate(doc); err != nil {
		t.Fatalf("output does not match docs/schema/check-output.v1.json: %v\n%s", err, b)
	}
}

func load(name string) (*jsonschema.Schema, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	// The repository root is the nearest directory with go.work.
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
