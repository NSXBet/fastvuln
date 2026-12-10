package main

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// publish --zstd runs a Zstandard command line: what it writes must be one
// frame the consumers' decoder reads back to the input, and a command that
// fails must fail the publish with what it said.
func TestExternalZstd(t *testing.T) {
	data := bytes.Repeat([]byte("GHSA-xxxx-yyyy-zzzz lodash 4.17.21\n"), 2000)
	cases := []struct {
		name    string
		command string
		needs   string // binary the case needs on PATH
		wantErr string
	}{
		{name: "the reference encoder", command: "zstd -19", needs: "zstd"},
		{name: "a long window the decoder accepts", command: "zstd -19 --long=25", needs: "zstd"},
		{name: "a level that does not exist", command: "zstd --no-such-flag", needs: "zstd", wantErr: "zstd --no-such-flag"},
		{name: "a command that is not there", command: "fastvuln-no-such-encoder -19", wantErr: "fastvuln-no-such-encoder"},
		{name: "no command at all", command: " \t ", wantErr: "names no command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needs != "" {
				if _, err := exec.LookPath(tc.needs); err != nil {
					t.Skipf("no %s on PATH", tc.needs)
				}
			}
			compress, err := externalZstd(tc.command)
			var out []byte
			if err == nil {
				out, err = compress(context.Background(), data)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(out) >= len(data)/10 {
				t.Fatalf("%d bytes for %d of input: not compressed", len(out), len(data))
			}
			zr, err := zstd.NewReader(bytes.NewReader(out))
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			back, err := io.ReadAll(zr)
			if err != nil || !bytes.Equal(back, data) {
				t.Fatalf("decoded %d bytes, want %d: %v", len(back), len(data), err)
			}
		})
	}
}
