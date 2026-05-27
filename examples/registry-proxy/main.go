// Command registry-proxy is a tiny HTTP server that demonstrates fastvuln as a
// pre-filter in front of a "real" vulnerability check. 90%+ of requests are
// expected to short-circuit on the bloom filter and never hit the slow path.
//
//	go run ./examples/registry-proxy
//	curl localhost:8088/check?ecosystem=npm&package=lodash
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/NSXBet/fastvuln"
)

func main() {
	src := &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		FalsePositiveRate: 0.001,
	}, src)
	if err != nil {
		slog.Error("build", "err", err)
		os.Exit(1)
	}

	var (
		fast atomic.Int64
		slow atomic.Int64
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		eco := r.URL.Query().Get("ecosystem")
		pkg := r.URL.Query().Get("package")
		got, err := f.MayContain(eco, pkg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !got {
			fast.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "fast", "vulnerable": false})
			return
		}
		// In a real proxy, here you'd call the upstream scanner.
		slow.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"path": "slow", "vulnerable": "unknown — call scanner"})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"fast": fast.Load(), "slow": slow.Load()})
	})

	fmt.Println("registry-proxy on :8088; /check?ecosystem=npm&package=lodash")
	if err := http.ListenAndServe(":8088", mux); err != nil {
		slog.Error("listen", "err", err)
		os.Exit(1)
	}
}
