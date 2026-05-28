// Command fastvuln is the ops CLI: build, inspect, query, serve.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"strings"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/config"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/reloader"
	"github.com/NSXBet/fastvuln/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "build":
		err = runBuild(args)
	case "inspect":
		err = runInspect(args)
	case "query":
		err = runQuery(args)
	case "serve":
		err = runServe(args)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fastvuln:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`fastvuln <command> [flags]

Commands:
  build    --source-dir DIR --out FILE         build a snapshot from static fixtures
  inspect  FILE                                 dump snapshot metadata as JSON
  query    --snapshot FILE --shard S --key K   probe a snapshot
  serve    --config FILE --addr ADDR           run Manager + HTTP API (with hot reload)`)
}

func runBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	dir := fs.String("source-dir", "testdata/osv-fixtures", "static source directory (ignored when --http is set)")
	out := fs.String("out", "snapshot.bin", "output snapshot path (ignored when an S3 destination is set)")
	fpr := fs.Float64("fpr", 0.001, "false positive rate")
	useHTTP := fs.Bool("http", false, "fetch from OSV HTTP source instead of --source-dir")
	ecosystemsCSV := fs.String("ecosystems", "npm,Hex,crates.io", "comma-separated ecosystems for --http")
	baseURL := fs.String("osv-data-url", "", "override OSV HTTP base URL (default: public GCS bucket)")
	s3Endpoint := fs.String("s3-endpoint", "", "S3 endpoint (e.g. minio:9000); enables S3 destination")
	s3Bucket := fs.String("s3-bucket", "", "S3 bucket")
	s3Key := fs.String("s3-key", "snapshot.bin", "S3 object key for the snapshot")
	s3AccessKey := fs.String("s3-access-key", "", "S3 access key")
	s3SecretKey := fs.String("s3-secret-key", "", "S3 secret key")
	s3UseSSL := fs.Bool("s3-ssl", false, "use HTTPS for S3 endpoint")
	_ = fs.Parse(args)

	var src fastvuln.Source
	if *useHTTP {
		shards := splitCSV(*ecosystemsCSV)
		src = &fastvuln.OSVHTTPSource{
			BaseURL:    *baseURL,
			Ecosystems: shards,
			MaxRetries: 3,
		}
	} else {
		src = &fastvuln.StaticSource{Root: *dir}
	}

	t0 := time.Now()
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{FalsePositiveRate: *fpr}, src)
	if err != nil {
		return err
	}
	elapsed := time.Since(t0)

	if *s3Endpoint != "" {
		if *s3Bucket == "" {
			return errors.New("build: --s3-bucket required when --s3-endpoint is set")
		}
		st, err := store.NewS3(store.S3Config{
			Endpoint:  *s3Endpoint,
			Bucket:    *s3Bucket,
			Key:       *s3Key,
			AccessKey: *s3AccessKey,
			SecretKey: *s3SecretKey,
			UseSSL:    *s3UseSSL,
		})
		if err != nil {
			return err
		}
		if err := st.Save(context.Background(), f); err != nil {
			return err
		}
		fmt.Printf("uploaded s3://%s/%s: shards=%v total_bytes=%d build_elapsed=%s\n",
			*s3Bucket, *s3Key, f.Shards(), f.Stats().TotalBytes, elapsed)
		return nil
	}

	w, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := f.WriteTo(w); err != nil {
		return err
	}
	fmt.Printf("wrote %s: shards=%v total_bytes=%d build_elapsed=%s\n",
		*out, f.Shards(), f.Stats().TotalBytes, elapsed)
	return nil
}

func splitCSV(s string) []string {
	parts := []string{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func runInspect(args []string) error {
	if len(args) != 1 {
		return errors.New("inspect: pass a single snapshot path")
	}
	r, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := filter.ReadFrom(r)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(f.Stats())
}

func runQuery(args []string) error {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	snap := fs.String("snapshot", "", "snapshot file")
	shard := fs.String("shard", "", "shard name")
	key := fs.String("key", "", "key to probe")
	_ = fs.Parse(args)
	if *snap == "" || *shard == "" || *key == "" {
		return errors.New("query: --snapshot, --shard, --key required")
	}
	r, err := os.Open(*snap)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := filter.ReadFrom(r)
	if err != nil {
		return err
	}
	got, err := f.MayContain(*shard, *key)
	if err != nil {
		return err
	}
	fmt.Printf("%v\n", got)
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "YAML config path")
	addr := fs.String("addr", ":8080", "HTTP listen address")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		return errors.New("serve: --config is required")
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	file, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	mcfg, err := file.ToManagerConfig()
	if err != nil {
		return err
	}
	mcfg.Logger = logger
	mgr, err := manager.New(context.Background(), mcfg)
	if err != nil {
		return err
	}
	defer mgr.Close()

	rl := reloader.New(mgr, *cfgPath, logger)
	if err := rl.Start(context.Background()); err != nil {
		return err
	}
	defer rl.Close()

	mux := http.NewServeMux()
	// Liveness: process is up. A sentinel filter is still a healthy process —
	// do NOT restart on degradation.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if mgr.Filter() == nil {
			http.Error(w, "no filter loaded", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Readiness: only serve traffic when a real snapshot is loaded. A
	// fail-closed sentinel returns 503 so K8s pulls the pod out of the
	// Service — otherwise every replica in sentinel would amplify load on
	// the slow path (cascade DoS on the upstream).
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		f := mgr.Filter()
		if f == nil {
			http.Error(w, "no filter loaded", http.StatusServiceUnavailable)
			return
		}
		if f.IsSentinel() {
			http.Error(w, "sentinel filter (degraded)", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Admin: force a refresh. Auth is the operator's responsibility — bind
	// to a non-routable interface, front with a sidecar, or check a header
	// here in a fork. Only POST is accepted.
	mux.HandleFunc("/admin/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if err := mgr.Refresh(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": mgr.Revision()})
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		f := mgr.Filter()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision":           mgr.Revision(),
			"reload_successes":   rl.Successes(),
			"reload_failures":    rl.Failures(),
			"stats":              f.Stats(),
			"shards":             f.Shards(),
		})
	})
	mux.HandleFunc("/query", func(w http.ResponseWriter, r *http.Request) {
		shard := r.URL.Query().Get("shard")
		key := r.URL.Query().Get("key")
		if shard == "" || key == "" {
			http.Error(w, "shard and key required", http.StatusBadRequest)
			return
		}
		got, err := mgr.Filter().MayContain(shard, key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"may_contain": got})
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("serve", "addr", *addr)
		errCh <- srv.ListenAndServe()
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case s := <-sig:
		logger.Info("shutting down", "signal", s.String())
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutCtx)
}
