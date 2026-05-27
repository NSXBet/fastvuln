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

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/config"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/reloader"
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
	dir := fs.String("source-dir", "testdata/osv-fixtures", "static source directory")
	out := fs.String("out", "snapshot.bin", "output snapshot path")
	fpr := fs.Float64("fpr", 0.001, "false positive rate")
	_ = fs.Parse(args)

	src := &fastvuln.StaticSource{Root: *dir}
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{FalsePositiveRate: *fpr}, src)
	if err != nil {
		return err
	}
	w, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := f.WriteTo(w); err != nil {
		return err
	}
	fmt.Printf("wrote %s: shards=%v total_bytes=%d\n", *out, f.Shards(), f.Stats().TotalBytes)
	return nil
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
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if mgr.Filter() == nil {
			http.Error(w, "no filter loaded", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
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
