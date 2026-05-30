// Command osv-proxy is a working example: a thin HTTP service that mirrors the
// public OSV.dev /v1/query API but uses fastvuln as a pre-filter to skip the
// upstream entirely for ~95% of "no known vulnerabilities" answers.
//
//   go run ./examples/osv-proxy --addr :8088 --shards npm,Hex,crates.io
//   open http://localhost:8088/docs
//
// Logs every request with the path taken (fast / slow / unsupported). Stats at
// /stats; Swagger UI at /docs.
package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/store"
)

//go:embed swagger.html openapi.yaml
var assets embed.FS

type counters struct {
	cacheHitClean   atomic.Int64
	cacheMiss       atomic.Int64
	upstreamErrors  atomic.Int64
	unsupportedShrd atomic.Int64
	totalRequests   atomic.Int64
}

type queryReq struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version,omitempty"`
}

type proxy struct {
	mgr      *fastvuln.Manager
	logger   *slog.Logger
	upstream string
	hc       *http.Client
	c        counters
	started  time.Time
	overlay  *fastvuln.Overlay
}

func main() {
	addr := flag.String("addr", ":8088", "HTTP listen address")
	shardsCSV := flag.String("shards", "npm,Hex,crates.io", "comma-separated ecosystems to load (real OSV data)")
	fpr := flag.Float64("fpr", 0.001, "false positive rate")
	upstream := flag.String("upstream", "https://api.osv.dev", "OSV /v1/query upstream base URL")
	dataURL := flag.String("osv-data-url", "", "override OSV data dump base URL (default: real GCS bucket)")
	snapPath := flag.String("snapshot", "tmp/osv-proxy.snap", "warm-start path")
	refresh := flag.Duration("refresh", 6*time.Hour, "background refresh interval")
	useStatic := flag.Bool("static", false, "use checked-in testdata fixtures (offline demo)")
	overlayPoll := flag.Duration("overlay-poll", 0, "if >0, enable the near-real-time overlay polling modified_id.csv at this cadence")
	s3Endpoint := flag.String("s3-endpoint", "", "S3 endpoint (e.g. minio:9000); when set, replaces --snapshot with S3 SnapshotStore")
	s3Bucket := flag.String("s3-bucket", "", "S3 bucket name")
	s3Key := flag.String("s3-key", "snapshot.bin", "S3 object key")
	s3AccessKey := flag.String("s3-access-key", "", "S3 access key")
	s3SecretKey := flag.String("s3-secret-key", "", "S3 secret key")
	s3UseSSL := flag.Bool("s3-ssl", false, "use HTTPS for S3 endpoint")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	shards := strings.Split(*shardsCSV, ",")
	for i := range shards {
		shards[i] = strings.TrimSpace(shards[i])
	}

	var src fastvuln.Source
	if *useStatic {
		src = &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
		logger.Info("using static fixtures", "root", "testdata/osv-fixtures")
	} else {
		base := *dataURL
		label := "https://storage.googleapis.com/osv-vulnerabilities"
		if base != "" {
			label = base
		}
		src = &fastvuln.OSVHTTPSource{
			BaseURL:    base,
			Ecosystems: shards,
			MaxRetries: 3,
		}
		logger.Info("using OSV HTTP source", "base", label, "shards", shards)
	}

	cfg := fastvuln.Config{
		Sources: []fastvuln.Source{src},
		Build: fastvuln.BuildConfig{
			Shards:            shards,
			FalsePositiveRate: *fpr,
		},
		RefreshInterval: *refresh,
		SnapshotPath:    *snapPath,
		Logger:          logger,
	}

	if *s3Endpoint != "" {
		if *s3Bucket == "" {
			logger.Error("--s3-endpoint set but --s3-bucket missing")
			os.Exit(2)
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
			logger.Error("s3 store init failed", "err", err)
			os.Exit(1)
		}
		cfg.SnapshotStore = st
		cfg.SnapshotPath = ""
		logger.Info("using S3 snapshot store",
			"endpoint", *s3Endpoint, "bucket", *s3Bucket, "key", *s3Key)
	}

	// Optional near-real-time overlay (IDEA.md §4.6). Only meaningful with the
	// real OSV HTTP source — the static source has no Delta endpoint.
	var ovr *fastvuln.Overlay
	if *overlayPoll > 0 && !*useStatic {
		hs, _ := src.(*fastvuln.OSVHTTPSource)
		ovr = fastvuln.NewOverlay(hs, fastvuln.OverlayConfig{
			Shards:              shards,
			DefaultPollInterval: *overlayPoll,
			Logger:              logger,
		})
		cfg.Overlay = ovr
		logger.Info("overlay enabled", "poll_interval", *overlayPoll)
	}

	logger.Info("building initial snapshot — this may take ~30s on first run", "shards", shards)
	t0 := time.Now()
	mgr, err := fastvuln.New(context.Background(), cfg)
	if err != nil {
		logger.Error("build failed", "err", err)
		os.Exit(1)
	}
	defer mgr.Close()
	if ovr != nil {
		ovr.Start(context.Background())
		defer ovr.Close()
	}
	logger.Info("snapshot ready",
		"elapsed", time.Since(t0),
		"shards", mgr.Filter().Shards(),
		"total_bytes", mgr.Filter().Stats().TotalBytes,
	)

	p := &proxy{
		mgr:      mgr,
		logger:   logger,
		upstream: strings.TrimRight(*upstream, "/"),
		hc:       &http.Client{Timeout: 10 * time.Second},
		started:  time.Now(),
		overlay:  ovr,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/query", p.handleQuery)
	mux.HandleFunc("/stats", p.handleStats)
	mux.HandleFunc("/healthz", p.handleHealth)
	mux.HandleFunc("/openapi.yaml", p.serveAsset("openapi.yaml", "text/yaml"))
	mux.HandleFunc("/docs", p.serveAsset("swagger.html", "text/html"))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/docs", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		logger.Info("listening", "addr", *addr, "docs", "http://localhost"+*addr+"/docs")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen failed", "err", err)
			os.Exit(1)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func (p *proxy) handleQuery(w http.ResponseWriter, r *http.Request) {
	p.c.totalRequests.Add(1)
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req queryReq
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Package.Name == "" || req.Package.Ecosystem == "" {
		http.Error(w, "package.name and package.ecosystem required", http.StatusBadRequest)
		return
	}

	start := time.Now()
	f := p.mgr.Filter()
	got, err := f.MayContain(req.Package.Ecosystem, req.Package.Name)

	switch {
	case errors.Is(err, filter.ErrShardNotLoaded):
		p.c.unsupportedShrd.Add(1)
		w.Header().Set("X-Fastvuln-Path", "unsupported")
		p.logger.Info("query",
			"path", "unsupported",
			"ecosystem", req.Package.Ecosystem,
			"package", req.Package.Name,
			"elapsed", time.Since(start),
		)
		http.Error(w, "ecosystem not loaded in this proxy: "+req.Package.Ecosystem, http.StatusNotFound)
		return

	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return

	case !got:
		// CACHE HIT (negative): bloom says "definitely not in the loaded set".
		p.c.cacheHitClean.Add(1)
		w.Header().Set("X-Fastvuln-Path", "fast")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[]}` + "\n"))
		p.logger.Info("query",
			"path", "fast",
			"ecosystem", req.Package.Ecosystem,
			"package", req.Package.Name,
			"elapsed", time.Since(start),
		)
		return
	}

	// CACHE MISS: bloom says "maybe". Proxy to upstream OSV.
	p.c.cacheMiss.Add(1)
	upstreamStart := time.Now()
	upResp, upBody, upErr := p.callUpstream(r.Context(), body) //nolint:bodyclose // callUpstream reads and closes resp.Body internally
	if upErr != nil {
		p.c.upstreamErrors.Add(1)
		p.logger.Warn("upstream error",
			"err", upErr,
			"ecosystem", req.Package.Ecosystem,
			"package", req.Package.Name,
		)
		http.Error(w, "upstream: "+upErr.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("X-Fastvuln-Path", "slow")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(upBody)
	p.logger.Info("query",
		"path", "slow",
		"ecosystem", req.Package.Ecosystem,
		"package", req.Package.Name,
		"upstream_status", upResp.StatusCode,
		"upstream_elapsed", time.Since(upstreamStart),
		"elapsed", time.Since(start),
	)
}

func (p *proxy) callUpstream(ctx context.Context, body []byte) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.upstream+"/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, err
	}
	return resp, out, nil
}

func (p *proxy) handleStats(w http.ResponseWriter, _ *http.Request) {
	f := p.mgr.Filter()
	out := map[string]any{
		"revision":           p.mgr.Revision(),
		"uptime_seconds":     int(time.Since(p.started).Seconds()),
		"total_requests":     p.c.totalRequests.Load(),
		"cache_hit_clean":    p.c.cacheHitClean.Load(),
		"cache_miss":         p.c.cacheMiss.Load(),
		"upstream_errors":    p.c.upstreamErrors.Load(),
		"unsupported_shard":  p.c.unsupportedShrd.Load(),
		"shards":             f.Shards(),
		"snapshot":           f.Stats(),
	}
	total := p.c.totalRequests.Load()
	if total > 0 {
		out["cache_hit_ratio"] = float64(p.c.cacheHitClean.Load()) / float64(total)
	}
	if p.overlay != nil {
		out["overlay"] = p.overlay.Stats()
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func (p *proxy) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if p.mgr.Filter() == nil {
		http.Error(w, "no filter", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

func (p *proxy) serveAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		b, err := assets.ReadFile(name)
		if err != nil {
			http.NotFound(w, nil)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(b)
	}
}

// Sanity check at build time: make sure key types still exist.
var _ = fmt.Sprint
