package installproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

var errUpstreamIdle = errors.New("upstream idle timeout")

func (p *Proxy) idleFailure(request interceptedRequest, phase string) {
	reason := fmt.Sprintf("fastvuln: %s during %s from %s", errUpstreamIdle, phase, request.shown)
	// An opaque stream or metadata transfer has no pending package
	// decision. Its socket closes, but it cannot change the install verdict.
	if len(request.candidates) != 0 {
		p.recordRefusal(request, reason, true)
	}
	p.logf("%s", reason)
}

func idleRequest(r *http.Request) interceptedRequest {
	if request, ok := r.Context().Value(interceptedKey{}).(interceptedRequest); ok {
		return request
	}
	return interceptedRequest{shown: r.URL.Host}
}

// forwardRequest keeps a stalled upload from blocking the transport before
// its response-header timeout starts. Read progress refreshes the budget;
// WroteRequest stops it only once the outgoing body was sent or failed.
func (p *Proxy) forwardRequest(w http.ResponseWriter, r *http.Request) {
	upload := r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
	if !upload && r.Header.Get("Upgrade") == "" {
		p.forward.ServeHTTP(w, r)
		return
	}
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	flow := &clientFlow{controller: http.NewResponseController(w), cancel: cancel}
	defer flow.closeUpgrade()
	out := r.WithContext(context.WithValue(ctx, clientFlowKey{}, flow))
	if upload {
		request := idleRequest(r)
		watch := watchActivity(p.cfg.upstreamTimeout, func() {
			p.idleFailure(request, "request upload")
			flow.abort(false)
		})
		defer watch.stop()
		out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) { watch.stop() },
		}))
		out.Body = &uploadBody{ReadCloser: r.Body, watch: watch}
	}
	p.forward.ServeHTTP(w, out)
}

type clientFlowKey struct{}

type clientFlow struct {
	controller *http.ResponseController
	cancel     context.CancelCauseFunc
	upgrade    *upgradeBody
}

func (f *clientFlow) closeUpgrade() {
	// ReverseProxy may reject a 101 before it takes ownership of the
	// stream. Stop its timer before the downstream connection is reused.
	if f.upgrade != nil {
		_ = f.upgrade.Close()
	}
}

func (f *clientFlow) abort(upgraded bool) {
	f.cancel(errUpstreamIdle)
	// Canceling the outgoing request does not unblock a read from the
	// incoming socket. After an upgrade either direction may be blocked.
	now := time.Now()
	_ = f.controller.SetReadDeadline(now)
	if upgraded {
		_ = f.controller.SetWriteDeadline(now)
	}
}

type uploadBody struct {
	io.ReadCloser
	watch *activityWatch
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.watch.progress()
	}
	return n, err
}

type idleTransport struct{ p *Proxy }

func (t idleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(r.Context())
	request := idleRequest(r)
	var start time.Time
	if request.timing != nil {
		start = time.Now()
	}
	resp, err := t.p.transport.RoundTrip(r.WithContext(ctx))
	if request.timing != nil {
		request.timing.upstream += time.Since(start)
	}
	if err != nil {
		cancel(nil)
		if errors.Is(context.Cause(r.Context()), errUpstreamIdle) {
			return nil, errUpstreamIdle
		}
		return nil, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		stream, writable := resp.Body.(io.ReadWriteCloser)
		flow, wrapped := r.Context().Value(clientFlowKey{}).(*clientFlow)
		if !writable || !wrapped {
			cancel(nil)
			_ = resp.Body.Close()
			return nil, errors.New("unexpected upstream protocol switch")
		}
		// After the switch the stream is opaque. Either direction's
		// progress keeps it open, as with a blind CONNECT tunnel.
		watch := watchActivity(t.p.cfg.upstreamTimeout, func() {
			t.p.idleFailure(interceptedRequest{shown: request.shown}, "upgraded connection")
			flow.abort(true)
		})
		flow.upgrade = &upgradeBody{ReadWriteCloser: stream, watch: watch, cancel: cancel}
		resp.Body = flow.upgrade
		return resp, nil
	}
	resp.Body = &idleResponseBody{body: resp.Body, cancel: cancel, ctx: ctx,
		timeout: t.p.cfg.upstreamTimeout, onIdle: func() { t.p.idleFailure(request, "response body") }, timing: request.timing}
	return resp, nil
}

type idleResponseBody struct {
	body    io.ReadCloser
	cancel  context.CancelCauseFunc
	ctx     context.Context
	timeout time.Duration
	onIdle  func()
	timing  *requestTiming
}

func (b *idleResponseBody) Read(p []byte) (int, error) {
	// Cancel the HTTP request to unblock a read, including an HTTP/2
	// stream. Starting a timer per read gives each chunk a fresh budget.
	timer := time.AfterFunc(b.timeout, func() { b.cancel(errUpstreamIdle) })
	var start time.Time
	if b.timing != nil {
		start = time.Now()
	}
	n, err := b.body.Read(p)
	if b.timing != nil {
		b.timing.upstream += time.Since(start)
		b.timing.bytes += int64(n)
	}
	timer.Stop()
	if errors.Is(context.Cause(b.ctx), errUpstreamIdle) {
		b.onIdle()
		return n, errUpstreamIdle
	}
	return n, err
}

func (b *idleResponseBody) Close() error {
	err := b.body.Close()
	b.cancel(nil)
	return err
}

type upgradeBody struct {
	io.ReadWriteCloser
	watch     *activityWatch
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	closeErr  error
}

func (b *upgradeBody) Read(p []byte) (int, error) {
	n, err := b.ReadWriteCloser.Read(p)
	if n > 0 {
		b.watch.progress()
	}
	return n, err
}

func (b *upgradeBody) Write(p []byte) (int, error) {
	n, err := b.ReadWriteCloser.Write(p)
	if n > 0 {
		b.watch.progress()
	}
	return n, err
}

func (b *upgradeBody) Close() error {
	b.closeOnce.Do(func() {
		b.watch.stop()
		b.cancel(nil)
		b.closeErr = b.ReadWriteCloser.Close()
	})
	return b.closeErr
}

func (b *upgradeBody) CloseWrite() error {
	if half, ok := b.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return http.ErrNotSupported
}

// activityWatch has one timer per stream. It checks the latest deadline
// on wakeup instead of creating a timer for every chunk. stop waits for an
// in-flight timeout so it cannot put a deadline on a reused connection.
type activityWatch struct {
	mu      sync.Mutex
	timer   *time.Timer
	expires time.Time
	timeout time.Duration
	onIdle  func()
}

func watchActivity(timeout time.Duration, onIdle func()) *activityWatch {
	w := &activityWatch{timeout: timeout, expires: time.Now().Add(timeout), onIdle: onIdle}
	w.mu.Lock()
	w.timer = time.AfterFunc(timeout, w.check)
	w.mu.Unlock()
	return w
}

func (w *activityWatch) progress() {
	w.mu.Lock()
	w.expires = time.Now().Add(w.timeout)
	w.mu.Unlock()
}

func (w *activityWatch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

func (w *activityWatch) check() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer == nil {
		return
	}
	if left := time.Until(w.expires); left > 0 {
		w.timer.Reset(left)
		return
	}
	w.timer = nil
	w.onIdle()
}
