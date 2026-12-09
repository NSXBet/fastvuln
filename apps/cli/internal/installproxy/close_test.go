package installproxy

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowDecider is a Decider held open by a test: it says when a decision
// has started and answers when released, whatever its context says (the
// way a database read does not stop half way).
type slowDecider struct {
	entered  chan struct{}
	release  chan struct{}
	reason   string
	canceled atomic.Bool
	calls    atomic.Int32
}

func newSlowDecider(reason string) *slowDecider {
	return &slowDecider{entered: make(chan struct{}, 16), release: make(chan struct{}), reason: reason}
}

func (d *slowDecider) decide(ctx context.Context, _ []Artifact) (string, error) {
	d.calls.Add(1)
	d.entered <- struct{}{}
	<-d.release
	d.canceled.Store(ctx.Err() != nil)
	return d.reason, nil
}

// Close waits for a decision in flight, and its refusal is in the list
// when Close returns: the caller reads the list, then closes the database
// the decision was reading.
func TestCloseWaitsForADecisionInFlight(t *testing.T) {
	reg := newRegistry(t, true)
	d := newSlowDecider(blocked)
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)
	status := make(chan int, 1)
	go func() {
		resp, err := c.Get(reg.URL + "/npm/evil/-/evil-1.0.0.tgz")
		if err != nil {
			status <- 0
			return
		}
		_ = resp.Body.Close()
		status <- resp.StatusCode
	}()
	<-d.entered

	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while a decision was still running", err)
	case <-time.After(150 * time.Millisecond):
	}
	if len(p.Refusals()) != 0 {
		t.Fatalf("a refusal before the decision: %+v", p.Refusals())
	}
	close(d.release)
	if err := <-closed; err != nil {
		t.Fatalf("Close: %v", err)
	}
	// No waiting here: the refusal has to be there the moment Close returns.
	if got := p.Refusals(); len(got) != 1 || got[0].Reason != blocked {
		t.Fatalf("refusals when Close returned: %+v", got)
	}
	if !d.canceled.Load() {
		t.Error("the context of the decision in flight was not cancelled")
	}
	if code := <-status; code != http.StatusForbidden && code != 0 {
		t.Errorf("the client got status %d", code)
	}
	if len(reg.paths()) != 0 {
		t.Errorf("the registry was asked for %v", reg.paths())
	}
	// Closing again is the same answer, at once.
	if err := p.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// The wait has a bound. Past it Close says so, and a decision that ends
// later lets nothing through: its request is not forwarded.
func TestCloseGivesUpAfterItsBound(t *testing.T) {
	reg := newRegistry(t, true)
	d := newSlowDecider("") // it would allow the download
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg), CloseWait: 100 * time.Millisecond})
	c := client(t, p)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := c.Get(reg.URL + "/npm/clean/-/clean-1.0.0.tgz"); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-d.entered
	begun := time.Now()
	err := p.Close()
	if err == nil || !strings.Contains(err.Error(), "1 decision(s) still running") {
		t.Fatalf("Close = %v; want an error naming the decision still running", err)
	}
	if took := time.Since(begun); took < 100*time.Millisecond || took > 3*time.Second {
		t.Errorf("Close took %s; the bound is 100ms", took)
	}
	close(d.release)
	<-done
	waitFor(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.deciding == 0
	})
	time.Sleep(50 * time.Millisecond)
	if len(reg.paths()) != 0 {
		t.Errorf("a download allowed after the proxy closed was forwarded: %v", reg.paths())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// After Close nothing is decided and nothing is recorded.
func TestNothingIsDecidedAfterClose(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for _, class := range []Class{IsArtifact, Ambiguous} {
		if reason, ok := p.judge(context.Background(), class, []Artifact{npm("evil", "1.0.0")}, "https://registry/evil", nil); ok || reason != "" {
			t.Errorf("judge after Close = %q, %v", reason, ok)
		}
	}
	if d.count() != 0 || len(p.Refusals()) != 0 {
		t.Errorf("%d decisions and %d refusals after Close", d.count(), len(p.Refusals()))
	}
}

// Many downloads being refused while the command ends: whatever Close cut
// short, the list it leaves is final, and every decision that was made is
// in it. Run with -race.
func TestCloseDuringManyDecisions(t *testing.T) {
	reg := newRegistry(t, true)
	var decided atomic.Int32
	p := start(t, Config{
		Hosts: []Host{reg.host(t)},
		Roots: roots(reg),
		Decide: func(context.Context, []Artifact) (string, error) {
			time.Sleep(time.Millisecond)
			decided.Add(1)
			return blocked, nil
		},
	})
	var wg sync.WaitGroup
	for range 8 {
		c := client(t, p)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				resp, err := c.Get(reg.URL + "/npm/evil/-/evil-1.0.0.tgz")
				if err != nil {
					return // the proxy closed
				}
				_ = resp.Body.Close()
			}
		}()
	}
	waitFor(t, func() bool { return decided.Load() >= 20 })
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	final, made := len(p.Refusals()), int(decided.Load())
	if final != made {
		t.Errorf("%d refusals for %d decisions when Close returned", final, made)
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	if len(p.Refusals()) != final || int(decided.Load()) != made {
		t.Errorf("after Close: %d refusals (were %d), %d decisions (were %d)", len(p.Refusals()), final, decided.Load(), made)
	}
}
