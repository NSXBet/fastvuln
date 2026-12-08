// Package backendtest is the conformance suite every bundlestore.Backend must
// pass: the conditional-read and conditional-write semantics the store relies
// on, and the publish → refresh → verified cycle an engine sees through it.
package backendtest

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/bundlestore"
	"github.com/NSXBet/fastvuln/internal/fst"
)

// T0 is the base cursor of the bundles the suite publishes.
var T0 = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

// Bundle builds a one-shard npm bundle whose only advisory covers pkg@[1,2).
func Bundle(t testing.TB, pkg string, cursor time.Time) []byte {
	t.Helper()
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: pkg, Intro: "1.0.0", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: "ADV-" + pkg},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{Shards: []string{"npm"}, BuiltAt: cursor}
	m.SetCursor("npm", cursor)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Run runs the suite. newBackend must return an empty stream each call.
func Run(t *testing.T, newBackend func(t *testing.T) bundlestore.Backend) {
	clock := func(st *bundlestore.Store, at time.Time) { st.Now = func() time.Time { return at } }
	newStore := func(t *testing.T) *bundlestore.Store {
		st := &bundlestore.Store{Backend: newBackend(t)}
		clock(st, T0.Add(time.Hour))
		return st
	}

	t.Run("empty stream", func(t *testing.T) {
		st := newStore(t)
		if _, _, err := st.Current(context.Background()); !errors.Is(err, bundlestore.ErrNoPointer) {
			t.Fatalf("err = %v, want ErrNoPointer", err)
		}
		if _, _, err := st.Backend.GetPointer(context.Background(), "some-version"); !errors.Is(err, bundlestore.ErrNoPointer) {
			t.Fatalf("conditional read of an empty stream: err = %v, want ErrNoPointer", err)
		}
	})

	t.Run("publish then download", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		b := Bundle(t, "lodash", T0)
		p, err := st.Publish(ctx, b, bundlestore.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if p.Key == "" || !p.Cursors["npm"].Equal(T0) || p.Size != int64(len(b)) {
			t.Fatalf("pointer = %+v", p)
		}
		got, body, err := st.Download(ctx)
		if err != nil || got.Sha256 != p.Sha256 || !got.VerifiedAt.Equal(p.VerifiedAt) || !bytes.Equal(body, b) {
			t.Fatalf("Download = %+v, %d bytes, %v", got, len(body), err)
		}
		// Identical bytes again: the content-addressed write must be accepted.
		if _, err := st.Publish(ctx, b, bundlestore.PublishOptions{}); err != nil {
			t.Fatalf("idempotent republish: %v", err)
		}
	})

	t.Run("conditional read", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0), bundlestore.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		_, version, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.Backend.GetPointer(ctx, version); !errors.Is(err, bundlestore.ErrNotModified) {
			t.Fatalf("read with the current version: err = %v, want ErrNotModified", err)
		}
		if _, _, err := st.Backend.GetPointer(ctx, "stale-version"); err != nil {
			t.Fatalf("read with another version: %v", err)
		}
	})

	t.Run("conditional write", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0), bundlestore.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		cur, version, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutPointer(ctx, cur, ""); !errors.Is(err, bundlestore.ErrConcurrentPublish) {
			t.Fatalf("create over an existing pointer: err = %v, want ErrConcurrentPublish", err)
		}
		clock(st, T0.Add(2*time.Hour))
		if _, err := st.Verified(ctx, cur.Sha256); err != nil {
			t.Fatal(err)
		}
		if err := st.PutPointer(ctx, cur, version); !errors.Is(err, bundlestore.ErrConcurrentPublish) {
			t.Fatalf("write on a stale version: err = %v, want ErrConcurrentPublish", err)
		}
	})

	t.Run("regression refused", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0.Add(time.Minute)), bundlestore.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Publish(ctx, Bundle(t, "b", T0), bundlestore.PublishOptions{}); !errors.Is(err, bundlestore.ErrRegression) {
			t.Fatalf("older cursor: err = %v, want ErrRegression", err)
		}
		if _, err := st.Publish(ctx, Bundle(t, "b", T0), bundlestore.PublishOptions{Force: true}); err != nil {
			t.Fatalf("forced rollback: %v", err)
		}
	})

	t.Run("verified moves only verified_at", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		p, err := st.Publish(ctx, Bundle(t, "a", T0), bundlestore.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		clock(st, T0.Add(5*time.Hour))
		v, err := st.Verified(ctx, p.Sha256)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.Sha256 != p.Sha256 || got.Key != p.Key || !got.PublishedAt.Equal(p.PublishedAt) || !got.VerifiedAt.Equal(T0.Add(5*time.Hour)) || !v.VerifiedAt.Equal(got.VerifiedAt) {
			t.Fatalf("after Verified: %+v", got)
		}
		if _, err := st.Verified(ctx, "some-other-sha"); !errors.Is(err, bundlestore.ErrConcurrentPublish) {
			t.Fatalf("stale run vouching: err = %v, want ErrConcurrentPublish", err)
		}
	})

	t.Run("verified renews at most every VerifyEvery", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		st.VerifyEvery = time.Hour
		p, err := st.Publish(ctx, Bundle(t, "a", T0), bundlestore.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, v0, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		clock(st, p.VerifiedAt.Add(30*time.Minute))
		got, err := st.Verified(ctx, p.Sha256)
		if err != nil {
			t.Fatal(err)
		}
		_, v1, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if v1 != v0 || !got.VerifiedAt.Equal(p.VerifiedAt) {
			t.Fatalf("renewed within VerifyEvery: version %s -> %s, verified_at %v", v0, v1, got.VerifiedAt)
		}
		// A run that started from another bundle is still refused.
		if _, err := st.Verified(ctx, "some-other-sha"); !errors.Is(err, bundlestore.ErrConcurrentPublish) {
			t.Fatalf("stale run vouching: err = %v", err)
		}
		clock(st, p.VerifiedAt.Add(61*time.Minute))
		got, err = st.Verified(ctx, p.Sha256)
		if err != nil {
			t.Fatal(err)
		}
		if !got.VerifiedAt.Equal(p.VerifiedAt.Add(61 * time.Minute)) {
			t.Fatalf("not renewed after VerifyEvery: %v", got.VerifiedAt)
		}
	})

	t.Run("engine refresh", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		p1, err := st.Publish(ctx, Bundle(t, "first", T0), bundlestore.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		e, err := fst.Open(ctx, fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, &bundlestore.Source{Store: st})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if e.Check("npm", "first", "1.5.0") != fst.VerdictVulnerable {
			t.Fatal("first bundle not served")
		}
		info, _ := e.Snapshot()
		if !info.VerifiedAt.Equal(p1.VerifiedAt) {
			t.Fatalf("VerifiedAt = %v, want %v", info.VerifiedAt, p1.VerifiedAt)
		}
		if err := e.Refresh(ctx); err != nil {
			t.Fatalf("unchanged refresh: %v", err)
		}

		// A no-op publisher run: same bundle, fresher verified_at.
		clock(st, T0.Add(3*time.Hour))
		if _, err := st.Verified(ctx, p1.Sha256); err != nil {
			t.Fatal(err)
		}
		if err := e.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		after, _ := e.Snapshot()
		if !after.VerifiedAt.Equal(T0.Add(3*time.Hour)) || after.LoadedAt != info.LoadedAt {
			t.Fatalf("no-op run: VerifiedAt %v (want %v), LoadedAt %v → %v (want same)", after.VerifiedAt, T0.Add(3*time.Hour), info.LoadedAt, after.LoadedAt)
		}

		if _, err := st.Publish(ctx, Bundle(t, "second", T0.Add(time.Minute)), bundlestore.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := e.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if e.Check("npm", "second", "1.5.0") != fst.VerdictVulnerable || e.Check("npm", "first", "1.5.0") != fst.VerdictNotVulnerable {
			t.Fatal("second bundle not swapped in")
		}
	})
}
