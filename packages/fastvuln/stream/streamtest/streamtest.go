// Package streamtest is the conformance suite every stream.Backend must
// pass: the conditional-read and conditional-write semantics the store relies
// on, and the publish → refresh → verified cycle an engine sees through it.
package streamtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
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

// Delta applies one new advisory, covering pkg@[1,2), to the npm shard of
// bundle as a delta tick does: the base files stay as they are and the delta
// layer (secondary.bin) and the manifest change.
func Delta(t testing.TB, bundle []byte, pkg string, cursor time.Time) []byte {
	t.Helper()
	return applyDelta(t, bundle, pkg, cursor, 1<<30)
}

// Compacted is Delta with a threshold the delta reaches: the base is rebuilt
// with the delta merged in, so every base file changes.
func Compacted(t testing.TB, bundle []byte, pkg string, cursor time.Time) []byte {
	t.Helper()
	return applyDelta(t, bundle, pkg, cursor, 1)
}

func applyDelta(t testing.TB, bundle []byte, pkg string, cursor time.Time, threshold int) []byte {
	t.Helper()
	m, results, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle))
	if err != nil {
		t.Fatal(err)
	}
	adv := "ADV-" + pkg
	for i, r := range results {
		if r.Shard != "npm" {
			continue
		}
		results[i], err = fst.ApplyDeltaToResult(r, []string{adv}, []fst.ExtractedRange{
			{Pkg: pkg, Intro: "1.0.0", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: adv},
		}, threshold)
		if err != nil {
			t.Fatal(err)
		}
	}
	m.SetCursor("npm", cursor)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, results); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Counting wraps a backend and counts the blobs that cross it: what a
// publish uploaded and what a consumer downloaded.
type Counting struct {
	stream.Backend

	mu       sync.Mutex
	puts     []string // sha256 of each blob stored
	gets     []string // sha256 of each blob opened
	getBytes int64    // bytes read from the blobs opened
}

// Reset forgets what was counted.
func (c *Counting) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.puts, c.gets, c.getBytes = nil, nil, 0
}

// Puts returns the sha256 of every blob stored since the last Reset.
func (c *Counting) Puts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.puts)
}

// Gets returns the sha256 of every blob opened since the last Reset, and the
// bytes read from them.
func (c *Counting) Gets() ([]string, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.gets), c.getBytes
}

// PutBlob implements stream.Backend.
func (c *Counting) PutBlob(ctx context.Context, sha string, b []byte) error {
	c.mu.Lock()
	c.puts = append(c.puts, sha)
	c.mu.Unlock()
	return c.Backend.PutBlob(ctx, sha, b)
}

// GetBlob implements stream.Backend.
func (c *Counting) GetBlob(ctx context.Context, sha string) (io.ReadCloser, error) {
	rc, err := c.Backend.GetBlob(ctx, sha)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.gets = append(c.gets, sha)
	c.mu.Unlock()
	return &countingBody{ReadCloser: rc, c: c}, nil
}

type countingBody struct {
	io.ReadCloser
	c *Counting
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.c.mu.Lock()
	b.c.getBytes += int64(n)
	b.c.mu.Unlock()
	return n, err
}

// changed returns the files of to that from does not have with the same
// content, by path.
func changed(from, to *stream.Pointer) map[string]stream.File {
	have := map[string]string{}
	for _, f := range from.Files {
		have[f.Path] = f.Sha256
	}
	out := map[string]stream.File{}
	for _, f := range to.Files {
		if have[f.Path] != f.Sha256 {
			out[f.Path] = f
		}
	}
	return out
}

// Run runs the suite. newBackend must return an empty stream each call.
func Run(t *testing.T, newBackend func(t *testing.T) stream.Backend) {
	clock := func(st *stream.Store, at time.Time) { st.Now = func() time.Time { return at } }
	newStore := func(t *testing.T) *stream.Store {
		st := &stream.Store{Backend: newBackend(t)}
		clock(st, T0.Add(time.Hour))
		return st
	}

	t.Run("empty stream", func(t *testing.T) {
		st := newStore(t)
		if _, _, err := st.Current(context.Background()); !errors.Is(err, stream.ErrNoPointer) {
			t.Fatalf("err = %v, want ErrNoPointer", err)
		}
		if _, _, err := st.Backend.GetPointer(context.Background(), "some-version"); !errors.Is(err, stream.ErrNoPointer) {
			t.Fatalf("conditional read of an empty stream: err = %v, want ErrNoPointer", err)
		}
	})

	t.Run("publish then download", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		b := Bundle(t, "lodash", T0)
		p, err := st.Publish(ctx, b, stream.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, files, err := fst.SplitBundle(b)
		if err != nil {
			t.Fatal(err)
		}
		var size int64
		for _, f := range files {
			size += int64(len(f.Data))
		}
		if p.Sha256 != files[0].Sha256 || !p.Cursors["npm"].Equal(T0) || p.Size != size || len(p.Files) != len(files) {
			t.Fatalf("pointer = %+v", p)
		}
		got, body, err := st.Download(ctx)
		if err != nil || got.Sha256 != p.Sha256 || !got.VerifiedAt.Equal(p.VerifiedAt) || !bytes.Equal(body, b) {
			t.Fatalf("Download = %+v, %d bytes, %v", got, len(body), err)
		}
		// Identical bytes again: the content-addressed write must be accepted.
		if _, err := st.Publish(ctx, b, stream.PublishOptions{}); err != nil {
			t.Fatalf("idempotent republish: %v", err)
		}
		blob := got.Files[0].Blob
		if err := st.Backend.PutBlob(ctx, blob.Sha256, []byte("never stored: the blob exists")); err != nil {
			t.Fatalf("storing a blob the stream has: %v", err)
		}
		if _, after, err := st.Download(ctx); err != nil || !bytes.Equal(after, b) {
			t.Fatalf("a blob was overwritten: %v", err)
		}
	})

	// Publish asks before it reuses a blob of the live pointer, so the answer
	// must be a real one: no for a blob never stored, yes once stored.
	t.Run("has blob", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		z := []byte("has blob " + t.Name())
		sum := sha256.Sum256(z)
		sha := hex.EncodeToString(sum[:])
		if ok, err := st.Backend.HasBlob(ctx, sha); err != nil || ok {
			t.Fatalf("before it is stored: %v %v, want false", ok, err)
		}
		if err := st.Backend.PutBlob(ctx, sha, z); err != nil {
			t.Fatal(err)
		}
		if ok, err := st.Backend.HasBlob(ctx, sha); err != nil || !ok {
			t.Fatalf("once stored: %v %v, want true", ok, err)
		}
	})

	// What makes a sync cheap: a file that did not change keeps its blob, so
	// a delta tick uploads, and a consumer that holds the previous bundle
	// downloads, the manifest and the delta layer only.
	t.Run("a delta moves only the files that changed", func(t *testing.T) {
		ctx := context.Background()
		c := &Counting{Backend: newBackend(t)}
		st := &stream.Store{Backend: c}
		clock(st, T0.Add(time.Hour))
		base := Bundle(t, "lodash", T0)
		p1, err := st.Publish(ctx, base, stream.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// Every file but the empty delta layer is stored.
		if puts := c.Puts(); len(puts) != len(p1.Files)-1 {
			t.Fatalf("first publish stored %d blobs for %d files", len(puts), len(p1.Files))
		}

		for _, tc := range []struct {
			name   string
			bundle []byte
			want   []string // the paths that change
		}{
			{"delta tick", Delta(t, base, "left-pad", T0.Add(time.Minute)), []string{"manifest.json", "npm/secondary.bin"}},
			{"the same bundle again", Delta(t, base, "left-pad", T0.Add(time.Minute)), nil},
			// The rebuilt base is new files, except the version dictionary:
			// both advisories cover [1.0.0, 2.0.0), so it is the same bytes
			// and the same blob.
			{"compaction", Compacted(t, base, "left-pad", T0.Add(2*time.Minute)), []string{
				"manifest.json", "npm/fst.bin", "npm/ranges.bin", "npm/advisories.dict", "npm/advisories.meta", "npm/secondary.bin",
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before, _, err := st.Current(ctx)
				if err != nil {
					t.Fatal(err)
				}
				c.Reset()
				p, err := st.Publish(ctx, tc.bundle, stream.PublishOptions{})
				if err != nil {
					t.Fatal(err)
				}
				diff := changed(before, p)
				var paths, blobs []string
				var stored int64
				for _, f := range p.Files { // in bundle order
					if _, ok := diff[f.Path]; !ok {
						continue
					}
					paths = append(paths, f.Path)
					if f.Blob != nil { // compaction empties the delta layer
						blobs = append(blobs, f.Blob.Sha256)
						stored += f.Blob.Size
					}
				}
				if !slices.Equal(paths, tc.want) {
					t.Fatalf("changed files %v, want %v", paths, tc.want)
				}
				if puts := c.Puts(); !slices.Equal(puts, blobs) {
					t.Fatalf("publish stored blobs %v, want only the changed files' %v", puts, blobs)
				}

				// A consumer holding the previous bundle asks for those files.
				r, err := st.Reader(p)
				if err != nil {
					t.Fatal(err)
				}
				_, files, err := fst.SplitBundle(tc.bundle)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range files {
					if _, ok := diff[f.Path]; !ok {
						continue
					}
					var got bytes.Buffer
					if err := r.File(ctx, f.Path, &got); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got.Bytes(), f.Data) {
						t.Fatalf("%s: read %d bytes, published %d", f.Path, got.Len(), len(f.Data))
					}
				}
				gets, n := c.Gets()
				if !slices.Equal(gets, blobs) || n != stored || r.Bytes() != stored {
					t.Fatalf("consumer opened %v (%d bytes, reader says %d), want %v (%d bytes)", gets, n, r.Bytes(), blobs, stored)
				}
				// And the whole bundle is still what was published.
				if _, body, err := st.Download(ctx); err != nil || !bytes.Equal(body, tc.bundle) {
					t.Fatalf("Download after %s: %d bytes, %v", tc.name, len(body), err)
				}
			})
		}
	})

	t.Run("conditional read", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0), stream.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		_, version, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.Backend.GetPointer(ctx, version); !errors.Is(err, stream.ErrNotModified) {
			t.Fatalf("read with the current version: err = %v, want ErrNotModified", err)
		}
		if _, _, err := st.Backend.GetPointer(ctx, "stale-version"); err != nil {
			t.Fatalf("read with another version: %v", err)
		}
	})

	t.Run("conditional write", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0), stream.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		cur, version, err := st.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutPointer(ctx, cur, ""); !errors.Is(err, stream.ErrConcurrentPublish) {
			t.Fatalf("create over an existing pointer: err = %v, want ErrConcurrentPublish", err)
		}
		clock(st, T0.Add(2*time.Hour))
		if _, err := st.Verified(ctx, cur.Sha256); err != nil {
			t.Fatal(err)
		}
		if err := st.PutPointer(ctx, cur, version); !errors.Is(err, stream.ErrConcurrentPublish) {
			t.Fatalf("write on a stale version: err = %v, want ErrConcurrentPublish", err)
		}
	})

	t.Run("regression refused", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		if _, err := st.Publish(ctx, Bundle(t, "a", T0.Add(time.Minute)), stream.PublishOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Publish(ctx, Bundle(t, "b", T0), stream.PublishOptions{}); !errors.Is(err, stream.ErrRegression) {
			t.Fatalf("older cursor: err = %v, want ErrRegression", err)
		}
		if _, err := st.Publish(ctx, Bundle(t, "b", T0), stream.PublishOptions{Force: true}); err != nil {
			t.Fatalf("forced rollback: %v", err)
		}
	})

	t.Run("verified moves only verified_at", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		p, err := st.Publish(ctx, Bundle(t, "a", T0), stream.PublishOptions{})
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
		if got.Sha256 != p.Sha256 || len(got.Files) != len(p.Files) || !got.PublishedAt.Equal(p.PublishedAt) || !got.VerifiedAt.Equal(T0.Add(5*time.Hour)) || !v.VerifiedAt.Equal(got.VerifiedAt) {
			t.Fatalf("after Verified: %+v", got)
		}
		if _, err := st.Verified(ctx, "some-other-sha"); !errors.Is(err, stream.ErrConcurrentPublish) {
			t.Fatalf("stale run vouching: err = %v, want ErrConcurrentPublish", err)
		}
	})

	t.Run("verified renews at most every VerifyEvery", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		st.VerifyEvery = time.Hour
		p, err := st.Publish(ctx, Bundle(t, "a", T0), stream.PublishOptions{})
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
		if _, err := st.Verified(ctx, "some-other-sha"); !errors.Is(err, stream.ErrConcurrentPublish) {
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
		p1, err := st.Publish(ctx, Bundle(t, "first", T0), stream.PublishOptions{})
		if err != nil {
			t.Fatal(err)
		}
		e, err := fst.Open(ctx, fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, &stream.Source{Store: st})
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

		if _, err := st.Publish(ctx, Bundle(t, "second", T0.Add(time.Minute)), stream.PublishOptions{}); err != nil {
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
