package localdb

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLockExcludesAndReleases(t *testing.T) {
	d := &DB{Dir: t.TempDir()}
	a := &DB{Dir: d.Dir} // another handle, as another process would have
	unlock, err := d.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := a.Lock(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second lock while held: %v, want deadline exceeded", err)
	}
	unlock()
	unlock2, err := a.Lock(context.Background())
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	unlock2()
}
