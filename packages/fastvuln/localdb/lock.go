package localdb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// lockFile serialises Syncs of one database across processes.
const lockFile = "sync.lock"

// lockPoll is how often a waiting Lock retries.
const lockPoll = 25 * time.Millisecond

// errLocked is tryLock's "another process holds it".
var errLocked = errors.New("locked")

// ErrBusy is Lock giving up: another sync held the lock until the context
// was done. The error also wraps the context's error.
var ErrBusy = errors.New("waiting for another sync")

// Lock takes the database's sync lock, waiting until ctx is done. Unlock
// with the returned function. The lock is advisory: readers never take it,
// an install stays atomic without it; it keeps two processes (a background
// sync and an install's) from downloading the same bundle twice, and lets
// the second reuse the first's result.
func (d *DB) Lock(ctx context.Context) (func(), error) {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("localdb: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(d.Dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("localdb: %w", err)
	}
	t := time.NewTicker(lockPoll)
	defer t.Stop()
	for {
		err := tryLock(f)
		if err == nil {
			return func() { _ = unlock(f); _ = f.Close() }, nil
		}
		if !errors.Is(err, errLocked) {
			_ = f.Close()
			return nil, fmt.Errorf("localdb: lock: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("localdb: %w: %w", ErrBusy, ctx.Err())
		case <-t.C:
		}
	}
}
