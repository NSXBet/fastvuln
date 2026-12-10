package fastvuln

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"syscall"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// SyncErrorCode classifies a sync error without exposing its text.
func SyncErrorCode(err error) events.ErrorCode {
	var (
		dns    *net.DNSError
		status *oci.StatusError
		feed   *datasource.HTTPStatusError
		netErr net.Error
		opErr  *net.OpError
		pathEr *fs.PathError
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, localdb.ErrBusy):
		return events.ErrLock
	case errors.Is(err, context.Canceled):
		return events.ErrCanceled
	case errors.Is(err, ErrSyncBackoff):
		return events.ErrBackoff
	case errors.Is(err, ErrRollback), errors.Is(err, stream.ErrRegression):
		return events.ErrRollback
	case errors.Is(err, stream.ErrIntegrity), errors.Is(err, osvfetch.ErrCRCMismatch):
		return events.ErrChecksum
	case errors.As(err, &dns):
		return events.ErrDNS
	case errors.As(err, &status):
		return httpErrorCode(status.Code)
	case errors.As(err, &feed):
		return httpErrorCode(feed.Code)
	case errors.Is(err, oci.ErrUnauthorized):
		return events.ErrHTTP4xx
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return events.ErrTimeout
	case errors.As(err, &opErr), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return events.ErrNetwork
	case errors.As(err, &pathEr), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.ENOSPC):
		return events.ErrDisk
	}
	return events.ErrOther
}

func httpErrorCode(code int) events.ErrorCode {
	switch code / 100 {
	case 4:
		return events.ErrHTTP4xx
	case 5:
		return events.ErrHTTP5xx
	default:
		return events.ErrOther
	}
}

// finishSync records an observed failure or confirmation while the source's
// sync lock is still held. A skip or backoff made no new observation.
func (db *DB) finishSync(result *SyncResult, err error) {
	switch code := SyncErrorCode(err); code {
	case "":
		if result != nil && result.Outcome != SyncSkipped {
			_ = db.local.ClearSyncFailure()
		}
	case events.ErrBackoff:
	default:
		_ = db.local.WriteSyncFailure(localdb.SyncFailure{At: db.now().UTC(), Code: string(code)})
	}
}
