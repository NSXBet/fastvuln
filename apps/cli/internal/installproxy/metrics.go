package installproxy

import (
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// Limit details before starting upstream work. Other command phases share
// the same recorder, so never use its full budget on proxy requests.
const maxRequestDetails = 16

type requestTiming struct {
	start           time.Time
	verdict         events.Value
	judge, upstream time.Duration
	bytes           int64
	sample          bool
}

type requestMetrics struct {
	rec    *events.Recorder
	parent events.Ref

	mu                       sync.Mutex
	closed                   bool
	allowed, refused, missed int
}

func newRequestMetrics(rec *events.Recorder) *requestMetrics {
	if rec == nil {
		return nil
	}
	return &requestMetrics{rec: rec, parent: rec.StartIn(-1, events.SpanProxyRequests)}
}

// count reserves a detail slot for one of the first completed decisions,
// even if the upstream request may take much longer.
func (m *requestMetrics) count(verdict events.Value) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	switch verdict {
	case events.ValueAllowed:
		m.allowed++
	case events.ValueRefused:
		m.refused++
	case events.ValueNoAnswer:
		m.missed++
	}
	return m.parent >= 0 && m.allowed+m.refused+m.missed <= maxRequestDetails
}

func (m *requestMetrics) record(t *requestTiming) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.rec.RecordIn(m.parent, events.SpanProxyRequest, t.start, time.Since(t.start),
			events.Enum(events.AttrVerdict, t.verdict), events.Int64(events.AttrBytes, t.bytes),
			events.Int64(events.AttrJudgeUs, t.judge.Microseconds()),
			events.Int64(events.AttrUpstreamUs, t.upstream.Microseconds()))
	}
}

// finish freezes the snapshot. Close waits for decisions, not every upstream
// handler, so a request still forwarding at shutdown may have no detail.
func (m *requestMetrics) finish() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.rec.Set(m.parent, events.Int(events.AttrRequests, m.allowed+m.refused+m.missed),
		events.Int(events.AttrAllowed, m.allowed), events.Int(events.AttrRefused, m.refused),
		events.Int(events.AttrNoAnswer, m.missed))
	m.rec.End(m.parent)
}
