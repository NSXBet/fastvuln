package events

import (
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"strings"
)

// Trace is a process's identity in W3C trace context terms: the trace it
// belongs to, its own span id, and the span that started it, if any.
type Trace struct {
	TraceID      string // 32 lowercase hex
	SpanID       string // 16 lowercase hex
	ParentSpanID string // empty for a root
	Flags        string // 2 hex, the parent's trace flags, else "01"
}

// NewTrace makes this process's identity: it adopts the trace of a valid
// traceparent (the TRACEPARENT a parent exported) and names that span its
// parent; otherwise it starts a trace. Ids come from math/rand: unique
// enough to join lines, not secrets, and no syscall.
func NewTrace(traceparent string) Trace {
	t := Trace{SpanID: randHex(8), Flags: "01"}
	if id, parent, flags, ok := ParseTraceparent(traceparent); ok {
		t.TraceID, t.ParentSpanID, t.Flags = id, parent, flags
		return t
	}
	t.TraceID = randHex(16)
	return t
}

// Traceparent is the header (and TRACEPARENT value) naming this process as
// the parent of what it starts.
func (t Trace) Traceparent() string {
	return "00-" + t.TraceID + "-" + t.SpanID + "-" + t.Flags
}

// ParseTraceparent reads a W3C traceparent: version-traceid-parentid-flags.
// It refuses version ff, ids of all zeros, uppercase or non-hex, and a
// version 00 header with anything after the flags; a later version may
// append fields after a dash.
func ParseTraceparent(s string) (traceID, parentID, flags string, ok bool) {
	s = strings.TrimSpace(s)
	if len(s) < 55 || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return "", "", "", false
	}
	version, traceID, parentID, flags := s[:2], s[3:35], s[36:52], s[53:55]
	switch {
	case !isHex(version) || version == "ff",
		version == "00" && len(s) != 55,
		len(s) > 55 && s[55] != '-',
		!isHex(traceID) || allZero(traceID),
		!isHex(parentID) || allZero(parentID),
		!isHex(flags):
		return "", "", "", false
	}
	return traceID, parentID, flags, true
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func allZero(s string) bool { return strings.Trim(s, "0") == "" }

func randHex(n int) string {
	b := make([]byte, 0, 16)
	for len(b) < n {
		b = binary.LittleEndian.AppendUint64(b, rand.Uint64())
	}
	id := hex.EncodeToString(b[:n])
	if allZero(id) { // invalid in trace context; 2^-64
		return randHex(n)
	}
	return id
}
