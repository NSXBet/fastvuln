package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Name is a span's name: dot-separated, lowercase, one of the constants
// below, so a reader can rely on the set.
type Name string

// Span names.
const (
	SpanFlags         Name = "flags"          // parse the command line
	SpanDBLocate      Name = "db.locate"      // resolve the database's directory (no I/O)
	SpanRefresh       Name = "refresh"        // the sync in front of a check (check --sync)
	SpanLockfileParse Name = "lockfile.parse" // find and parse the lockfiles a scan reads
	SpanCheck         Name = "check"          // the SDK's DB.Check, open to close
	SpanDBOpen        Name = "db.open"        // read the state and memory-map the ecosystems' FSTs
	SpanCheckLookup   Name = "check.lookup"   // look every query up and build the report
	SpanDBClose       Name = "db.close"       // unmap the database
	SpanReportRender  Name = "report.render"  // print the answer
)

// AttrKey names a span attribute; one of the constants below.
type AttrKey string

// Attribute keys.
const (
	AttrQueries    AttrKey = "queries"    // int: queries checked
	AttrVulnerable AttrKey = "vulnerable" // int: vulnerable results
	AttrUnknown    AttrKey = "unknown"    // int: unknown results
	AttrEcosystems AttrKey = "ecosystems" // int: ecosystems mapped
	AttrLockfiles  AttrKey = "lockfiles"  // int: lockfiles read
	AttrSkipped    AttrKey = "skipped"    // int: entries a scan could not check
	AttrStatus     AttrKey = "status"     // Value: the database's freshness
	AttrOutcome    AttrKey = "outcome"    // Value: what a sync did
	AttrJSON       AttrKey = "json"       // bool: the answer was JSON
)

// Value is a string attribute's value; one of the constants below. There is
// no way to make an attribute from any other string: that keeps names,
// versions and paths out of the log by construction.
type Value string

// Attribute values.
const (
	ValueFresh     Value = "fresh"     // AttrStatus
	ValueStale     Value = "stale"     // AttrStatus
	ValueMissing   Value = "missing"   // AttrStatus
	ValueSkipped   Value = "skipped"   // AttrOutcome
	ValueUnchanged Value = "unchanged" // AttrOutcome
	ValueVerified  Value = "verified"  // AttrOutcome
	ValueInstalled Value = "installed" // AttrOutcome
	ValueFailed    Value = "failed"    // AttrOutcome
)

// Values lists every Value, for a caller mapping its own enum onto them.
var Values = []Value{ValueFresh, ValueStale, ValueMissing, ValueSkipped, ValueUnchanged, ValueVerified, ValueInstalled, ValueFailed}

// ValueOf returns the declared Value equal to s; ok false when there is
// none, and the caller records nothing.
func ValueOf(s string) (Value, bool) {
	for _, v := range Values {
		if string(v) == s {
			return v, true
		}
	}
	return "", false
}

type attrKind uint8

const (
	attrInt attrKind = iota + 1
	attrBool
	attrValue
)

// Attr is one span attribute: an integer, a boolean or a Value.
type Attr struct {
	Key  AttrKey
	kind attrKind
	n    int64
	v    Value
}

// Int is an integer attribute.
func Int(k AttrKey, n int) Attr { return Attr{Key: k, kind: attrInt, n: int64(n)} }

// Bool is a boolean attribute.
func Bool(k AttrKey, b bool) Attr {
	a := Attr{Key: k, kind: attrBool}
	if b {
		a.n = 1
	}
	return a
}

// Enum is a Value attribute.
func Enum(k AttrKey, v Value) Attr { return Attr{Key: k, kind: attrValue, v: v} }

// Any is the attribute's value: int64, bool or Value.
func (a Attr) Any() any {
	switch a.kind {
	case attrBool:
		return a.n != 0
	case attrValue:
		return a.v
	}
	return a.n
}

func (a Attr) String() string { return fmt.Sprintf("%s=%v", a.Key, a.Any()) }

// MaxAttrs is how many attributes a span holds; more are dropped. Fixed, so
// a span is one value with no allocation of its own.
const MaxAttrs = 4

// Span is one phase of a command. Parent is the index of the enclosing span
// in Event.Spans, -1 for a root. StartUs is from the event's start.
type Span struct {
	Name    Name
	StartUs int64
	DurUs   int64
	Parent  int

	start  time.Duration // from the recorder's start, at full resolution
	attrs  [MaxAttrs]Attr
	nattrs uint8
}

// Attrs are the span's attributes.
func (s *Span) Attrs() []Attr { return s.attrs[:s.nattrs] }

type spanJSON struct {
	Name    Name            `json:"name"`
	StartUs int64           `json:"start_us"`
	DurUs   int64           `json:"dur_us"`
	Parent  int             `json:"parent"`
	Attrs   json.RawMessage `json:"attrs,omitempty"`
}

// MarshalJSON writes attrs as an object, in the order they were set.
func (s Span) MarshalJSON() ([]byte, error) { return appendSpan(nil, &s), nil }

// UnmarshalJSON reads what MarshalJSON writes, attrs in order.
func (s *Span) UnmarshalJSON(b []byte) error {
	var j spanJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	*s = Span{Name: j.Name, StartUs: j.StartUs, DurUs: j.DurUs, Parent: j.Parent}
	if len(j.Attrs) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(j.Attrs))
	dec.UseNumber()
	if _, err := dec.Token(); err != nil { // {
		return err
	}
	for dec.More() && s.nattrs < MaxAttrs {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		v, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := k.(string)
		var a Attr
		switch v := v.(type) {
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				return err
			}
			a = Attr{Key: AttrKey(key), kind: attrInt, n: n}
		case bool:
			a = Bool(AttrKey(key), v)
		case string:
			a = Attr{Key: AttrKey(key), kind: attrValue, v: Value(v)}
		default:
			return fmt.Errorf("events: span %s: attribute %s is not an int, bool or string", j.Name, key)
		}
		s.attrs[s.nattrs] = a
		s.nattrs++
	}
	return nil
}

// Recorder collects a command's spans in memory: starting and ending one
// reads the monotonic clock, takes an uncontended mutex and appends to a
// preallocated slice, no syscall, no allocation. Spans started with Start
// nest: one started while another is open is its child. It is safe for
// concurrent use; goroutines that record side by side (one per request)
// name their parent with StartIn, since "the innermost open span" means
// nothing across goroutines.
//
// Every method of a nil *Recorder does nothing, so code can be instrumented
// unconditionally and a caller that records nothing pays a nil check.
type Recorder struct {
	t0      time.Time
	mu      sync.Mutex
	spans   []Span
	open    int // the innermost span open through Start, -1 for none
	dropped int // spans past MaxSpans
}

// Ref names a span started by Start or StartIn; End and Set take it. A
// negative Ref is no span, and every method ignores it.
type Ref int

// MaxSpans caps the spans of one line; past it Start records nothing and
// counts the span in Dropped, so a long command (a session of requests)
// cannot grow its line without bound.
const MaxSpans = 64

// NewRecorder returns a recorder whose spans count from t0, room for 32
// spans made ahead.
func NewRecorder(t0 time.Time) *Recorder {
	return &Recorder{t0: t0, spans: make([]Span, 0, 32), open: -1}
}

// Start opens a span, a child of the innermost span open through Start.
func (r *Recorder) Start(name Name) Ref {
	if r == nil {
		return -1
	}
	d := time.Since(r.t0)
	r.mu.Lock()
	defer r.mu.Unlock()
	ref := r.add(name, r.open, d)
	if ref >= 0 {
		r.open = int(ref)
	}
	return ref
}

// StartIn opens a span, a child of parent (-1 for a root), without making
// it the innermost open span: for a goroutine recording beside others.
func (r *Recorder) StartIn(parent Ref, name Name) Ref {
	if r == nil {
		return -1
	}
	d := time.Since(r.t0)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.add(name, int(parent), d)
}

func (r *Recorder) add(name Name, parent int, d time.Duration) Ref {
	if len(r.spans) == MaxSpans {
		r.dropped++
		return -1
	}
	if parent >= len(r.spans) {
		parent = -1
	}
	r.spans = append(r.spans, Span{Name: name, Parent: parent, start: d, StartUs: d.Microseconds()})
	return Ref(len(r.spans) - 1)
}

// End closes the span ref; when it was the innermost open span, its parent
// becomes that.
func (r *Recorder) End(ref Ref) {
	if r == nil || ref < 0 {
		return
	}
	d := time.Since(r.t0)
	r.mu.Lock()
	defer r.mu.Unlock()
	if int(ref) >= len(r.spans) {
		return
	}
	s := &r.spans[ref]
	s.DurUs = (d - s.start).Microseconds()
	if r.open == int(ref) {
		r.open = s.Parent
	}
}

// Set adds attributes to the span ref; past MaxAttrs they are dropped.
func (r *Recorder) Set(ref Ref, attrs ...Attr) {
	if r == nil || ref < 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if int(ref) >= len(r.spans) {
		return
	}
	s := &r.spans[ref]
	for _, a := range attrs {
		if s.nattrs == MaxAttrs {
			return
		}
		s.attrs[s.nattrs] = a
		s.nattrs++
	}
}

// Dur is the span ref's duration, zero while open.
func (r *Recorder) Dur(ref Ref) time.Duration {
	if r == nil || ref < 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if int(ref) >= len(r.spans) {
		return 0
	}
	return time.Duration(r.spans[ref].DurUs) * time.Microsecond
}

// Dropped is how many spans were not recorded, past MaxSpans.
func (r *Recorder) Dropped() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}

// Spans are a copy of the spans recorded so far, for Event.Spans.
func (r *Recorder) Spans() []Span {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.spans)
}

type ctxKey struct{}

// WithRecorder returns ctx carrying r, for SDK code to record into.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	return context.WithValue(ctx, ctxKey{}, r)
}

// FromContext is the recorder ctx carries; nil, a valid no-op recorder,
// when it carries none.
func FromContext(ctx context.Context) *Recorder {
	r, _ := ctx.Value(ctxKey{}).(*Recorder)
	return r
}
