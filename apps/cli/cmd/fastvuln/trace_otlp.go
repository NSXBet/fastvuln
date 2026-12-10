package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// These types are the subset of OTLP's ExportTraceServiceRequest written to
// stdout. OTLP/JSON uses hex IDs and decimal strings for 64-bit numbers.
type otlpTraces struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpAttr `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID      string     `json:"traceId"`
	SpanID       string     `json:"spanId"`
	ParentSpanID string     `json:"parentSpanId,omitempty"`
	Name         string     `json:"name"`
	Kind         int        `json:"kind"`
	StartNS      uint64     `json:"startTimeUnixNano,string"`
	EndNS        uint64     `json:"endTimeUnixNano,string"`
	Attributes   []otlpAttr `json:"attributes,omitempty"`
}

type otlpAttr struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

func otlpAttribute(key string, v any) otlpAttr {
	switch v := v.(type) {
	case int64:
		return otlpAttr{key, struct {
			Value int64 `json:"intValue,string"`
		}{v}}
	case bool:
		return otlpAttr{key, struct {
			Value bool `json:"boolValue"`
		}{v}}
	case events.Value:
		return otlpAttribute(key, string(v))
	case string:
		return otlpAttr{key, struct {
			Value string `json:"stringValue"`
		}{v}}
	default:
		panic("unsupported OTLP attribute type")
	}
}

func writeOTLP(w io.Writer, evs []events.Event) (skipped int, err error) {
	payload := otlpTraces{ResourceSpans: []otlpResourceSpans{}}
	var spans []otlpSpan
	for i := range evs {
		n := len(spans)
		spans = appendOTLPEvent(spans, &evs[i])
		if len(spans) == n {
			skipped++
		}
	}
	if len(spans) > 0 {
		payload.ResourceSpans = append(payload.ResourceSpans, otlpResourceSpans{
			Resource:   otlpResource{Attributes: []otlpAttr{otlpAttribute("service.name", "fastvuln")}},
			ScopeSpans: []otlpScopeSpans{{Scope: otlpScope{Name: "fastvuln"}, Spans: spans}},
		})
	}
	return skipped, json.NewEncoder(w).Encode(payload)
}

const otlpInternal = 1

func appendOTLPEvent(dst []otlpSpan, ev *events.Event) []otlpSpan {
	if (ev.Kind != events.KindCheck && ev.Kind != events.KindSync) || !validOTLPIDs(ev.TraceID, ev.SpanID) {
		return dst
	}
	t0, ok := unixNanos(ev.At)
	if !ok {
		return dst
	}
	end, ok := offsetUS(t0, ev.DurationUs)
	if !ok {
		return dst
	}
	root := otlpSpan{
		TraceID: ev.TraceID, SpanID: ev.SpanID, Name: "fastvuln." + ev.Kind,
		Kind: otlpInternal, StartNS: t0, EndNS: end, Attributes: otlpCommandAttrs(ev),
	}
	if ev.ParentSpanID != ev.SpanID && validOTLPIDs(ev.TraceID, ev.ParentSpanID) {
		root.ParentSpanID = ev.ParentSpanID
	}
	head := len(dst)
	dst = append(dst, root)
	// Keep indices in the local log distinct from indices in the export.
	// A child of a skipped phase inherits that phase's nearest valid parent.
	var ids [events.MaxSpans]string
	for i, s := range ev.Spans {
		if i == len(ids) {
			break
		}
		parentID := ev.SpanID
		if s.Parent >= 0 && s.Parent < i {
			parentID = ids[s.Parent]
		}
		ids[i] = parentID
		start, validStart := offsetUS(t0, s.StartUs)
		end, validEnd := offsetUS(start, s.DurUs)
		if !s.Name.Valid() || !validStart || !validEnd {
			continue
		}
		// Derive the same ID every time the local record is exported.
		sum := sha256.Sum256([]byte(ev.TraceID + ev.SpanID + strconv.Itoa(i)))
		id := hex.EncodeToString(sum[:8])
		ids[i] = id
		span := otlpSpan{TraceID: ev.TraceID, SpanID: id, ParentSpanID: parentID,
			Name: string(s.Name), Kind: otlpInternal, StartNS: start, EndNS: end}
		for _, a := range s.Attrs() {
			if a.Valid() {
				span.Attributes = append(span.Attributes, otlpAttribute(string(a.Key), a.Any()))
			}
		}
		dst = append(dst, span)
		dst[head].EndNS = max(dst[head].EndNS, end)
	}
	return dst
}

func validOTLPIDs(traceID, spanID string) bool {
	if len(traceID) != 32 || len(spanID) != 16 {
		return false
	}
	_, _, _, ok := events.ParseTraceparent("00-" + traceID + "-" + spanID + "-00")
	return ok
}

func unixNanos(t time.Time) (uint64, bool) {
	sec, ns := t.Unix(), uint64(t.Nanosecond())
	if sec < 0 || uint64(sec) > (math.MaxUint64-ns)/1e9 {
		return 0, false
	}
	return uint64(sec)*1e9 + ns, true
}

func offsetUS(ns uint64, us int64) (uint64, bool) {
	if us < 0 || uint64(us) > (math.MaxUint64-ns)/1000 {
		return 0, false
	}
	return ns + uint64(us)*1000, true
}

// Do not trust arbitrary strings from a local log. Export numeric metadata
// and closed enums, never version strings or build metadata.
func otlpCommandAttrs(ev *events.Event) []otlpAttr {
	attrs := []otlpAttr{
		otlpAttribute("fastvuln.trigger", logTrigger(ev.Trigger)),
		otlpAttribute("fastvuln.duration_us", ev.DurationUs),
		otlpAttribute("fastvuln.process_us", ev.ProcessUs),
		otlpAttribute("fastvuln.sync_attempt", ev.SyncAttempt),
	}
	for _, a := range []struct {
		key string
		n   int64
	}{
		{"cpu_user_us", ev.CPUUserUs}, {"cpu_sys_us", ev.CPUSysUs}, {"max_rss_kb", ev.MaxRSSKB},
		{"sync_us", ev.SyncUs}, {"bytes", ev.Bytes}, {"files", int64(ev.Files)}, {"reused", int64(ev.Reused)},
		{"queries", int64(ev.Queries)}, {"vulnerable", int64(ev.Vulnerable)}, {"malware", int64(ev.Malware)},
		{"unknown", int64(ev.Unknown)}, {"skipped", int64(ev.Skipped)}, {"dropped_spans", int64(ev.DroppedSpans)},
	} {
		if a.n != 0 {
			attrs = append(attrs, otlpAttribute("fastvuln."+a.key, a.n))
		}
	}
	if ev.Exit != nil {
		attrs = append(attrs, otlpAttribute("fastvuln.exit", int64(*ev.Exit)))
	}
	if ev.ChildExit != nil {
		attrs = append(attrs, otlpAttribute("fastvuln.child_exit", int64(*ev.ChildExit)))
	}
	if ev.Proxy.Valid() {
		attrs = append(attrs, otlpAttribute("fastvuln.proxy_verdict", string(ev.Proxy)))
	}
	for _, a := range []events.Attr{
		events.Enum(events.AttrOutcome, events.Value(ev.Outcome)),
		events.Enum(events.AttrStatus, events.Value(ev.Database)),
	} {
		if a.Valid() {
			attrs = append(attrs, otlpAttribute("fastvuln."+string(a.Key), a.Any()))
		}
	}
	switch ev.ErrorCode {
	case events.ErrTimeout, events.ErrDNS, events.ErrNetwork, events.ErrHTTP4xx, events.ErrHTTP5xx,
		events.ErrChecksum, events.ErrRollback, events.ErrBackoff, events.ErrDisk, events.ErrLock,
		events.ErrCanceled, events.ErrUsage, events.ErrOther:
		attrs = append(attrs, otlpAttribute("fastvuln.error_code", string(ev.ErrorCode)))
	}
	return attrs
}
