package events

import (
	"slices"
	"strconv"
	"unicode/utf8"
)

// The line is encoded by hand, not by encoding/json: a process writes one
// line and exits, so encoding/json would build its reflection encoders for
// Event on every run, about 80 µs, more than the rest of the logging
// together. The output is byte for byte what encoding/json writes (a test
// holds it to that), so readers decode it with encoding/json.

// appendEvent appends ev as encoding/json would, field by field in the
// struct's order, honouring omitempty.
func appendEvent(b []byte, ev *Event, at []byte) []byte {
	b = append(b, `{"v":`...)
	b = strconv.AppendInt(b, int64(ev.V), 10)
	b = appendStr(b, "kind", ev.Kind, false)
	b = append(b, `,"at":`...)
	b = append(b, at...)
	b = appendStr(b, "trigger", ev.Trigger, false)
	b = appendInt(b, "duration_us", ev.DurationUs, false)
	b = appendStr(b, "trace_id", ev.TraceID, true)
	b = appendStr(b, "span_id", ev.SpanID, true)
	b = appendStr(b, "parent_span_id", ev.ParentSpanID, true)
	b = appendInt(b, "process_us", ev.ProcessUs, true)
	b = appendInt(b, "cpu_user_us", ev.CPUUserUs, true)
	b = appendInt(b, "cpu_sys_us", ev.CPUSysUs, true)
	b = appendInt(b, "max_rss_kb", ev.MaxRSSKB, true)
	b = appendStr(b, "fastvuln_version", ev.FastvulnVersion, true)
	b = appendStr(b, "os", ev.OS, true)
	b = appendStr(b, "arch", ev.Arch, true)
	if ev.SyncAttempt {
		b = append(b, `,"sync_attempt":true`...)
	}
	b = appendStr(b, "outcome", ev.Outcome, true)
	b = appendStr(b, "error_code", string(ev.ErrorCode), true)
	b = appendInt(b, "bytes", ev.Bytes, true)
	b = appendInt(b, "files", int64(ev.Files), true)
	b = appendInt(b, "reused", int64(ev.Reused), true)
	if len(ev.Sources) > 0 {
		b = append(b, `,"sources":[`...)
		for i, src := range ev.Sources {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(b, '{')
			b = append(b, `"name":`...)
			b = appendQuoted(b, src.Name)
			b = appendStr(b, "outcome", src.Outcome, false)
			b = appendInt(b, "bytes", src.Bytes, true)
			b = appendInt(b, "files", int64(src.Files), true)
			b = appendInt(b, "reused", int64(src.Reused), true)
			b = appendStr(b, "error_code", string(src.ErrorCode), true)
			b = append(b, '}')
		}
		b = append(b, ']')
	}
	b = appendInt(b, "queries", int64(ev.Queries), true)
	b = appendInt(b, "vulnerable", int64(ev.Vulnerable), true)
	b = appendInt(b, "malware", int64(ev.Malware), true)
	b = appendInt(b, "unknown", int64(ev.Unknown), true)
	if ev.Exit != nil {
		b = appendInt(b, "exit", int64(*ev.Exit), false)
	}
	if ev.ChildExit != nil {
		b = appendInt(b, "child_exit", int64(*ev.ChildExit), false)
	}
	if ev.Proxy.Valid() {
		b = appendStr(b, "proxy_verdict", string(ev.Proxy), false)
	}
	b = appendStr(b, "database", ev.Database, true)
	if ev.AgeSeconds != nil {
		b = appendInt(b, "age_seconds", *ev.AgeSeconds, false)
	}
	b = appendInt(b, "sync_us", ev.SyncUs, true)
	if len(ev.Severities) > 0 {
		keys := make([]string, 0, len(ev.Severities))
		for k := range ev.Severities {
			keys = append(keys, k)
		}
		slices.Sort(keys) // encoding/json sorts map keys
		b = append(b, `,"severities":{`...)
		for i, k := range keys {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendQuoted(b, k)
			b = append(b, ':')
			b = strconv.AppendInt(b, int64(ev.Severities[k]), 10)
		}
		b = append(b, '}')
	}
	b = appendInt(b, "skipped", int64(ev.Skipped), true)
	if len(ev.Spans) > 0 {
		b = append(b, `,"spans":[`...)
		for i := range ev.Spans {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendSpan(b, &ev.Spans[i])
		}
		b = append(b, ']')
	}
	b = appendInt(b, "dropped_spans", int64(ev.DroppedSpans), true)
	if ev.Truncated {
		b = append(b, `,"truncated":true`...)
	}
	return append(b, '}')
}

func appendSpan(b []byte, s *Span) []byte {
	b = append(b, `{"name":`...)
	b = appendQuoted(b, string(s.Name))
	b = appendInt(b, "start_us", s.StartUs, false)
	b = appendInt(b, "dur_us", s.DurUs, false)
	b = appendInt(b, "parent", int64(s.Parent), false)
	if s.nattrs > 0 {
		b = append(b, `,"attrs":{`...)
		for i, a := range s.Attrs() {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendQuoted(b, string(a.Key))
			b = append(b, ':')
			switch a.kind {
			case attrBool:
				b = strconv.AppendBool(b, a.n != 0)
			case attrValue:
				b = appendQuoted(b, string(a.v))
			default:
				b = strconv.AppendInt(b, a.n, 10)
			}
		}
		b = append(b, '}')
	}
	return append(b, '}')
}

// appendStr appends ,"key":"s", nothing for an empty s under omitempty.
func appendStr(b []byte, key, s string, omitEmpty bool) []byte {
	if omitEmpty && s == "" {
		return b
	}
	b = append(b, ',', '"')
	b = append(b, key...)
	b = append(b, '"', ':')
	return appendQuoted(b, s)
}

// appendInt appends ,"key":n, nothing for a zero n under omitempty.
func appendInt(b []byte, key string, n int64, omitEmpty bool) []byte {
	if omitEmpty && n == 0 {
		return b
	}
	b = append(b, ',', '"')
	b = append(b, key...)
	b = append(b, '"', ':')
	return strconv.AppendInt(b, n, 10)
}

const hexDigits = "0123456789abcdef"

// appendQuoted appends s as a JSON string with encoding/json's escaping:
// HTML characters and U+2028/U+2029 as \u escapes, invalid UTF-8 as U+FFFD.
func appendQuoted(b []byte, s string) []byte {
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
				i++
				continue
			}
			b = append(b, s[start:i]...)
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b = append(b, s[start:i]...)
			b = append(b, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			b = append(b, s[start:i]...)
			b = append(b, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	b = append(b, s[start:]...)
	return append(b, '"')
}
