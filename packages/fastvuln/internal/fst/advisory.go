package fst

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
)

// AdvisoryKind says what an advisory reports.
type AdvisoryKind uint8

const (
	// KindVuln is a vulnerability in a legitimate package version.
	KindVuln AdvisoryKind = iota
	// KindMalware is a malicious package or version (OpenSSF MAL-*).
	KindMalware
)

func (k AdvisoryKind) String() string {
	if k == KindMalware {
		return "malware"
	}
	return "vuln"
}

// MarshalText renders the kind as its name in JSON.
func (k AdvisoryKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText reads a kind's name.
func (k *AdvisoryKind) UnmarshalText(b []byte) error {
	switch string(b) {
	case "vuln":
		*k = KindVuln
	case "malware":
		*k = KindMalware
	default:
		return fmt.Errorf("fst: unknown advisory kind %q", b)
	}
	return nil
}

// Severity is a normalized severity label.
type Severity uint8

// Severities, in increasing order: comparing two with < ranks them.
const (
	SeverityUnknown Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	}
	return "unknown"
}

// MarshalText renders the severity as its name in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a severity's name.
func (s *Severity) UnmarshalText(b []byte) error {
	for v := SeverityUnknown; v <= SeverityCritical; v++ {
		if v.String() == string(b) {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("fst: unknown severity %q", b)
}

// AdvisoryMeta is what a lookup reports about an advisory besides its id.
type AdvisoryMeta struct {
	Kind     AdvisoryKind
	Severity Severity
	// Aliases are the advisory's other ids (CVE-*, GHSA-*, MAL-*), sorted.
	Aliases []string
}

// MetaFromRecord derives an advisory's metadata from its OSV record.
//
// Kind is malware for an OpenSSF malicious-packages id or alias (MAL-*).
// Severity is the worst of the record's GHSA-style database_specific label
// and its CVSS v3 base scores; CVSS v4 vectors are not scored (unknown unless
// a label says otherwise).
func MetaFromRecord(r *OSVRecord) AdvisoryMeta {
	m := AdvisoryMeta{Kind: kindOf(r.ID, r.Aliases)}
	if len(r.Aliases) > 0 {
		m.Aliases = append([]string(nil), r.Aliases...)
		sort.Strings(m.Aliases)
	}
	m.Severity = severityLabel(r.DatabaseSpecific)
	for _, s := range r.Severity {
		if s.Type != "CVSS_V3" {
			continue
		}
		if score, ok := cvss3BaseScore(s.Score); ok {
			if sev := severityFromScore(score); sev > m.Severity {
				m.Severity = sev
			}
		}
	}
	return m
}

// defaultMeta is the metadata of an advisory known only by its id (ranges
// built without a record, e.g. in tests).
func defaultMeta(id string) AdvisoryMeta { return AdvisoryMeta{Kind: kindOf(id, nil)} }

func kindOf(id string, aliases []string) AdvisoryKind {
	if strings.HasPrefix(id, "MAL-") {
		return KindMalware
	}
	for _, a := range aliases {
		if strings.HasPrefix(a, "MAL-") {
			return KindMalware
		}
	}
	return KindVuln
}

// severityLabel reads database_specific.severity (GHSA: LOW, MODERATE, HIGH,
// CRITICAL). Any other shape of database_specific is ignored, never an error:
// each database puts what it likes there.
func severityLabel(raw json.RawMessage) Severity {
	if len(raw) == 0 {
		return SeverityUnknown
	}
	var ds struct {
		Severity any `json:"severity"`
	}
	if json.Unmarshal(raw, &ds) != nil {
		return SeverityUnknown
	}
	label, _ := ds.Severity.(string)
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "LOW":
		return SeverityLow
	case "MODERATE", "MEDIUM":
		return SeverityMedium
	case "HIGH":
		return SeverityHigh
	case "CRITICAL":
		return SeverityCritical
	}
	return SeverityUnknown
}

// severityFromScore maps a CVSS base score to its qualitative rating. 0.0
// ("none") stays unknown: it says nothing a consumer can act on.
func severityFromScore(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityUnknown
}

// cvss3BaseScore computes the CVSS v3.0/v3.1 base score of a vector such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" (specification §7.1).
func cvss3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, false
		}
		m[k] = v
	}
	weight := func(metric string, table map[string]float64) (float64, bool) {
		w, ok := table[m[metric]]
		return w, ok
	}
	changed := m["S"] == "C"
	if m["S"] != "U" && !changed {
		return 0, false
	}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	av, ok1 := weight("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := weight("AC", map[string]float64{"L": 0.77, "H": 0.44})
	prw, ok3 := weight("PR", pr)
	ui, ok4 := weight("UI", map[string]float64{"N": 0.85, "R": 0.62})
	c, ok5 := weight("C", cia)
	i, ok6 := weight("I", cia)
	a, ok7 := weight("A", cia)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * prw * ui
	if changed {
		return roundUp1(math.Min(1.08*(impact+exploitability), 10)), true
	}
	return roundUp1(math.Min(impact+exploitability, 10)), true
}

// roundUp1 is CVSS v3.1's Roundup: the smallest one-decimal number ≥ x,
// computed on integers to avoid floating-point artefacts (Appendix A).
func roundUp1(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// ---- advisories.meta: one record per advisories.dict entry ----
//
// Format: [n:u32le] [offsets: (n+1) × u32le] [records]. A record is
// kind:u8, severity:u8, alias count:uvarint, then each alias as
// length:uvarint + bytes. Record i describes advisories.dict entry i, so a
// lookup reads exactly the advisories it reports and nothing is decoded at
// load time.

func encodeMetaTable(ids []string, meta func(id string) AdvisoryMeta) []byte {
	// Most records are kind, severity and one or two short aliases.
	body := make([]byte, 0, 32*len(ids))
	offsets := make([]uint32, 0, len(ids)+1)
	tmp := make([]byte, binary.MaxVarintLen64)
	for _, id := range ids {
		offsets = append(offsets, uint32(len(body)))
		m := meta(id)
		body = append(body, byte(m.Kind), byte(m.Severity))
		n := binary.PutUvarint(tmp, uint64(len(m.Aliases)))
		body = append(body, tmp[:n]...)
		for _, a := range m.Aliases {
			n = binary.PutUvarint(tmp, uint64(len(a)))
			body = append(body, tmp[:n]...)
			body = append(body, a...)
		}
	}
	offsets = append(offsets, uint32(len(body)))
	out := make([]byte, 4+4*len(offsets), 4+4*len(offsets)+len(body))
	binary.LittleEndian.PutUint32(out, uint32(len(ids)))
	for i, o := range offsets {
		binary.LittleEndian.PutUint32(out[4+4*i:], o)
	}
	return append(out, body...)
}

// metaTable reads advisories.meta lazily.
type metaTable struct {
	offsets []byte // (n+1) × u32le
	body    []byte
	n       int
}

func decodeMetaTable(b []byte, want int) (*metaTable, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("fst: advisories.meta too short")
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n != want {
		return nil, fmt.Errorf("fst: advisories.meta has %d entries, the dictionary %d", n, want)
	}
	if len(b) < 4+4*(n+1) {
		return nil, fmt.Errorf("fst: advisories.meta offsets truncated")
	}
	t := &metaTable{offsets: b[4 : 4+4*(n+1)], body: b[4+4*(n+1):], n: n}
	if int(t.offset(n)) != len(t.body) {
		return nil, fmt.Errorf("fst: advisories.meta body is %d bytes, offsets say %d", len(t.body), t.offset(n))
	}
	return t, nil
}

func (t *metaTable) offset(i int) uint32 { return binary.LittleEndian.Uint32(t.offsets[4*i:]) }

// get decodes record i; ok=false means a corrupt record.
func (t *metaTable) get(i int) (AdvisoryMeta, bool) {
	if t == nil || i < 0 || i >= t.n {
		return AdvisoryMeta{}, false
	}
	start, end := t.offset(i), t.offset(i+1)
	if start > end || int(end) > len(t.body) {
		return AdvisoryMeta{}, false
	}
	b := t.body[start:end]
	if len(b) < 2 {
		return AdvisoryMeta{}, false
	}
	m := AdvisoryMeta{Kind: AdvisoryKind(b[0]), Severity: Severity(b[1])}
	b = b[2:]
	count, n := binary.Uvarint(b)
	if n <= 0 || count > uint64(len(b)) {
		return AdvisoryMeta{}, false
	}
	b = b[n:]
	if count > 0 {
		m.Aliases = make([]string, 0, count)
	}
	for j := uint64(0); j < count; j++ {
		l, n := binary.Uvarint(b)
		if n <= 0 || uint64(len(b)-n) < l {
			return AdvisoryMeta{}, false
		}
		m.Aliases = append(m.Aliases, string(b[n:n+int(l)]))
		b = b[n+int(l):]
	}
	return m, len(b) == 0
}
