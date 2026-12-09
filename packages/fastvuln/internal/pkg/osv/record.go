// Package osv carries the minimal OSV record schema fastvuln needs.
//
// OSV publishes a rich schema (ranges, severity, references, ...). For the
// pre-filter use case all we need from each record is which packages it
// affects, so this package decodes only that subset.
package osv

import "encoding/json"

// Record is the trimmed OSV record. Unknown fields are ignored.
type Record struct {
	ID       string     `json:"id"`
	Affected []Affected `json:"affected"`
}

// Affected is one entry in the OSV record's affected[] array.
type Affected struct {
	Package Package `json:"package"`
}

// Package is the package coordinate inside an Affected entry.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// Parse decodes a single OSV JSON record.
func Parse(data []byte) (Record, error) {
	var r Record
	err := json.Unmarshal(data, &r)
	return r, err
}
