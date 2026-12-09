package main

import (
	"slices"
	"testing"
)

func TestSyncSources(t *testing.T) {
	for _, c := range []struct {
		from string
		want []string
		bad  bool
	}{
		{from: "", want: []string{}},
		{from: "osv", want: []string{"osv"}},
		{from: " osv , osv,", want: []string{"osv"}},
		{from: "aikido", bad: true},
		{from: "osv,aikido", bad: true},
	} {
		got, err := syncSources(c.from)
		if (err != nil) != c.bad || !c.bad && !slices.Equal(got, c.want) {
			t.Errorf("syncSources(%q) = %v, %v; want %v, error %v", c.from, got, err, c.want, c.bad)
		}
	}
}
