package fst

import (
	"errors"
	"slices"

	"github.com/blevesearch/vellum"
)

// NpmAliases returns indexed ASCII case variants other than name itself.
// Search prunes nonmatching branches without scanning the complete index.
func (e *Engine) NpmAliases(name string) ([]string, error) {
	st := e.state.Load()
	if st == nil || st.shards["npm"] == nil {
		return nil, nil
	}
	s := st.shards["npm"]
	a := npmNameFold(name)
	var aliases []string
	if s.fst != nil {
		it, err := s.fst.Search(a, nil, nil)
		if err == nil {
			defer it.Close()
			for ; err == nil; err = it.Next() {
				key, _ := it.Current()
				if pkg := string(key); pkg != name {
					aliases = append(aliases, pkg)
				}
			}
		}
		if !errors.Is(err, vellum.ErrIteratorDone) {
			return nil, err
		}
	}
	for pkg := range s.secondary {
		if pkg != name && a.matches(pkg) {
			aliases = append(aliases, pkg)
		}
	}
	slices.Sort(aliases)
	return slices.Compact(aliases), nil
}

// The package URL parser accepts ASCII names. Vellum's byte automaton has
// one state per matched byte and a dead state for every other transition.
type npmNameFold string

func (a npmNameFold) Start() int               { return 0 }
func (a npmNameFold) IsMatch(i int) bool       { return i == len(a) }
func (a npmNameFold) CanMatch(i int) bool      { return i >= 0 && i <= len(a) }
func (a npmNameFold) WillAlwaysMatch(int) bool { return false }

func (a npmNameFold) Accept(i int, b byte) int {
	if i >= 0 && i < len(a) && foldASCII(a[i]) == foldASCII(b) {
		return i + 1
	}
	return -1
}

func (a npmNameFold) matches(name string) bool {
	if len(a) != len(name) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if a.Accept(i, name[i]) < 0 {
			return false
		}
	}
	return true
}

func foldASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
