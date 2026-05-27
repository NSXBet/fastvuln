package filter_test

import (
	"errors"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
)

func TestAlwaysContain_ReturnsTrueForKnownShard(t *testing.T) {
	f := filter.AlwaysContain("npm", "PyPI")
	got, err := f.MayContain("npm", "anything")
	if err != nil || !got {
		t.Fatalf("got=%v err=%v; want (true,nil)", got, err)
	}
	got, err = f.MayContain("PyPI", "other")
	if err != nil || !got {
		t.Fatalf("got=%v err=%v; want (true,nil)", got, err)
	}
}

func TestAlwaysContain_StillErrsOnUnknownShard(t *testing.T) {
	f := filter.AlwaysContain("npm")
	_, err := f.MayContain("Go", "x")
	if !errors.Is(err, filter.ErrShardNotLoaded) {
		t.Fatalf("got err=%v; want ErrShardNotLoaded", err)
	}
}
