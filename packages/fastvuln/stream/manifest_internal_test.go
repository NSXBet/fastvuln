package stream

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// After a bundle format bump the live stream holds the older format: the
// manifest error must be ErrOutdatedStream, which lets the publisher replace
// it (cmd/fastvuln-build checkShrinkAgainstLive), and say "older format",
// which the build-full workflow matches on. Any other manifest error stays
// what it is.
func TestManifestErrMarksAnOlderBundleOutdated(t *testing.T) {
	_, older := fst.ParseManifest([]byte(fmt.Sprintf(`{"format_version": %d}`, fst.BundleFormatVersion-1)))
	err := manifestErr(nil, older)
	if !errors.Is(err, ErrOutdatedStream) || !strings.Contains(err.Error(), "older format") {
		t.Errorf("older bundle: %v, want ErrOutdatedStream saying older format", err)
	}
	_, newer := fst.ParseManifest([]byte(fmt.Sprintf(`{"format_version": %d}`, fst.BundleFormatVersion+1)))
	if err := manifestErr(nil, newer); errors.Is(err, ErrOutdatedStream) || !errors.Is(err, fst.ErrNewerFormat) {
		t.Errorf("newer bundle: %v, want ErrNewerFormat and not ErrOutdatedStream", err)
	}
}
