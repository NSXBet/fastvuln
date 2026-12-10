//go:build !unix && !windows

package fastvuln

import (
	"errors"
	"os"
)

func openPolicyFile(path string) (*os.File, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	return nil, errors.New("opening a policy without following symbolic links is not supported on this platform")
}
