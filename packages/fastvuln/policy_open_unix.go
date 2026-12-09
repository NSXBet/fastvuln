//go:build unix

package fastvuln

import (
	"os"

	"golang.org/x/sys/unix"
)

func openPolicyFile(path string) (*os.File, error) {
	// No pre-open stat can rule out a link swap or a blocking FIFO.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
