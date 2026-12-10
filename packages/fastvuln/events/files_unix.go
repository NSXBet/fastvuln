//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package events

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func openLogDirectory(path string, create bool) (logDirectory, error) {
	if path == "" {
		return logDirectory{}, os.ErrNotExist
	}
	path = filepath.Clean(path)
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW
	fd, err := unix.Open(path, flags, 0)
	if create && errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return logDirectory{}, err
		}
		fd, err = unix.Open(path, flags, 0)
	}
	if err != nil {
		return logDirectory{}, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode&0o022 != 0) {
		err = errUnsafeEntry
	}
	if err != nil {
		_ = unix.Close(fd)
		return logDirectory{}, err
	}
	return logDirectory{os.NewFile(uintptr(fd), path)}, nil
}

func privateRegular(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Geteuid()) && st.Mode&0o077 == 0 && st.Nlink == 1
}

func (d logDirectory) openFile(name string, write bool) (*os.File, error) {
	flags := unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_RDONLY
	if write {
		flags |= unix.O_RDWR | unix.O_CREAT
	}
	fd, err := unix.Openat(int(d.Fd()), name, flags, 0o600)
	if errors.Is(err, unix.ELOOP) {
		return nil, errUnsafeEntry
	}
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && !privateRegular(&st) {
		err = errUnsafeEntry
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (d logDirectory) fileState(name string) (entryState, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(int(d.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return entryState{}, err
	}
	if !privateRegular(&st) {
		return entryState{}, errUnsafeEntry
	}
	return entryState{st.Size, time.Unix(st.Mtim.Unix())}, nil
}

func (d logDirectory) removeFile(name string) error {
	if _, err := d.fileState(name); err != nil {
		return err
	}
	return unix.Unlinkat(int(d.Fd()), name, 0)
}

func lockFile(f *os.File, try bool) error {
	flags := unix.LOCK_EX
	if try {
		flags |= unix.LOCK_NB
	}
	return unix.Flock(int(f.Fd()), flags)
}

func writeOnce(f *os.File, line []byte) (int, error) {
	return unix.Write(int(f.Fd()), line)
}
