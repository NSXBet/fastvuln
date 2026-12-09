//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !windows

package events

import "os"

func openLogDirectory(string, bool) (logDirectory, error)    { return logDirectory{}, errUnsafeEntry }
func (logDirectory) openFile(string, bool) (*os.File, error) { return nil, errUnsafeEntry }
func (logDirectory) fileState(string) (entryState, error)    { return entryState{}, errUnsafeEntry }
func (logDirectory) removeFile(string) error                 { return errUnsafeEntry }
func lockFile(*os.File, bool) error                          { return errUnsafeEntry }
func writeOnce(*os.File, []byte) (int, error)                { return 0, errUnsafeEntry }
