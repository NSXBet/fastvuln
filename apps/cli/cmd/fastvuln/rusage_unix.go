//go:build unix

package main

import (
	"runtime"
	"syscall"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// setRusage adds the process's CPU time and peak RSS so far.
func setRusage(ev *events.Event) {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return
	}
	ev.CPUUserUs, ev.CPUSysUs = ru.Utime.Nano()/1000, ru.Stime.Nano()/1000
	ev.MaxRSSKB = int64(ru.Maxrss) //nolint:unconvert // int32 on some platforms
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		ev.MaxRSSKB /= 1024 // bytes there, kilobytes elsewhere
	}
}
