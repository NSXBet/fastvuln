//go:build !unix

package main

import "github.com/NSXBet/fastvuln/packages/fastvuln/events"

// setRusage records nothing: getrusage is unix.
func setRusage(*events.Event) {}
