//go:build fastvuln_e2e

package main

import "os"

func init() {
	runnerBenchmarkPhase = func(phase string) {
		if file := os.Getenv("FASTVULN_E2E_RUNNER_PHASE_FILE"); file != "" {
			if err := os.WriteFile(file+".tmp", []byte(phase), 0o600); err != nil {
				panic(err)
			}
			if err := os.Rename(file+".tmp", file); err != nil {
				panic(err)
			}
		}
	}
}
