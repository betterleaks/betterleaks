//go:build !unix

package main

import (
	"os"
	"time"
)

type processUsage struct {
	peakRSSBytes int64
	userTime     time.Duration
}

func extractProcessUsage(state *os.ProcessState) processUsage {
	if state == nil {
		return processUsage{peakRSSBytes: 0, userTime: 0}
	}
	return processUsage{
		peakRSSBytes: 0,
		userTime:     state.UserTime(),
	}
}
