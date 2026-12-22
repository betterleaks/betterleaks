//go:build unix

package main

import (
	"os"
	"runtime"
	"syscall"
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
	usage := processUsage{
		peakRSSBytes: 0,
		userTime:     state.UserTime(),
	}
	rusage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok || rusage == nil {
		return usage
	}
	rss := int64(rusage.Maxrss) //nolint:unconvert // Maxrss is int32 on 32-bit Unix platforms.
	if runtime.GOOS != "darwin" {
		// Linux and BSD report ru_maxrss in kibibytes; Darwin reports bytes.
		rss *= 1024
	}
	usage.peakRSSBytes = rss
	return usage
}
