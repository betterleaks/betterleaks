package bench_test

import (
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
)

const heapObjectsMetric = "/memory/classes/heap/objects:bytes"

func readLiveHeapBytes() uint64 {
	samples := [1]metrics.Sample{{Name: heapObjectsMetric, Value: metrics.Value{}}}
	metrics.Read(samples[:])
	if samples[0].Value.Kind() == metrics.KindUint64 {
		return samples[0].Value.Uint64()
	}
	return 0
}

func forceGCAndHeapBytes() uint64 {
	runtime.GC()
	runtime.GC()
	return readLiveHeapBytes()
}

// measureMemory runs fn inside b.Loop(), sampling live heap bytes concurrently
// via lock-free runtime/metrics and measuring post-GC retained heap delta.
// Intended to run via `make bench-mem` (-benchtime=1x).
func measureMemory(b *testing.B, warmup, run func()) {
	b.Helper()
	warmup()
	b.ReportAllocs()

	var (
		peakSum     float64
		retainedSum float64
		iters       int
	)

	for b.Loop() {
		b.StopTimer()
		base := forceGCAndHeapBytes()
		var peak atomic.Uint64
		peak.Store(base)
		done := make(chan struct{})
		samplerDone := make(chan struct{})
		go func() {
			defer close(samplerDone)
			ticker := time.NewTicker(500 * time.Microsecond)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					cur := readLiveHeapBytes()
					for {
						prev := peak.Load()
						if cur <= prev || peak.CompareAndSwap(prev, cur) {
							break
						}
					}
				}
			}
		}()
		b.StartTimer()

		run()

		b.StopTimer()
		if cur := readLiveHeapBytes(); cur > peak.Load() {
			peak.Store(cur)
		}
		close(done)
		<-samplerDone

		after := forceGCAndHeapBytes()
		var peakDelta uint64
		if p := peak.Load(); p > base {
			peakDelta = p - base
		}
		var retained uint64
		if after > base {
			retained = after - base
		}
		peakSum += float64(peakDelta)
		retainedSum += float64(retained)
		iters++
		b.StartTimer()
	}

	if iters > 0 {
		// peak-heap-B is measured relative to the pre-iteration post-GC baseline
		// so unrelated fixtures retained by earlier benchmarks never skew peaks.
		b.ReportMetric(peakSum/float64(iters), "peak-heap-B")
		b.ReportMetric(retainedSum/float64(iters), "retained-heap-B")
	}
}

// BenchmarkMemory measures live heap peaks and post-GC retention across the
// primary scanner, filesystem, and Git workloads. Kept separate from default
// `make bench` so forced GC pauses never skew CPU benchmark timings.
func BenchmarkMemory(b *testing.B) {
	b.Run("ScanNearMiss", func(b *testing.B) {
		fx := getScanNearMissFixture(b)
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, _ := newCLIScanner(b, eng)
			src := &sliceSource{fragments: fx.fragments}
			runOnce := func() {
				summary, err := scanner.Scan(b.Context(), src, nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != uint64(fx.bytes) {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
			b.SetBytes(fx.bytes)
			measureMemory(b, runOnce, runOnce)
		})
	})

	b.Run("FSMixedTree", func(b *testing.B) {
		fx := getFSMixedFixture(b)
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, skip := newCLIScanner(b, eng)
			newSource := func() *filesystem.Files {
				//nolint:exhaustruct // Exercise standard CLI defaults.
				return &filesystem.Files{
					Path:                  fx.dir,
					Prefilter:             skip,
					MaxArchiveDepth:       defaultArchiveDepth,
					BuiltinArchiveFormats: true,
				}
			}
			runOnce := func() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != fx.expectedBytes {
					b.Fatalf("scan mismatch: findings=%d (want %d) bytes=%d (want %d)",
						summary.Findings, fx.expectedFindings, summary.BytesInspected, fx.expectedBytes)
				}
			}
			b.SetBytes(int64(fx.expectedBytes))
			measureMemory(b, runOnce, runOnce)
		})
	})

	b.Run("GitHistory", func(b *testing.B) {
		fx := getGitFixtures(b)
		runOnce := func() {
			var frags, nbytes atomic.Int64
			//nolint:exhaustruct // Exercise standard gogit defaults.
			src := &gogit.Source{
				RepoPath:              fx.repoDir,
				MaxArchiveDepth:       defaultArchiveDepth,
				BuiltinArchiveFormats: true,
			}
			err := src.Fragments(b.Context(), func(f sources.Fragment, err error) error {
				if err == nil {
					frags.Add(1)
					nbytes.Add(int64(len(f.Raw)))
				}
				return err
			})
			if err != nil {
				b.Fatal(err)
			}
			if frags.Load() != fx.historyFrags || nbytes.Load() != fx.historyBytes {
				b.Fatalf("git history mismatch: frags=%d/%d bytes=%d/%d",
					frags.Load(), fx.historyFrags, nbytes.Load(), fx.historyBytes)
			}
		}
		b.SetBytes(fx.historyBytes)
		measureMemory(b, runOnce, runOnce)
	})

	b.Run("GitObjects", func(b *testing.B) {
		fx := getGitFixtures(b)
		runOnce := func() {
			var frags, nbytes atomic.Int64
			//nolint:exhaustruct // Exercise whole-blob pack scanning.
			src := &gogit.Source{
				RepoPath:              fx.repoDir,
				Include:               []string{"objects"},
				Exclude:               []string{"history"},
				MaxArchiveDepth:       defaultArchiveDepth,
				BuiltinArchiveFormats: true,
			}
			err := src.Fragments(b.Context(), func(f sources.Fragment, err error) error {
				if err == nil {
					frags.Add(1)
					nbytes.Add(int64(len(f.Raw)))
				}
				return err
			})
			if err != nil {
				b.Fatal(err)
			}
			if frags.Load() != fx.objectsBlobs || nbytes.Load() != fx.objectsBytes {
				b.Fatalf("git objects mismatch: frags=%d/%d bytes=%d/%d",
					frags.Load(), fx.objectsBlobs, nbytes.Load(), fx.objectsBytes)
			}
		}
		b.SetBytes(fx.objectsBytes)
		measureMemory(b, runOnce, runOnce)
	})

	b.Run("GitCombined", func(b *testing.B) {
		fx := getGitFixtures(b)
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, skip := newCLIScanner(b, eng)
			newSource := func() *gogit.Source {
				//nolint:exhaustruct // Exercise standard CLI git defaults.
				return &gogit.Source{
					RepoPath:              fx.repoDir,
					Prefilter:             skip,
					MaxArchiveDepth:       defaultArchiveDepth,
					BuiltinArchiveFormats: true,
				}
			}
			runOnce := func() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != fx.combinedBytes {
					b.Fatalf("scan mismatch: findings=%d (want %d) bytes=%d (want %d)",
						summary.Findings, fx.expectedFindings, summary.BytesInspected, fx.combinedBytes)
				}
			}
			b.SetBytes(int64(fx.combinedBytes))
			measureMemory(b, runOnce, runOnce)
		})
	})
}
