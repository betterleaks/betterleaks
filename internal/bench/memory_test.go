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
		var retained uint64
		if after > base {
			retained = after - base
		}
		peakSum += float64(peak.Load())
		retainedSum += float64(retained)
		iters++
		b.StartTimer()
	}

	if iters > 0 {
		b.ReportMetric(peakSum/float64(iters), "peak-heap-B")
		b.ReportMetric(retainedSum/float64(iters), "retained-heap-B")
	}
}

// BenchmarkMemory measures live heap peaks and post-GC retention across the
// primary scanner, filesystem, and Git workloads. Kept separate from default
// `make bench` so forced GC pauses never skew CPU benchmark timings.
func BenchmarkMemory(b *testing.B) {
	b.Run("ScanNearMiss", func(b *testing.B) {
		fx := getScanFixtures(b)
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, _ := newCLIScanner(b, eng)
			src := &sliceSource{fragments: fx.nearMissFragments}
			runOnce := func() {
				summary, err := scanner.Scan(b.Context(), src, nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != uint64(fx.nearMissBytes) {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
			b.SetBytes(fx.nearMissBytes)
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
			var wantBytes uint64
			warmup := func() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected == 0 {
					b.Fatalf("warmup mismatch: findings=%d (want %d) bytes=%d", summary.Findings, fx.expectedFindings, summary.BytesInspected)
				}
				wantBytes = summary.BytesInspected
			}
			runOnce := func() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != wantBytes {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
			warmup()
			b.SetBytes(int64(wantBytes))
			measureMemory(b, func() {}, runOnce)
		})
	})

	b.Run("GitHistory", func(b *testing.B) {
		fx := getGitFixtures(b)
		runOnce := func() int64 {
			var nbytes atomic.Int64
			//nolint:exhaustruct // Exercise standard gogit defaults.
			src := &gogit.Source{
				RepoPath:              fx.repoDir,
				MaxArchiveDepth:       defaultArchiveDepth,
				BuiltinArchiveFormats: true,
			}
			err := src.Fragments(b.Context(), func(f sources.Fragment, err error) error {
				if err == nil {
					nbytes.Add(int64(len(f.Raw)))
				}
				return err
			})
			if err != nil {
				b.Fatal(err)
			}
			return nbytes.Load()
		}
		wantBytes := runOnce()
		b.SetBytes(wantBytes)
		measureMemory(b, func() {}, func() {
			if got := runOnce(); got != wantBytes {
				b.Fatalf("git history bytes=%d want=%d", got, wantBytes)
			}
		})
	})

	b.Run("GitObjects", func(b *testing.B) {
		fx := getGitFixtures(b)
		runOnce := func() int64 {
			var nbytes atomic.Int64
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
					nbytes.Add(int64(len(f.Raw)))
				}
				return err
			})
			if err != nil {
				b.Fatal(err)
			}
			return nbytes.Load()
		}
		wantBytes := runOnce()
		b.SetBytes(wantBytes)
		measureMemory(b, func() {}, func() {
			if got := runOnce(); got != wantBytes {
				b.Fatalf("git objects bytes=%d want=%d", got, wantBytes)
			}
		})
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
			warm, err := scanner.Scan(b.Context(), newSource(), nil)
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != fx.expectedFindings || warm.BytesInspected == 0 {
				b.Fatalf("warmup mismatch: findings=%d (want %d) bytes=%d", warm.Findings, fx.expectedFindings, warm.BytesInspected)
			}
			wantBytes := warm.BytesInspected
			b.SetBytes(int64(wantBytes))
			measureMemory(b, func() {}, func() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != wantBytes {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			})
		})
	})
}
