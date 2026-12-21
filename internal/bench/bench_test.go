package bench_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

const defaultArchiveDepth = 8

var (
	defaultCfgOnce sync.Once
	defaultCfgVal  *config.Config
	defaultCfgErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	cleanupOwnedFixtures()
	os.Exit(code)
}

func defaultConfig(b *testing.B) *config.Config {
	b.Helper()
	defaultCfgOnce.Do(func() {
		defaultCfgVal, defaultCfgErr = config.Default()
	})
	if defaultCfgErr != nil {
		b.Fatal(defaultCfgErr)
	}
	return defaultCfgVal
}

type engineSpec struct {
	name   string
	engine regexp.Engine
}

func selectedEngines(b *testing.B) []engineSpec {
	b.Helper()
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BETTERLEAKS_BENCH_ENGINE"))) {
	case "", "re2":
		return []engineSpec{{name: "re2", engine: re2.RE2{}}}
	case "stdlib":
		return []engineSpec{{name: "stdlib", engine: regexp.Stdlib{}}}
	case "both":
		return []engineSpec{
			{name: "re2", engine: re2.RE2{}},
			{name: "stdlib", engine: regexp.Stdlib{}},
		}
	default:
		b.Fatalf("unknown BETTERLEAKS_BENCH_ENGINE=%q (expected re2, stdlib, or both)", os.Getenv("BETTERLEAKS_BENCH_ENGINE"))
		return nil
	}
}

func runWithEngines(b *testing.B, fn func(b *testing.B, eng regexp.Engine)) {
	b.Helper()
	engines := selectedEngines(b)
	if len(engines) == 1 {
		fn(b, engines[0].engine)
		return
	}
	for _, spec := range engines {
		b.Run(spec.name, func(b *testing.B) {
			fn(b, spec.engine)
		})
	}
}

func newCLIScanner(b *testing.B, eng regexp.Engine) (*scan.Scanner, sources.PrefilterFunc) {
	b.Helper()
	cfg := defaultConfig(b)
	scanner, err := scan.New(cfg,
		scan.WithRegexEngine(eng),
		scan.WithMaxDecodeDepth(limits.DefaultDecodeDepth),
	)
	if err != nil {
		b.Fatal(err)
	}
	//nolint:exhaustruct // Only RegexEngine is needed for the default prefilter.
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{
		RegexEngine: eng,
	})
	if err != nil {
		b.Fatal(err)
	}
	return scanner, skip
}

type sliceSource struct {
	fragments []sources.Fragment
}

func (s *sliceSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	for _, f := range s.fragments {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := yield(f, nil); err != nil {
			return err
		}
	}
	return nil
}

// --- Startup ---

func BenchmarkStartup(b *testing.B) {
	b.Run("DefaultScanner", func(b *testing.B) {
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			b.ReportAllocs()
			for b.Loop() {
				cfg, err := config.Default()
				if err != nil {
					b.Fatal(err)
				}
				scanner, err := scan.New(cfg,
					scan.WithRegexEngine(eng),
					scan.WithMaxDecodeDepth(limits.DefaultDecodeDepth),
				)
				if err != nil {
					b.Fatal(err)
				}
				//nolint:exhaustruct // Only RegexEngine is needed for the default prefilter.
				skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{
					RegexEngine: eng,
				})
				if err != nil {
					b.Fatal(err)
				}
				if scanner == nil || skip == nil {
					b.Fatal("expected initialized scanner and prefilter")
				}
			}
		})
	})
}

// --- Pure in-memory scanner engine ---

func BenchmarkScan(b *testing.B) {
	fx := getScanFixtures(b)

	b.Run("Clean", func(b *testing.B) {
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, _ := newCLIScanner(b, eng)
			src := &sliceSource{fragments: fx.cleanFragments}
			warm, err := scanner.Scan(b.Context(), src, nil)
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != 0 || warm.BytesInspected != uint64(fx.cleanBytes) {
				b.Fatalf("warmup mismatch: findings=%d bytes=%d want=0/%d", warm.Findings, warm.BytesInspected, fx.cleanBytes)
			}
			b.ReportAllocs()
			b.SetBytes(fx.cleanBytes)
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), src, nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != uint64(fx.cleanBytes) {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
		})
	})

	b.Run("NearMiss", func(b *testing.B) {
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, _ := newCLIScanner(b, eng)
			src := &sliceSource{fragments: fx.nearMissFragments}
			warm, err := scanner.Scan(b.Context(), src, nil)
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != 0 || warm.BytesInspected != uint64(fx.nearMissBytes) {
				b.Fatalf("warmup mismatch: findings=%d bytes=%d want=0/%d", warm.Findings, warm.BytesInspected, fx.nearMissBytes)
			}
			b.ReportAllocs()
			b.SetBytes(fx.nearMissBytes)
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), src, nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != uint64(fx.nearMissBytes) {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
		})
	})

	b.Run("Detection", func(b *testing.B) {
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			scanner, _ := newCLIScanner(b, eng)
			src := &sliceSource{fragments: fx.detectionFragments}
			rules := make(map[string]int)
			var multipart int
			warm, err := scanner.Scan(b.Context(), src, func(f report.Finding) error {
				rules[f.RuleID]++
				if len(f.ComponentSets) > 0 {
					multipart++
				}
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != fx.detectionExpected || multipart != fx.detectionMultipart {
				b.Fatalf("warmup mismatch: findings=%d (want %d) multipart=%d (want %d) rules=%v",
					warm.Findings, fx.detectionExpected, multipart, fx.detectionMultipart, rules)
			}
			b.ReportAllocs()
			b.SetBytes(fx.detectionBytes)
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), src, nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.detectionExpected || summary.BytesInspected != uint64(fx.detectionBytes) {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
		})
	})

	b.Run("Redact", func(b *testing.B) {
		runWithEngines(b, func(b *testing.B, eng regexp.Engine) {
			cfg := defaultConfig(b)
			redactor, err := redact.New(
				redact.WithConfig(cfg),
				redact.WithRegexEngine(eng),
				redact.WithMaxDecodeDepth(limits.DefaultDecodeDepth),
			)
			if err != nil {
				b.Fatal(err)
			}
			warmOut, err := redactor.String(fx.redactInput)
			if err != nil {
				b.Fatal(err)
			}
			for _, secret := range fx.redactSecrets {
				if strings.Contains(warmOut, secret) {
					b.Fatalf("redactor failed to mask secret prefix %s...", secret[:8])
				}
			}
			wantLen := len(warmOut)
			b.ReportAllocs()
			b.SetBytes(int64(len(fx.redactInput)))
			for b.Loop() {
				out, err := redactor.String(fx.redactInput)
				if err != nil {
					b.Fatal(err)
				}
				if len(out) != wantLen {
					b.Fatalf("redacted length=%d want=%d", len(out), wantLen)
				}
			}
		})
	})
}

// --- Filesystem source + scanner ---

func BenchmarkFS(b *testing.B) {
	b.Run("SmallFiles", func(b *testing.B) {
		fx := getFSSmallFixture(b)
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
			warm, err := scanner.Scan(b.Context(), newSource(), nil)
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != 0 || warm.BytesInspected != fx.totalBytes {
				b.Fatalf("warmup mismatch: findings=%d bytes=%d want=0/%d", warm.Findings, warm.BytesInspected, fx.totalBytes)
			}
			b.ReportAllocs()
			b.SetBytes(int64(fx.totalBytes))
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != fx.totalBytes {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
		})
	})

	b.Run("Throughput", func(b *testing.B) {
		fx := getFSThroughputFixture(b)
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
			warm, err := scanner.Scan(b.Context(), newSource(), nil)
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != 0 || warm.BytesInspected != fx.totalBytes {
				b.Fatalf("warmup mismatch: findings=%d bytes=%d want=0/%d", warm.Findings, warm.BytesInspected, fx.totalBytes)
			}
			b.ReportAllocs()
			b.SetBytes(int64(fx.totalBytes))
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != 0 || summary.BytesInspected != fx.totalBytes {
					b.Fatalf("scan mismatch: findings=%d bytes=%d", summary.Findings, summary.BytesInspected)
				}
			}
		})
	})

	b.Run("MixedTree", func(b *testing.B) {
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
			rules := make(map[string]int)
			warm, err := scanner.Scan(b.Context(), newSource(), func(f report.Finding) error {
				rules[f.RuleID]++
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != fx.expectedFindings || warm.BytesInspected == 0 {
				b.Fatalf("warmup mismatch: findings=%d (want %d) bytes=%d rules=%v",
					warm.Findings, fx.expectedFindings, warm.BytesInspected, rules)
			}
			wantBytes := warm.BytesInspected
			b.ReportAllocs()
			b.SetBytes(int64(wantBytes))
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != wantBytes {
					b.Fatalf("scan mismatch: findings=%d (want %d) bytes=%d (want %d)",
						summary.Findings, fx.expectedFindings, summary.BytesInspected, wantBytes)
				}
			}
		})
	})
}

// --- Git source & combined scan ---

func BenchmarkGit(b *testing.B) {
	fx := getGitFixtures(b)

	b.Run("History", func(b *testing.B) {
		var wantFrags, wantBytes atomic.Int64
		//nolint:exhaustruct // Exercise standard gogit defaults.
		warmSrc := &gogit.Source{
			RepoPath:              fx.repoDir,
			MaxArchiveDepth:       defaultArchiveDepth,
			BuiltinArchiveFormats: true,
		}
		if err := warmSrc.Fragments(b.Context(), func(f sources.Fragment, err error) error {
			if err == nil {
				wantFrags.Add(1)
				wantBytes.Add(int64(len(f.Raw)))
			}
			return err
		}); err != nil {
			b.Fatal(err)
		}
		if wantFrags.Load() == 0 || wantBytes.Load() == 0 {
			b.Fatal("git history fixture yielded no fragments")
		}
		expectedFrags := wantFrags.Load()
		expectedBytes := wantBytes.Load()

		b.ReportAllocs()
		b.SetBytes(expectedBytes)
		for b.Loop() {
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
			if frags.Load() != expectedFrags || nbytes.Load() != expectedBytes {
				b.Fatalf("git history mismatch: frags=%d/%d bytes=%d/%d",
					frags.Load(), expectedFrags, nbytes.Load(), expectedBytes)
			}
		}
	})

	b.Run("Incremental", func(b *testing.B) {
		var wantFrags, wantBytes atomic.Int64
		//nolint:exhaustruct // Exercise standard gogit incremental range defaults.
		warmSrc := &gogit.Source{
			RepoPath:              fx.repoDir,
			Revision:              fx.incrementalRevision,
			MaxArchiveDepth:       defaultArchiveDepth,
			BuiltinArchiveFormats: true,
		}
		if err := warmSrc.Fragments(b.Context(), func(f sources.Fragment, err error) error {
			if err == nil {
				wantFrags.Add(1)
				wantBytes.Add(int64(len(f.Raw)))
			}
			return err
		}); err != nil {
			b.Fatal(err)
		}
		if wantFrags.Load() == 0 || wantBytes.Load() == 0 {
			b.Fatal("git incremental fixture yielded no fragments")
		}
		expectedFrags := wantFrags.Load()
		expectedBytes := wantBytes.Load()

		b.ReportAllocs()
		b.SetBytes(expectedBytes)
		for b.Loop() {
			var frags, nbytes atomic.Int64
			//nolint:exhaustruct // Exercise standard gogit incremental range defaults.
			src := &gogit.Source{
				RepoPath:              fx.repoDir,
				Revision:              fx.incrementalRevision,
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
			if frags.Load() != expectedFrags || nbytes.Load() != expectedBytes {
				b.Fatalf("git incremental mismatch: frags=%d/%d bytes=%d/%d",
					frags.Load(), expectedFrags, nbytes.Load(), expectedBytes)
			}
		}
	})

	b.Run("Objects", func(b *testing.B) {
		var wantFrags, wantBytes atomic.Int64
		//nolint:exhaustruct // Exercise whole-blob pack scanning.
		warmSrc := &gogit.Source{
			RepoPath:              fx.repoDir,
			Include:               []string{"objects"},
			Exclude:               []string{"history"},
			MaxArchiveDepth:       defaultArchiveDepth,
			BuiltinArchiveFormats: true,
		}
		if err := warmSrc.Fragments(b.Context(), func(f sources.Fragment, err error) error {
			if err == nil {
				wantFrags.Add(1)
				wantBytes.Add(int64(len(f.Raw)))
			}
			return err
		}); err != nil {
			b.Fatal(err)
		}
		if wantFrags.Load() == 0 || wantBytes.Load() == 0 {
			b.Fatal("git objects fixture yielded no fragments")
		}
		expectedFrags := wantFrags.Load()
		expectedBytes := wantBytes.Load()

		b.ReportAllocs()
		b.SetBytes(expectedBytes)
		for b.Loop() {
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
			if frags.Load() != expectedFrags || nbytes.Load() != expectedBytes {
				b.Fatalf("git objects mismatch: frags=%d/%d bytes=%d/%d",
					frags.Load(), expectedFrags, nbytes.Load(), expectedBytes)
			}
		}
	})

	b.Run("Combined", func(b *testing.B) {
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
			rules := make(map[string]int)
			warm, err := scanner.Scan(b.Context(), newSource(), func(f report.Finding) error {
				rules[f.RuleID]++
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			if warm.Findings != fx.expectedFindings || warm.BytesInspected == 0 {
				b.Fatalf("warmup mismatch: findings=%d (want %d) bytes=%d rules=%v",
					warm.Findings, fx.expectedFindings, warm.BytesInspected, rules)
			}
			wantBytes := warm.BytesInspected
			b.ReportAllocs()
			b.SetBytes(int64(wantBytes))
			for b.Loop() {
				summary, err := scanner.Scan(b.Context(), newSource(), nil)
				if err != nil {
					b.Fatal(err)
				}
				if summary.Findings != fx.expectedFindings || summary.BytesInspected != wantBytes {
					b.Fatalf("scan mismatch: findings=%d (want %d) bytes=%d (want %d)",
						summary.Findings, fx.expectedFindings, summary.BytesInspected, wantBytes)
				}
			}
		})
	})
}
