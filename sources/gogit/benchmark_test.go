//nolint:exhaustruct // Exercise the source with its public defaults.
package gogit_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
)

// BenchmarkFragments measures the entire Git source, including tree decoding,
// rename scoring and patches, without the detector or report writer.
func BenchmarkFragments(b *testing.B) {
	path := os.Getenv("BETTERLEAKS_GIT_BENCH_REPO")
	if path == "" {
		b.Skip("set BETTERLEAKS_GIT_BENCH_REPO to an existing repository")
	}
	b.ReportAllocs()
	for b.Loop() {
		var fragments, bytes atomic.Int64
		s := &gogit.Source{RepoPath: path}
		err := s.Fragments(b.Context(), func(f sources.Fragment, err error) error {
			if err == nil {
				fragments.Add(1)
				bytes.Add(int64(len(f.Raw)))
			}
			return err
		})
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(fragments.Load()), "fragments/op")
		b.ReportMetric(float64(bytes.Load()), "content-bytes/op")
	}
}

// BenchmarkRepositoryConfig measures opening a repository with many tracked
// branches to catch quadratic config parsing without requiring Git or objects.
func BenchmarkRepositoryConfig(b *testing.B) {
	for _, count := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			repo := b.TempDir()
			for _, dir := range []string{"objects", "refs/heads"} {
				if err := os.MkdirAll(filepath.Join(repo, ".git", dir), 0700); err != nil {
					b.Fatal(err)
				}
			}
			var cfg strings.Builder
			cfg.WriteString("[core]\nrepositoryformatversion = 0\n")
			for n := range count {
				fmt.Fprintf(&cfg, "[branch \"branch%d\"]\nremote = origin\nmerge = refs/heads/main\n", n)
			}
			for name, data := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": cfg.String()} {
				if err := os.WriteFile(filepath.Join(repo, ".git", name), []byte(data), 0600); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				s := &gogit.Source{RepoPath: repo}
				if err := s.Fragments(b.Context(), func(_ sources.Fragment, err error) error { return err }); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
