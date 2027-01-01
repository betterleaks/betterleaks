package realcorpus

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestValid(t *testing.T) {
	repos, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) == 0 {
		t.Fatal("manifest is empty")
	}
	seen := make(map[string]bool)
	tiers := make(map[string]int)
	for _, r := range repos {
		if r.Name == "" || r.URL == "" || r.Description == "" {
			t.Fatalf("incomplete manifest entry: %+v", r)
		}
		if seen[r.Name] {
			t.Fatalf("duplicate repo name %q", r.Name)
		}
		seen[r.Name] = true
		if r.Tier != "small" && r.Tier != "medium" && r.Tier != "big" {
			t.Fatalf("invalid tier %q for %s", r.Tier, r.Name)
		}
		tiers[r.Tier]++
		if len(r.Commit) != 40 || strings.Trim(r.Commit, "0123456789abcdef") != "" {
			t.Fatalf("invalid 40-char lowercase hex commit %q for %s", r.Commit, r.Name)
		}
	}
	for _, tier := range []string{"small", "medium", "big"} {
		if tiers[tier] == 0 {
			t.Fatalf("missing repos in tier %q", tier)
		}
	}
}

func TestSelect(t *testing.T) {
	all, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	small, err := Select(all, "small", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(small) != 3 {
		t.Fatalf("small tier len=%d want 3", len(small))
	}
	medium, err := Select(all, "medium", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(medium) != 4 {
		t.Fatalf("medium tier len=%d want 4", len(medium))
	}
	explicit, err := Select(all, "small", "django,prometheus,django")
	if err != nil {
		t.Fatal(err)
	}
	if len(explicit) != 2 || explicit[0].Name != "django" || explicit[1].Name != "prometheus" {
		t.Fatalf("unexpected explicit selection: %+v", explicit)
	}
	if _, err := Select(all, "huge", ""); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	if _, err := Select(all, "small", "nonexistent"); err == nil {
		t.Fatal("expected error for unknown repo")
	}
}

func TestResolveCacheDirPrecedence(t *testing.T) {
	base := t.TempDir()
	xdgDir := filepath.Join(base, "xdg-test")
	envDir := filepath.Join(base, "env-bench")
	flagDir := filepath.Join(base, "flag-bench")

	t.Setenv("BETTERLEAKS_BENCH_CACHE", "")
	t.Setenv("XDG_CACHE_HOME", xdgDir)
	got, err := ResolveCacheDir("")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdgDir, "betterleaks", "bench-repos"); got != want {
		t.Fatalf("XDG cache=%q want=%q", got, want)
	}

	t.Setenv("BETTERLEAKS_BENCH_CACHE", envDir)
	got, err = ResolveCacheDir("")
	if err != nil {
		t.Fatal(err)
	}
	if got != envDir {
		t.Fatalf("env cache=%q want=%q", got, envDir)
	}

	got, err = ResolveCacheDir(flagDir)
	if err != nil {
		t.Fatal(err)
	}
	if got != flagDir {
		t.Fatalf("flag cache=%q want=%q", got, flagDir)
	}
}
