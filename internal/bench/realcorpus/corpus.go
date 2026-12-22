// Package realcorpus defines the pinned real-world repository manifest and
// cache path helpers shared by benchreal and benchrules.
package realcorpus

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed repos.json
var embeddedManifest []byte

// Repo describes one pinned real-world benchmark repository.
type Repo struct {
	Name        string `json:"name"`
	Tier        string `json:"tier"`
	URL         string `json:"url"`
	Commit      string `json:"commit"`
	Description string `json:"description"`
}

// Load parses the embedded repository manifest.
func Load() ([]Repo, error) {
	var repos []Repo
	if err := json.Unmarshal(embeddedManifest, &repos); err != nil {
		return nil, fmt.Errorf("parse embedded repos.json: %w", err)
	}
	return repos, nil
}

// ResolveCacheDir resolves the local cache directory for prepared real-world
// benchmark repositories.
//
// Precedence: explicit override -> BETTERLEAKS_BENCH_CACHE ->
// $XDG_CACHE_HOME/betterleaks/bench-repos -> os.UserCacheDir()/betterleaks/bench-repos.
func ResolveCacheDir(override string) (string, error) {
	if override != "" {
		return filepath.Abs(override)
	}
	if env := strings.TrimSpace(os.Getenv("BETTERLEAKS_BENCH_CACHE")); env != "" {
		return filepath.Abs(env)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "betterleaks", "bench-repos"), nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache dir: %w", err)
	}
	return filepath.Join(base, "betterleaks", "bench-repos"), nil
}

// Select filters repositories by explicit names (if reposCSV is non-empty) or
// by tier(s): small, medium, big, or all.
func Select(all []Repo, tier, reposCSV string) ([]Repo, error) {
	if strings.TrimSpace(reposCSV) != "" {
		byName := make(map[string]Repo, len(all))
		for _, r := range all {
			byName[r.Name] = r
		}
		var selected []Repo
		seen := make(map[string]bool)
		for _, raw := range strings.FieldsFunc(reposCSV, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			spec, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("unknown repository %q (run `make bench-real-list` to see available repos)", name)
			}
			if !seen[name] {
				seen[name] = true
				selected = append(selected, spec)
			}
		}
		if len(selected) == 0 {
			return nil, errors.New("no repositories selected")
		}
		return selected, nil
	}

	tiers := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(tier)), func(r rune) bool { return r == ',' || r == ' ' })
	if len(tiers) == 0 {
		tiers = []string{"small"}
	}
	want := make(map[string]bool, len(tiers))
	for _, t := range tiers {
		switch t {
		case "small", "medium", "big":
			want[t] = true
		case "all":
			want["small"] = true
			want["medium"] = true
			want["big"] = true
		default:
			return nil, fmt.Errorf("unknown tier %q (expected small, medium, big, or all)", t)
		}
	}

	var selected []Repo
	for _, r := range all {
		if want[r.Tier] {
			selected = append(selected, r)
		}
	}
	return selected, nil
}

// ParseModes validates a comma-separated list of CLI scan modes ("fs", "git").
func ParseModes(csv string) ([]string, error) {
	var modes []string
	seen := make(map[string]bool)
	for _, raw := range strings.Split(csv, ",") {
		m := strings.ToLower(strings.TrimSpace(raw))
		if m == "" {
			continue
		}
		if m != "fs" && m != "git" {
			return nil, fmt.Errorf("unknown scan mode %q (expected fs or git)", m)
		}
		if !seen[m] {
			seen[m] = true
			modes = append(modes, m)
		}
	}
	if len(modes) == 0 {
		return nil, errors.New("at least one scan mode (fs, git) is required")
	}
	return modes, nil
}
