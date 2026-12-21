package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
)

func TestAnalyzeRuleStatic(t *testing.T) {
	//nolint:exhaustruct // Minimal rule fixture.
	narrowed := analyzeRuleStatic(config.Rule{
		ID:       "sample-token",
		Regex:    `\bsmp_[0-9a-zA-Z]{32}\b`,
		Keywords: []string{"smp_"},
	}, false)
	if narrowed.unbounded || narrowed.noKeywords || len(narrowed.warnings) != 0 {
		t.Fatalf("unexpected static result for clean rule: %+v", narrowed)
	}

	//nolint:exhaustruct // Minimal rule fixture.
	unbounded := analyzeRuleStatic(config.Rule{
		ID:       "bad-rule",
		Regex:    `foo[\s\S]*bar`,
		Keywords: []string{"id"},
	}, false)
	if !unbounded.unbounded {
		t.Fatalf("expected unbounded narrowing warning: %+v", unbounded)
	}
	if len(unbounded.warnings) < 2 {
		t.Fatalf("expected short-keyword and unbounded warnings, got: %v", unbounded.warnings)
	}

	//nolint:exhaustruct // Minimal rule fixture.
	noKW := analyzeRuleStatic(config.Rule{
		ID:    "no-kw",
		Regex: `secret_[0-9]{16}`,
	}, false)
	if !noKW.noKeywords || !noKW.unbounded {
		t.Fatalf("expected noKeywords + unbounded for keyword-less rule: %+v", noKW)
	}
}

func TestMatchesAnyPattern(t *testing.T) {
	patterns := splitPatterns("github-*,aws-access-token")
	if !matchesAnyPattern("github-pat", patterns) {
		t.Fatal("expected glob match")
	}
	if !matchesAnyPattern("aws-access-token", patterns) {
		t.Fatal("expected exact match")
	}
	if matchesAnyPattern("stripe-access-token", patterns) {
		t.Fatal("unexpected match")
	}
}

func TestRunSmokeSpotlightRule(t *testing.T) {
	dir := t.TempDir()
	sample := "api_key = \"CHANGEME\"\npassword = \"${DB_PASSWORD}\"\n# clean code line\n"
	if err := os.WriteFile(filepath.Join(dir, "sample.toml"), []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := run([]string{"-rule", "github-pat,aws-secret-access-key", "-target", dir, "-top", "5"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v\nstderr:\n%s", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"Rule Profiler",
		"Spotlighted Rules",
		"github-pat",
		"aws-secret-access-key",
		"Top",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}
