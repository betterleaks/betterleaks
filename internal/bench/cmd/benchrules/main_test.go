package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/scan"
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
	noKWUnbounded := analyzeRuleStatic(config.Rule{
		ID:    "no-kw-unbounded",
		Regex: `(?i)[a-z0-9]{40}`,
	}, false)
	if !noKWUnbounded.noKeywords || !noKWUnbounded.unbounded {
		t.Fatalf("expected noKeywords + unbounded for keyword-less rule without exact literal: %+v", noKWUnbounded)
	}

	// A keyword-less rule with a mandatory exact ASCII literal still warns
	// about missing keywords (runs on every fragment) but is narrowed via
	// scan's literalGuard fallback.
	//nolint:exhaustruct // Minimal rule fixture.
	noKWLit := analyzeRuleStatic(config.Rule{
		ID:    "no-kw-lit",
		Regex: `secret_[0-9]{16}`,
	}, false)
	if !noKWLit.noKeywords || noKWLit.unbounded || !strings.Contains(noKWLit.narrowing, "(lit)") {
		t.Fatalf("expected noKeywords + (lit) narrowing for exact-literal rule: %+v", noKWLit)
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

func TestAnalyzeRuleStaticFallbacks(t *testing.T) {
	// Prefix-trimmed keyword fallback (trailing punctuation separated by
	// optional whitespace in the regex).
	//nolint:exhaustruct // Minimal rule fixture.
	prefixInfo := analyzeRuleStatic(config.Rule{
		ID:       "prefix-fallback",
		Regex:    `(?i)tok_key\s{0,4}=\s{0,4}([a-z0-9]{32})`,
		Keywords: []string{"tok_key="},
	}, false)
	if prefixInfo.unbounded || !strings.Contains(prefixInfo.narrowing, "(prefix)") {
		t.Fatalf("expected (prefix) fallback narrowing, got: %+v", prefixInfo)
	}

	// Literal anchor fallback on a real built-in rule whose context keyword
	// ("resend") does not appear inside the token regex ("re_...").
	cfg, err := rulebuilder.Config()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range cfg.Rules {
		if r.ID == "resend-api-key.1" {
			found = true
			info := analyzeRuleStatic(r, true)
			if info.unbounded || !strings.Contains(info.narrowing, "(anchor)") {
				t.Fatalf("expected resend-api-key.1 to use (anchor) fallback narrowing, got: %+v", info)
			}
			for _, w := range info.warnings {
				if strings.Contains(w, "narrowing disabled") {
					t.Fatalf("unexpected unbounded warning for resend-api-key.1: %v", info.warnings)
				}
			}
		}
	}
	if !found {
		t.Fatal("resend-api-key.1 not found in live rules")
	}
}

func TestProbeRuleIgnoresPathGateToExerciseContentRegex(t *testing.T) {
	// A rule with a Path gate that does not match an empty path must still
	// execute its content regex during probeRule.
	//nolint:exhaustruct // Minimal rule fixture.
	gated := config.Rule{
		ID:       "path-gated-heavy",
		Path:     `(?i)\.only-this-extension$`,
		Regex:    `(?i)gatedkw[a-z0-9_=-]{0,200}tail`,
		Keywords: []string{"gatedkw"},
	}
	const sample = "gatedkw_abc123_tail"

	// Confirm the original rule skips ScanString (empty path).
	//nolint:exhaustruct // Minimal config fixture.
	rawScanner, err := scan.New(&config.Config{Rules: []config.Rule{gated}}, scan.WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	if got := rawScanner.ScanString(sample); len(got) != 0 {
		t.Fatalf("expected raw path-gated rule to skip empty path, got %d findings", len(got))
	}

	// Confirm buildProbeConfig removes the path gate so ScanString exercises the content regex.
	probeCfg := buildProbeConfig(gated, map[string]config.Rule{gated.ID: gated})
	if probeCfg.Rules[0].Path != "" {
		t.Fatalf("expected probe config to clear Path, got %q", probeCfg.Rules[0].Path)
	}
	probeScanner, err := scan.New(probeCfg, scan.WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	if got := probeScanner.ScanString(sample); len(got) != 1 {
		t.Fatalf("expected probe config to match content regex on empty path, got %d findings", len(got))
	}

	// Also smoke-check probeRule itself without asserting platform-dependent clock ticks.
	if _, err := probeRule(gated, map[string]config.Rule{gated.ID: gated}); err != nil {
		t.Fatalf("probeRule failed: %v", err)
	}
}
