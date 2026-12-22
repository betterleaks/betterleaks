// Command benchrules profiles detection rules for performance regressions:
//  1. Static analysis: keyword hygiene, regexspan narrowing bounds, compile time.
//  2. Adversarial per-rule probe: exercises spotlighted rules (explicit -rule or
//     git-modified rules/) on worst-case 64 KB single-line and multiline inputs
//     under both re2 and stdlib, catching slow regexes even at 0 corpus hits.
//  3. Corpus profiling: runs ruletiming.Collector across either the zero-setup
//     offline corpus or cached real repositories / custom local paths.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/bench/realcorpus"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/internal/ruletiming"
	blregexp "github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	_ "github.com/betterleaks/betterleaks/v2/rules"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

const (
	defaultArchiveDepth   = 8
	maxOfflineFileBytes   = 512 << 10
	probeSizeBytes        = 64 << 10
	probeMinIterations    = 5
	probeMaxIterations    = 1024
	probeTimeBudget       = 15 * time.Millisecond
	warnRE2ProbeThreshold = 1 * time.Millisecond
	warnStdProbeThreshold = 5 * time.Millisecond
	warnStdRatioThreshold = 10.0
	warnCorpusSharePct    = 5.0
)

var broadKeywords = map[string]bool{
	"access":   true,
	"api":      true,
	"app":      true,
	"auth":     true,
	"bearer":   true,
	"client":   true,
	"host":     true,
	"id":       true,
	"key":      true,
	"pass":     true,
	"password": true,
	"port":     true,
	"secret":   true,
	"token":    true,
	"url":      true,
	"user":     true,
}

type options struct {
	ruleFilter string
	baseRef    string
	configPath string
	engineName string
	topN       int
	tier       string
	reposCSV   string
	targetPath string
	modesCSV   string
	cacheDir   string
	jobs       int
	probeAll   bool
}

type staticInfo struct {
	ruleID         string
	sourceFile     string
	hasRegex       bool
	keywordCount   int
	keywordSummary string
	narrowing      string
	unbounded      bool
	noKeywords     bool
	warnings       []string
}

type probeResult struct {
	compileRE2 time.Duration
	compileStd time.Duration
	oneLineRE2 time.Duration
	oneLineStd time.Duration
	multiRE2   time.Duration
	multiStd   time.Duration
	warnings   []string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "benchrules: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	var opt options
	fs := flag.NewFlagSet("benchrules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opt.ruleFilter, "rule", "", "Comma-separated rule IDs or globs to spotlight and probe (default: auto-detect changed rules/ vs -base)")
	fs.StringVar(&opt.baseRef, "base", "main", "Git ref used to auto-detect added or modified rules/")
	fs.StringVar(&opt.configPath, "config", "", "Custom TOML config path (default: live rules/ registry)")
	fs.StringVar(&opt.engineName, "engine", "re2", "Corpus profiling regex engine: re2 or stdlib")
	fs.IntVar(&opt.topN, "top", 20, "Number of slowest rules to print from corpus profiling (0 = all)")
	fs.StringVar(&opt.tier, "tier", "", "Optional real-repo tier to profile: small, medium, big, or all")
	fs.StringVar(&opt.reposCSV, "repos", "", "Optional comma-separated real repo names to profile (overrides -tier)")
	fs.StringVar(&opt.targetPath, "target", "", "Optional local file, directory, or git repository path to profile")
	fs.StringVar(&opt.modesCSV, "modes", "fs", "Scan modes for -tier/-repos/-target: fs, git, or fs,git")
	fs.StringVar(&opt.cacheDir, "cache", "", "Benchmark repository cache directory (used with -tier/-repos)")
	fs.IntVar(&opt.jobs, "jobs", 1, "Scanner worker count during corpus profiling (1 avoids ruletiming lock contention)")
	fs.BoolVar(&opt.probeAll, "probe-all", false, "Run the 64 KB adversarial probe across every rule in the config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opt.jobs < 1 {
		return fmt.Errorf("jobs must be >= 1 (got %d)", opt.jobs)
	}
	eng, err := parseEngine(opt.engineName)
	if err != nil {
		return err
	}

	cfg, cfgLabel, liveRules, err := loadConfig(opt.configPath)
	if err != nil {
		return err
	}

	repoRoot, _ := gitTopLevel(".")

	// 1. Static analysis for every rule.
	staticByID := make(map[string]staticInfo, len(cfg.Rules))
	var regexRules, boundedRules, unboundedRules, noKeywordRules int
	for _, r := range cfg.Rules {
		info := analyzeRuleStatic(r, liveRules)
		staticByID[r.ID] = info
		if info.hasRegex {
			regexRules++
			if info.unbounded {
				unboundedRules++
			} else {
				boundedRules++
			}
			if info.noKeywords {
				noKeywordRules++
			}
		}
	}

	// 2. Determine spotlighted rules (explicit -rule, -probe-all, or auto-detected changed rules/).
	spotlight, spotlightReason, err := selectSpotlightRules(cfg.Rules, opt, liveRules, repoRoot)
	if err != nil {
		return err
	}
	spotlightSet := make(map[string]bool, len(spotlight))
	for _, r := range spotlight {
		spotlightSet[r.ID] = true
	}

	// 3. Adversarial 64 KB single-line + multiline probe for spotlighted rules (re2 + stdlib).
	probes := make(map[string]probeResult, len(spotlight))
	if len(spotlight) > 0 {
		fmt.Fprintf(stderr, "Probing %d rule(s) on 64 KB single-line and multiline near-miss fixtures (re2 + stdlib)...\n", len(spotlight))
		rulesByID := make(map[string]config.Rule, len(cfg.Rules))
		for _, r := range cfg.Rules {
			rulesByID[r.ID] = r
		}
		for _, r := range spotlight {
			pr, probeErr := probeRule(r, rulesByID)
			if probeErr != nil {
				return fmt.Errorf("probe rule %s: %w", r.ID, probeErr)
			}
			probes[r.ID] = pr
		}
	}

	// 4. Corpus profiling via ruletiming.Collector.
	corpusDesc, corpusSources, err := buildCorpusSources(opt, repoRoot, cfg, eng)
	if err != nil {
		return err
	}

	fmt.Fprintf(stderr, "Profiling %d rules against %s (engine=%s, workers=%d)...\n", len(cfg.Rules), corpusDesc, opt.engineName, opt.jobs)
	collector := ruletiming.NewCollector()
	scanner, err := scan.New(cfg,
		scan.WithRegexEngine(eng),
		scan.WithWorkers(opt.jobs),
		scan.WithMaxDecodeDepth(limits.DefaultDecodeDepth),
	)
	if err != nil {
		return fmt.Errorf("create scanner: %w", err)
	}

	ctx := ruletiming.WithCollector(context.Background(), collector)
	scanStart := time.Now()
	var totalBytes uint64
	var totalFindings int
	for _, src := range corpusSources {
		summary, scanErr := scanner.Scan(ctx, src, nil)
		if scanErr != nil {
			return fmt.Errorf("scan corpus: %w", scanErr)
		}
		totalBytes += summary.BytesInspected
		totalFindings += summary.Findings
	}
	wallElapsed := time.Since(scanStart)

	snapshot := collector.Snapshot()
	var totalRuleTime time.Duration
	rankByID := make(map[string]int, len(snapshot))
	timingByID := make(map[string]ruletiming.Timing, len(snapshot))
	for i, t := range snapshot {
		totalRuleTime += t.Total
		rankByID[t.RuleID] = i + 1
		timingByID[t.RuleID] = t
	}

	// 5. Render report.
	fmt.Fprintf(stdout, "Rule Profiler\n")
	fmt.Fprintf(stdout, "  Config:  %s (%d rules: %d regex, %d narrowed, %d unbounded, %d no-keywords)\n",
		cfgLabel, len(cfg.Rules), regexRules, boundedRules, unboundedRules, noKeywordRules)
	fmt.Fprintf(stdout, "  Corpus:  %s (%.2f MB scanned, %d findings, %s wall, engine=%s, workers=%d)\n\n",
		corpusDesc, float64(totalBytes)/1e6, totalFindings, wallElapsed.Round(time.Millisecond), opt.engineName, opt.jobs)

	if len(spotlight) > 0 {
		fmt.Fprintf(stdout, "Spotlighted Rules (%s)\n\n", spotlightReason)
		writeSpotlightTable(stdout, spotlight, staticByID, probes, timingByID, rankByID, totalRuleTime)
		fmt.Fprintln(stdout)
	}

	limit := opt.topN
	if limit <= 0 || limit > len(snapshot) {
		limit = len(snapshot)
	}
	fmt.Fprintf(stdout, "Top %d Slowest Rules (%d timed, %s total rule time)\n\n",
		limit, len(snapshot), formatDuration(totalRuleTime))
	writeCorpusTable(stdout, snapshot[:limit], staticByID, spotlightSet, totalRuleTime)

	return nil
}

func parseEngine(name string) (blregexp.Engine, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "re2":
		return re2.RE2{}, nil
	case "stdlib":
		return blregexp.Stdlib{}, nil
	default:
		return nil, fmt.Errorf("unknown engine %q (expected re2 or stdlib)", name)
	}
}

func loadConfig(configPath string) (*config.Config, string, bool, error) {
	if strings.TrimSpace(configPath) != "" {
		cfg, err := config.LoadFile(configPath)
		if err != nil {
			return nil, "", false, fmt.Errorf("load config %q: %w", configPath, err)
		}
		return cfg, configPath, false, nil
	}
	cfg, err := rulebuilder.Config()
	if err != nil {
		return nil, "", false, fmt.Errorf("load live rules/: %w", err)
	}
	return cfg, "live rules/", true, nil
}

func analyzeRuleStatic(r config.Rule, liveRules bool) staticInfo {
	var info staticInfo
	info.ruleID = r.ID
	if liveRules {
		info.sourceFile = rulebuilder.File(r.ID)
	}
	info.hasRegex = r.Regex != ""
	info.keywordCount = len(r.Keywords)

	if !info.hasRegex {
		info.narrowing = "path-only"
		info.keywordSummary = "-"
		return info
	}

	if len(r.Keywords) == 0 {
		info.noKeywords = true
		if r.SkipReport {
			info.keywordSummary = "(component)"
		} else {
			info.keywordSummary = "NONE"
			info.warnings = append(info.warnings, "no keywords configured (rule runs on every fragment)")
		}
	} else {
		preview := r.Keywords[0]
		if len(r.Keywords) > 1 {
			info.keywordSummary = fmt.Sprintf("%d (%s,+%d)", len(r.Keywords), truncate(preview, 10), len(r.Keywords)-1)
		} else {
			info.keywordSummary = fmt.Sprintf("1 (%s)", truncate(preview, 14))
		}
		for _, kw := range r.Keywords {
			lower := strings.ToLower(kw)
			if len(kw) <= 2 {
				info.warnings = append(info.warnings, fmt.Sprintf("very short keyword %q (high false-trigger rate)", kw))
			} else if broadKeywords[lower] {
				info.warnings = append(info.warnings, fmt.Sprintf("broad keyword %q (check corpus hit count)", kw))
			}
		}
	}

	parsed, err := syntax.Parse(r.Regex, syntax.Perl)
	if err != nil {
		info.unbounded = true
		info.narrowing = "PARSE-ERR"
		info.warnings = append(info.warnings, fmt.Sprintf("regex parse error: %v", err))
		return info
	}
	plan, strategy := resolveNarrowingPlan(parsed, r.Keywords)
	if plan == nil {
		if r.SkipReport {
			info.narrowing = "component"
		} else {
			info.unbounded = true
			info.narrowing = "UNBOUNDED"
			info.warnings = append(info.warnings, "regexspan narrowing disabled (scans full fragment on every keyword hit)")
		}
		if r.Path != "" {
			info.narrowing += " +path"
		}
		return info
	}
	info.narrowing = formatPlan(plan)
	if strategy != "" {
		info.narrowing += " (" + strategy + ")"
	}
	if r.SkipReport {
		info.narrowing += " (comp)"
	}
	if r.Path != "" {
		info.narrowing += " +path"
	}
	return info
}

// resolveNarrowingPlan mirrors scan/scanner.go's narrowing fallback sequence:
// direct keyword windows -> punctuation-trimmed keyword prefix windows ->
// regex literal anchor windows -> exact mandatory literal guard windows.
func resolveNarrowingPlan(re *syntax.Regexp, keywords []string) (*regexspan.Plan, string) {
	if plan := regexspan.Compile(re, keywords); plan != nil {
		return plan, ""
	}
	if plan := compilePrefixWindows(re, keywords); plan != nil {
		return plan, "prefix"
	}
	if plan := compileLiteralWindows(re, keywords); plan != nil {
		return plan, "anchor"
	}
	if lit, before, after := regexspan.RequiredExactLiteral(re); len(lit) >= 2 {
		if plan := regexspan.MeasurePlan(before, after); plan != nil {
			return plan, "lit"
		}
	}
	return nil, ""
}

func compilePrefixWindows(re *syntax.Regexp, keywords []string) *regexspan.Plan {
	prefixes := make([]string, len(keywords))
	changed := false
	for i, keyword := range keywords {
		prefixes[i] = strings.TrimRightFunc(keyword, func(r rune) bool {
			return r < 128 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		})
		changed = changed || prefixes[i] != keyword
	}
	if !changed {
		return nil
	}
	return regexspan.Compile(re, prefixes)
}

func compileLiteralWindows(re *syntax.Regexp, keywords []string) *regexspan.Plan {
	if len(keywords) == 0 {
		return nil
	}
	anchors := regexspan.Anchors(re)
	if anchors == nil {
		return nil
	}
	return regexspan.Compile(re, anchors)
}

func formatPlan(p *regexspan.Plan) string {
	var left, right string
	if p.Before >= 0 {
		left = fmt.Sprintf("-%dB", p.Before)
	} else {
		left = fmt.Sprintf("-%dL", p.BeforeNewlines)
	}
	if p.After >= 0 {
		right = fmt.Sprintf("+%dB", p.After)
	} else {
		right = fmt.Sprintf("+%dL", p.Newlines)
	}
	s := left + "/" + right
	if p.RequiredByte != 0 || len(p.RequiredExact) > 0 || len(p.RequiredFolded) > 0 {
		s += " +guard"
	}
	return s
}

func selectSpotlightRules(rules []config.Rule, opt options, liveRules bool, repoRoot string) ([]config.Rule, string, error) {
	if opt.probeAll {
		var out []config.Rule
		for _, r := range rules {
			if r.Regex != "" {
				out = append(out, r)
			}
		}
		return out, "all regex rules (-probe-all)", nil
	}

	if strings.TrimSpace(opt.ruleFilter) != "" {
		patterns := splitPatterns(opt.ruleFilter)
		var out []config.Rule
		for _, r := range rules {
			if matchesAnyPattern(r.ID, patterns) {
				out = append(out, r)
			}
		}
		if len(out) == 0 {
			return nil, "", fmt.Errorf("no rules matched -rule=%q", opt.ruleFilter)
		}
		return out, "matched -rule=" + opt.ruleFilter, nil
	}

	if !liveRules || repoRoot == "" {
		return nil, "", nil
	}

	changedFiles := detectChangedRuleFiles(repoRoot, opt.baseRef)
	if len(changedFiles) == 0 {
		return nil, "", nil
	}
	fileSet := make(map[string]bool, len(changedFiles))
	for _, f := range changedFiles {
		fileSet[filepath.ToSlash(f)] = true
	}
	var out []config.Rule
	for _, r := range rules {
		src := filepath.ToSlash(rulebuilder.File(r.ID))
		if fileSet[src] {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, "", nil
	}
	return out, fmt.Sprintf("changed vs %s: %s", opt.baseRef, strings.Join(changedFiles, ", ")), nil
}

func splitPatterns(csv string) []string {
	var out []string
	for _, raw := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if raw != "" {
			out = append(out, raw)
		}
	}
	return out
}

func matchesAnyPattern(id string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == id {
			return true
		}
		if ok, err := path.Match(pat, id); err == nil && ok {
			return true
		}
	}
	return false
}

func detectChangedRuleFiles(repoRoot, baseRef string) []string {
	seen := make(map[string]bool)
	addFromCmd := func(args ...string) {
		out, err := gitCommandOutput(repoRoot, args...)
		if err != nil {
			return
		}
		for _, line := range strings.Split(out, "\n") {
			f := filepath.ToSlash(strings.TrimSpace(line))
			if strings.HasPrefix(f, "rules/") && strings.HasSuffix(f, ".go") && !strings.HasSuffix(f, "_test.go") {
				seen[f] = true
			}
		}
	}
	// Include both committed branch diffs against baseRef and uncommitted/untracked edits.
	addFromCmd("diff", "--name-only", baseRef, "--", "rules/")
	addFromCmd("diff", "--name-only", "--", "rules/")
	addFromCmd("diff", "--name-only", "--cached", "--", "rules/")
	addFromCmd("ls-files", "--others", "--exclude-standard", "--", "rules/")

	files := make([]string, 0, len(seen))
	for f := range seen {
		files = append(files, f)
	}
	sort.Strings(files)
	return files
}

// --- Adversarial per-rule probe ---

func buildProbeConfig(rule config.Rule, allByID map[string]config.Rule) *config.Config {
	// Include target rule and any direct component dependencies.
	subRules := []config.Rule{rule}
	added := map[string]bool{rule.ID: true}
	for _, comp := range rule.Components {
		if added[comp.RuleID] {
			continue
		}
		if dep, ok := allByID[comp.RuleID]; ok {
			subRules = append(subRules, dep)
			added[comp.RuleID] = true
		}
	}
	// If probing a standalone SkipReport component rule, unset SkipReport in the
	// isolated probe config so its regex + filter actually executes. Clear Tests
	// (so component-only assertions don't reject the config) and Path (so
	// path-gated rules still exercise their content regex on the 64 KB probe).
	if subRules[0].SkipReport {
		subRules[0].SkipReport = false
	}
	for i := range subRules {
		subRules[i].Tests = nil
		subRules[i].Path = ""
	}
	//nolint:exhaustruct // Minimal config for isolated single-rule probing.
	return &config.Config{Rules: subRules}
}

func probeRule(rule config.Rule, allByID map[string]config.Rule) (probeResult, error) {
	var res probeResult
	if rule.Regex == "" {
		return res, nil
	}

	subCfg := buildProbeConfig(rule, allByID)

	oneLine := buildSingleLineProbe(rule.Keywords, probeSizeBytes)
	multiLine := buildMultiLineProbe(rule.Keywords, probeSizeBytes)

	var err error
	res.compileRE2, res.oneLineRE2, res.multiRE2, err = runEngineProbe(subCfg, re2.RE2{}, oneLine, multiLine)
	if err != nil {
		return res, err
	}
	res.compileStd, res.oneLineStd, res.multiStd, err = runEngineProbe(subCfg, blregexp.Stdlib{}, oneLine, multiLine)
	if err != nil {
		return res, err
	}

	worstRE2 := max(res.oneLineRE2, res.multiRE2)
	worstStd := max(res.oneLineStd, res.multiStd)
	if worstRE2 > warnRE2ProbeThreshold {
		res.warnings = append(res.warnings, fmt.Sprintf("slow re2 64KB probe (%s > %s)", formatDuration(worstRE2), warnRE2ProbeThreshold))
	}
	if worstStd > warnStdProbeThreshold {
		res.warnings = append(res.warnings, fmt.Sprintf("slow stdlib 64KB probe (%s > %s)", formatDuration(worstStd), warnStdProbeThreshold))
	} else if worstRE2 > 0 && float64(worstStd)/float64(worstRE2) >= warnStdRatioThreshold && worstStd > 500*time.Microsecond {
		res.warnings = append(res.warnings, fmt.Sprintf("stdlib is %.1fx slower than re2 on 64KB probe (%s vs %s)",
			float64(worstStd)/float64(worstRE2), formatDuration(worstStd), formatDuration(worstRE2)))
	}
	return res, nil
}

func runEngineProbe(cfg *config.Config, eng blregexp.Engine, oneLine, multiLine string) (time.Duration, time.Duration, time.Duration, error) {
	compileStart := time.Now()
	scanner, err := scan.New(cfg,
		scan.WithRegexEngine(eng),
		scan.WithWorkers(1),
		scan.WithMaxDecodeDepth(0),
		scan.WithPrecompile(),
	)
	compileDur := time.Since(compileStart)
	if err != nil {
		return 0, 0, 0, err
	}
	oneDur := measureMedianScan(scanner, oneLine)
	multiDur := measureMedianScan(scanner, multiLine)
	return compileDur, oneDur, multiDur, nil
}

func measureMedianScan(scanner *scan.Scanner, input string) time.Duration {
	// Warm up once before timing.
	_ = scanner.ScanString(input)

	// Measure batched samples so fast rules remain measurable even on systems
	// with coarse monotonic clocks (e.g. Windows).
	const batchTarget = 2 * time.Millisecond
	samples := make([]time.Duration, 0, probeMinIterations)
	budgetStart := time.Now()
	for len(samples) < probeMinIterations {
		start := time.Now()
		iters := 0
		var elapsed time.Duration
		for iters < probeMaxIterations {
			_ = scanner.ScanString(input)
			iters++
			elapsed = time.Since(start)
			if elapsed >= batchTarget {
				break
			}
		}
		samples = append(samples, elapsed/time.Duration(iters))
		if len(samples) >= 3 && time.Since(budgetStart) >= probeTimeBudget {
			break
		}
	}
	slices.Sort(samples)
	return samples[len(samples)/2]
}

func buildSingleLineProbe(keywords []string, totalBytes int) string {
	kws := keywords
	if len(kws) == 0 {
		kws = []string{"token", "secret", "api_key"}
	}
	const injections = 8
	chunkLen := max(totalBytes/injections, 256)
	filler := `{"module":"payments","version":"2.4.1","checksum":"0123456789abcdef0123456789abcdef","payload":"abcdefghijklmnop_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"},`
	var sb strings.Builder
	sb.Grow(totalBytes + 512)
	for i := range injections {
		kw := kws[i%len(kws)]
		fmt.Fprintf(&sb, `"%s_cfg_%d":"%s_example_000000000000000000000000000000000000",`, kw, i, kw)
		target := (i + 1) * chunkLen
		for sb.Len() < target {
			sb.WriteString(filler)
		}
	}
	s := sb.String()
	if len(s) > totalBytes {
		return s[:totalBytes]
	}
	return s
}

func buildMultiLineProbe(keywords []string, totalBytes int) string {
	kws := keywords
	if len(kws) == 0 {
		kws = []string{"token", "secret", "api_key"}
	}
	const injections = 16
	chunkLen := max(totalBytes/injections, 256)
	var sb strings.Builder
	sb.Grow(totalBytes + 512)
	lineNo := 0
	for i := range injections {
		kw := kws[i%len(kws)]
		fmt.Fprintf(&sb, "%s_endpoint = \"https://api.example.invalid/v2/%s/%04d\"\n", kw, kw, i)
		fmt.Fprintf(&sb, "%s_value = \"%s_placeholder_0000000000000000000000000000\"\n", kw, kw)
		target := (i + 1) * chunkLen
		for sb.Len() < target {
			fmt.Fprintf(&sb, "func worker%04d(id int) int { return (id + %d) * 7 } // ordinary source line without secrets\n", lineNo, lineNo%31)
			lineNo++
		}
	}
	s := sb.String()
	if len(s) > totalBytes {
		return s[:totalBytes]
	}
	return s
}

// --- Corpus sources ---

type fragmentListSource struct {
	fragments []sources.Fragment
}

func (s *fragmentListSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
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

func buildCorpusSources(opt options, repoRoot string, cfg *config.Config, eng blregexp.Engine) (string, []sources.Source, error) {
	//nolint:exhaustruct // Only RegexEngine is needed for the default prefilter.
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{
		RegexEngine: eng,
	})
	if err != nil {
		return "", nil, fmt.Errorf("compile prefilter: %w", err)
	}

	if opt.targetPath != "" {
		modes, err := realcorpus.ParseModes(opt.modesCSV)
		if err != nil {
			return "", nil, err
		}
		var srcs []sources.Source
		var labels []string
		for _, mode := range modes {
			s, err := sourceForPath(opt.targetPath, mode, skip)
			if err != nil {
				return "", nil, err
			}
			srcs = append(srcs, s)
			labels = append(labels, opt.targetPath+" ("+mode+")")
		}
		return strings.Join(labels, ", "), srcs, nil
	}

	if opt.tier != "" || opt.reposCSV != "" {
		all, err := realcorpus.Load()
		if err != nil {
			return "", nil, err
		}
		selected, err := realcorpus.Select(all, opt.tier, opt.reposCSV)
		if err != nil {
			return "", nil, err
		}
		modes, err := realcorpus.ParseModes(opt.modesCSV)
		if err != nil {
			return "", nil, err
		}
		cacheDir, err := realcorpus.ResolveCacheDir(opt.cacheDir)
		if err != nil {
			return "", nil, err
		}
		var srcs []sources.Source
		var labels []string
		var missing []string
		for _, r := range selected {
			dir := filepath.Join(cacheDir, r.Name)
			if _, statErr := os.Stat(filepath.Join(dir, ".git")); statErr != nil {
				missing = append(missing, r.Name)
				continue
			}
			for _, mode := range modes {
				s, err := sourceForPath(dir, mode, skip)
				if err != nil {
					return "", nil, err
				}
				srcs = append(srcs, s)
				labels = append(labels, r.Name+"/"+mode)
			}
		}
		if len(missing) > 0 {
			tierHint := opt.tier
			if tierHint == "" {
				tierHint = "small"
			}
			return "", nil, fmt.Errorf("missing cached benchmark repo(s) in %s: %s\nprepare them with: make bench-real-prep TIER=%s",
				cacheDir, strings.Join(missing, ", "), tierHint)
		}
		return "real repos [" + strings.Join(labels, ", ") + "]", srcs, nil
	}

	// Default: offline corpus (repo tracked non-rule source files + synthetic stress mix).
	frags, fileCount, err := buildOfflineCorpus(repoRoot, skip)
	if err != nil {
		return "", nil, err
	}
	desc := fmt.Sprintf("offline corpus (%d tracked files excl. rules/ + synthetic near-miss & minified mix)", fileCount)
	return desc, []sources.Source{&fragmentListSource{fragments: frags}}, nil
}

func sourceForPath(target, mode string, skip sources.PrefilterFunc) (sources.Source, error) {
	switch mode {
	case "fs":
		//nolint:exhaustruct // Match CLI filesystem defaults.
		return &filesystem.Files{
			Path:                  target,
			Prefilter:             skip,
			MaxArchiveDepth:       defaultArchiveDepth,
			BuiltinArchiveFormats: true,
		}, nil
	case "git":
		//nolint:exhaustruct // Match CLI git defaults.
		return &gogit.Source{
			RepoPath:              target,
			Prefilter:             skip,
			MaxArchiveDepth:       defaultArchiveDepth,
			BuiltinArchiveFormats: true,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported mode %q", mode)
	}
}

func buildOfflineCorpus(repoRoot string, skip sources.PrefilterFunc) ([]sources.Fragment, int, error) {
	var frags []sources.Fragment
	fileCount := 0

	if repoRoot != "" {
		out, err := gitCommandOutput(repoRoot, "ls-files")
		if err == nil {
			for _, rel := range strings.Split(out, "\n") {
				rel = filepath.ToSlash(strings.TrimSpace(rel))
				if rel == "" || shouldExcludeRepoFile(rel) {
					continue
				}
				attrs := map[string]string{sources.AttrPath: rel}
				if skip != nil && skip(attrs) {
					continue
				}
				abs := filepath.Join(repoRoot, filepath.FromSlash(rel))
				info, statErr := os.Stat(abs)
				if statErr != nil || info.IsDir() || info.Size() == 0 || info.Size() > maxOfflineFileBytes {
					continue
				}
				raw, readErr := os.ReadFile(abs)
				if readErr != nil || looksBinary(raw) {
					continue
				}
				frags = append(frags, sources.Fragment{
					Raw:               string(raw),
					StartLine:         1,
					StartColumnOffset: 0,
					Attributes:        attrs,
				})
				fileCount++
			}
		}
	}

	// Append synthetic stress fragments covering near-misses, minified JS/JSON, and logs.
	for i := range 12 {
		var sb strings.Builder
		sb.Grow(32 * 1024)
		for j := range 24 {
			encoded := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("service=edge-%04d region=us-west-2 mode=ro", i*24+j)))
			fmt.Fprintf(&sb, "service = \"api-gateway-%04d\"\n", i*24+j)
			sb.WriteString("github_token = \"ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n")
			sb.WriteString("aws_access_key_id = \"AKIAIOSFODNN7EXAMPLE\"\n")
			sb.WriteString("api_key = \"CHANGEME\"\n")
			sb.WriteString("password = \"${DB_PASSWORD}\"\n")
			sb.WriteString("client_secret = \"0000000000000000000000000000000000000000\"\n")
			sb.WriteString("authorization = \"Bearer ${ACCESS_TOKEN}\"\n")
			fmt.Fprintf(&sb, "encoded_meta = %q\ncommit_sha = \"%040x\"\n\n", encoded, uint64(i*100+j+1)*0x123456789abcdef)
		}
		frags = append(frags, sources.Fragment{
			Raw:               sb.String(),
			StartLine:         1,
			StartColumnOffset: 0,
			Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("synthetic/near_miss_%02d.toml", i)},
		})
	}
	for i := range 4 {
		frags = append(frags, sources.Fragment{
			Raw:               buildSingleLineProbe([]string{"api", "token", "secret", "key", "auth", "client", "password", "bearer"}, probeSizeBytes),
			StartLine:         1,
			StartColumnOffset: 0,
			Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("synthetic/bundle_%02d.js", i)},
		})
	}
	for i := range 8 {
		var sb strings.Builder
		sb.Grow(128 * 1024)
		for l := range 1200 {
			fmt.Fprintf(&sb, "2026-12-21T10:%02d:%02d.%03dZ INFO worker=%02d req=%08d status=200 route=/v2/resources/%d\n",
				(i+l/60)%60, l%60, (i*17+l)%1000, i, i*10000+l, l%500)
		}
		frags = append(frags, sources.Fragment{
			Raw:               sb.String(),
			StartLine:         1,
			StartColumnOffset: 0,
			Attributes:        map[string]string{sources.AttrPath: fmt.Sprintf("synthetic/app_%02d.log", i)},
		})
	}

	return frags, fileCount, nil
}

func shouldExcludeRepoFile(rel string) bool {
	if strings.HasPrefix(rel, "rules/") ||
		strings.HasPrefix(rel, "testdata/") ||
		strings.HasPrefix(rel, "docs/assets/") ||
		rel == "config/betterleaks.toml" {
		return true
	}
	return false
}

func looksBinary(data []byte) bool {
	limit := min(len(data), 1024)
	return bytes.IndexByte(data[:limit], 0) >= 0
}

// --- Formatting ---

func writeSpotlightTable(
	w io.Writer,
	rules []config.Rule,
	staticByID map[string]staticInfo,
	probes map[string]probeResult,
	timingByID map[string]ruletiming.Timing,
	rankByID map[string]int,
	totalRuleTime time.Duration,
) {
	idWidth := len("RULE ID")
	kwWidth := len("KEYWORDS")
	winWidth := len("WINDOW")
	for _, r := range rules {
		info := staticByID[r.ID]
		idWidth = max(idWidth, len(r.ID))
		kwWidth = max(kwWidth, len(info.keywordSummary))
		winWidth = max(winWidth, len(info.narrowing))
	}

	fmt.Fprintf(w, "%-*s  %-*s  %-*s  %-21s  %-21s  %s\n",
		idWidth, "RULE ID",
		kwWidth, "KEYWORDS",
		winWidth, "WINDOW",
		"64KB-1L (re2/stdlib)",
		"64KB-ML (re2/stdlib)",
		"CORPUS (hits / total / share / rank)",
	)

	var warnings []string
	for _, r := range rules {
		info := staticByID[r.ID]
		pr := probes[r.ID]
		t := timingByID[r.ID]
		rank := rankByID[r.ID]

		oneCol := "-"
		multiCol := "-"
		if info.hasRegex {
			oneCol = fmt.Sprintf("%s / %s", formatDuration(pr.oneLineRE2), formatDuration(pr.oneLineStd))
			multiCol = fmt.Sprintf("%s / %s", formatDuration(pr.multiRE2), formatDuration(pr.multiStd))
		}

		corpusCol := "0 hits"
		var sharePct float64
		if t.Hits > 0 {
			if totalRuleTime > 0 {
				sharePct = 100.0 * float64(t.Total) / float64(totalRuleTime)
			}
			corpusCol = fmt.Sprintf("%d / %s / %.2f%% (#%d)", t.Hits, formatDuration(t.Total), sharePct, rank)
		}

		fmt.Fprintf(w, "%-*s  %-*s  %-*s  %-21s  %-21s  %s\n",
			idWidth, r.ID,
			kwWidth, info.keywordSummary,
			winWidth, info.narrowing,
			oneCol,
			multiCol,
			corpusCol,
		)

		for _, msg := range info.warnings {
			warnings = append(warnings, fmt.Sprintf("  WARN %-*s  %s", idWidth, r.ID, msg))
		}
		for _, msg := range pr.warnings {
			warnings = append(warnings, fmt.Sprintf("  WARN %-*s  %s", idWidth, r.ID, msg))
		}
		if sharePct >= warnCorpusSharePct {
			warnings = append(warnings, fmt.Sprintf("  WARN %-*s  high corpus share (%.1f%% of total rule time, rank #%d)", idWidth, r.ID, sharePct, rank))
		}
	}

	if len(warnings) > 0 {
		fmt.Fprintln(w)
		for _, line := range warnings {
			fmt.Fprintln(w, line)
		}
	}
}

func writeCorpusTable(
	w io.Writer,
	timings []ruletiming.Timing,
	staticByID map[string]staticInfo,
	spotlightSet map[string]bool,
	totalRuleTime time.Duration,
) {
	if len(timings) == 0 {
		fmt.Fprintln(w, "(no rules executed on corpus)")
		return
	}
	idWidth := len("RULE ID")
	for _, t := range timings {
		idWidth = max(idWidth, len(t.RuleID)+2)
	}
	fmt.Fprintf(w, "%4s  %-*s  %10s  %6s  %8s  %10s  %s\n",
		"RANK", idWidth, "RULE ID", "TOTAL", "SHARE", "HITS", "AVG/HIT", "WINDOW")
	for i, t := range timings {
		var share float64
		if totalRuleTime > 0 {
			share = 100.0 * float64(t.Total) / float64(totalRuleTime)
		}
		label := t.RuleID
		if spotlightSet[t.RuleID] {
			label = "* " + label
		}
		win := staticByID[t.RuleID].narrowing
		fmt.Fprintf(w, "%4d  %-*s  %10s  %5.1f%%  %8d  %10s  %s\n",
			i+1,
			idWidth, label,
			formatDuration(t.Total),
			share,
			t.Hits,
			formatDuration(t.Average()),
			win,
		)
	}
}

func formatDuration(d time.Duration) string {
	switch {
	case d >= time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d >= time.Millisecond:
		return fmt.Sprintf("%.2fms", float64(d)/float64(time.Millisecond))
	case d >= time.Microsecond:
		return fmt.Sprintf("%.1fµs", float64(d)/float64(time.Microsecond))
	default:
		return fmt.Sprintf("%dns", d.Nanoseconds())
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return s[:maxLen]
	}
	return s[:maxLen-1] + "…"
}

func gitTopLevel(dir string) (string, error) {
	return gitCommandOutput(dir, "rev-parse", "--show-toplevel")
}

func gitCommandOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", errors.New(strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
