package scan

import (
	"regexp/syntax"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/contextwindow"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
	"github.com/betterleaks/betterleaks/v2/regexp"
)

// compiledRule owns the runtime regexes for an immutable snapshot of a rule.
// Regex backends are initialized lazily, unless precompilation is requested.
type compiledRule struct {
	hash           string
	guard          keywordGuard
	anchorGuard    *contextGuard
	literalGuard   *literalGuard
	span           *regexspan.Plan
	searchAnchors  []string
	requiredByte   byte
	requiredExact  []string
	requiredFolded []string
	rule           config.Rule
	regex          *regexp.Regexp
	path           *regexp.Regexp
	pathSuffixes   []string
	filter         exprruntime.Program
	hasScopeFilter bool
	scoped         *scopedMatcher
	components     []compiledComponent
}

type compiledComponent struct {
	ruleIndex int
	window    contextwindow.Spec
	optional  bool
}

// Shorter anchors can locate complete windows even when a keyword contains
// punctuation separated by optional whitespace in the regex. Compile proves
// their coverage; the original keywords still decide rule eligibility.
func compilePrefixWindows(re *syntax.Regexp, keywords []string) (*regexspan.Plan, []string) {
	prefixes := make([]string, len(keywords))
	changed := false
	for i, keyword := range keywords {
		trimmed := strings.TrimRightFunc(keyword, func(r rune) bool {
			return r < 128 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		})
		// Keep anchors >= 3 bytes so ahocorasick's prefixPairs.skip stays active.
		if len(trimmed) >= 3 {
			prefixes[i] = trimmed
		} else {
			prefixes[i] = keyword
		}
		changed = changed || prefixes[i] != keyword
	}
	if !changed {
		return nil, nil
	}
	plan := regexspan.Compile(re, prefixes)
	if plan == nil {
		return nil, nil
	}
	return plan, prefixes
}

// Context keywords need not occur in a match (e.g. "resend" for re_...), so
// they cannot bound it. A literal that every match contains can. Keywords
// still decide eligibility; without them nothing would register the anchors.
func compileLiteralWindows(re *syntax.Regexp, keywords []string) (*regexspan.Plan, []string) {
	if len(keywords) == 0 {
		return nil, nil
	}
	anchors := regexspan.Anchors(re)
	if anchors == nil {
		return nil, nil
	}
	plan := regexspan.Compile(re, anchors)
	if plan == nil {
		return nil, nil
	}
	return plan, anchors
}
