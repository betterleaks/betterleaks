package scan

import (
	"fmt"
	"regexp/syntax"
	"slices"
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
	yaml           *regexp.Regexp
	path           *regexp.Regexp
	pathSuffixes   []string
	filter         exprruntime.Program
	components     []compiledComponent
}

type compiledComponent struct {
	ruleIndex int
	window    contextwindow.Spec
	optional  bool
}

func (r *compiledRule) findMatches(raw string, atLineStart bool, captures bool) ([][]int, error) {
	if err := r.regex.Compile(); err != nil {
		return nil, fmt.Errorf("compile rule %q regex: %w", r.rule.ID, err)
	}
	if r.regex.NumSubexp() == 0 || (!captures && r.yaml == nil) {
		return r.regex.FindAllStringIndex(raw, -1), nil
	}
	primary := r.regex.FindAllStringSubmatchIndex(raw, -1)
	if r.yaml == nil || !strings.Contains(raw, "\n") {
		return primary, nil
	}
	return r.matchYAMLScopes(raw, atLineStart, primary)
}

func (r *compiledRule) matchYAMLScopes(raw string, atLineStart bool, primary [][]int) ([][]int, error) {
	if err := r.yaml.Compile(); err != nil {
		return nil, fmt.Errorf("compile rule %q YAML regex: %w", r.rule.ID, err)
	}
	matches := r.yaml.FindAllStringSubmatchIndex(raw, -1)
	matches = slices.DeleteFunc(matches, func(indexes []int) bool {
		start := indexes[0]
		startsLine := atLineStart
		if start > 0 {
			startsLine = raw[start-1] == '\n'
		}
		return !startsLine || indexes[2] < 0 || !yamlScopeOwnsField(raw[start:indexes[2]])
	})
	if len(matches) == 0 {
		return primary, nil
	}
	if len(primary) == 0 {
		return matches, nil
	}
	// Keep leftmost match order. An accepted YAML scope can include a later
	// namespaced assignment.
	matches = append(primary, matches...)
	slices.SortStableFunc(matches, func(a, b []int) int { return a[0] - b[0] })
	end := 0
	return slices.DeleteFunc(matches, func(indexes []int) bool {
		if indexes[0] < end {
			return true
		}
		end = indexes[1]
		return false
	}), nil
}

// yamlScopeOwnsField checks the indentation of the owner, any intervening
// entries, and the credential field. Blank lines and comments do not close a
// scope. The matcher limits how many intervening lines are considered and is
// responsible for recognizing the owner, wrapper, and credential field names.
func yamlScopeOwnsField(prefix string) bool {
	owner, rest, found := strings.Cut(prefix, "\n")
	if !found {
		return false
	}
	indent := leadingSpaces(owner)
	first := true
	for rest != "" {
		line, tail, more := strings.Cut(rest, "\n")
		if !more {
			// The prefix ends just before the value. It may end at the
			// opening quote or after the delimiter of an unquoted value.
			return leadingSpaces(line) > indent
		}
		content := strings.TrimSpace(line)
		if content != "" && content[0] != '#' {
			depth := leadingSpaces(line)
			if depth <= indent {
				return false
			}
			if first {
				_, value, _ := strings.Cut(content, ":")
				value = strings.TrimSpace(value)
				if value == "" || value[0] == '#' {
					if depth != indent+2 {
						return false
					}
					indent = depth
				}
			}
		}
		first = false
		rest = tail
	}
	return false
}

func leadingSpaces(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

// Shorter anchors can locate complete windows even when a keyword contains
// punctuation separated by optional whitespace in the regex. Compile proves
// their coverage; the original keywords still decide rule eligibility.
func compilePrefixWindows(re *syntax.Regexp, keywords []string) (*regexspan.Plan, []string) {
	prefixes := make([]string, len(keywords))
	changed := false
	for i, keyword := range keywords {
		prefixes[i] = strings.TrimRightFunc(keyword, func(r rune) bool {
			return r < 128 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		})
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
