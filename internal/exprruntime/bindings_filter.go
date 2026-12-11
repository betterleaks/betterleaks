package exprruntime

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/expr-lang/expr/ast"

	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/internal/tokenizer"
	"github.com/betterleaks/betterleaks/v2/internal/words"
	blregexp "github.com/betterleaks/betterleaks/v2/regexp"
	ahocorasick "github.com/rrethy/ahocorasick"
)

var (
	acTrieCache sync.Map // string -> *ahocorasick.Matcher
)

func (rt *runtimeBindings) setConfidence(value string) (string, error) {
	if !confidence.Valid(value) {
		return "", fmt.Errorf("setConfidence: invalid confidence %q (expected low, medium, or high)", value)
	}
	rt.attrs.(map[string]string)[confidence.Attribute] = value
	return value, nil
}

func orderedKey(ss []string) string { return strings.Join(ss, "\x00") }

func sortedKey(ss []string) string {
	cp := make([]string, len(ss))
	copy(cp, ss)
	sort.Strings(cp)
	return strings.Join(cp, "\x00")
}

func (e *Runtime) getOrCompileJoinedRegex(patterns []string) (*blregexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	key := orderedKey(patterns)
	if v, ok := e.regexCache.Load(key); ok {
		re := v.(*blregexp.Regexp)
		return re, re.Compile()
	}
	re, err := e.compileJoinedRegex(patterns)
	if err != nil {
		return nil, err
	}
	// Share lazy compilation, including failures, across concurrent evaluations.
	// Clone single-element keys so pooled fragment slices cannot be retained.
	cached, _ := e.regexCache.LoadOrStore(strings.Clone(key), re)
	re = cached.(*blregexp.Regexp)
	return re, re.Compile()
}

func (e *Runtime) compileJoinedRegex(patterns []string) (*blregexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	parts := make([]string, len(patterns))
	for i, p := range patterns {
		parts[i] = "(?:" + p + ")"
	}
	re, err := blregexp.CompileWithEngine(strings.Join(parts, "|"), e.regexEngine)
	if err != nil {
		for _, pattern := range patterns {
			if _, patternErr := blregexp.CompileWithEngine(pattern, e.regexEngine); patternErr != nil {
				return nil, fmt.Errorf("invalid regex pattern %q: %w", pattern, patternErr)
			}
		}
		return nil, fmt.Errorf("compile regex patterns: %w", err)
	}
	return re, nil
}

// The common source prefilter is one matchesAny(attributes[key], literalList).
// Compile that operation once, without per-path VM bindings or cache keys.
// All other expressions, including invalid regexes, retain normal evaluation.
func (e *Runtime) compileAttributeMatch(node ast.Node) func(map[string]string) (bool, error) {
	call, ok := node.(*ast.CallNode)
	if !ok || len(call.Arguments) != 2 {
		return nil
	}
	callee, ok := call.Callee.(*ast.IdentifierNode)
	if !ok || callee.Value != "matchesAny" {
		return nil
	}
	member, ok := call.Arguments[0].(*ast.MemberNode)
	if !ok || member.Optional || member.Method {
		return nil
	}
	object, ok := member.Node.(*ast.IdentifierNode)
	if !ok || object.Value != "attributes" {
		return nil
	}
	key, ok := member.Property.(*ast.StringNode)
	if !ok {
		return nil
	}
	list, ok := call.Arguments[1].(*ast.ConstantNode)
	if !ok {
		return nil
	}
	switch list.Value.(type) {
	case []any, []string:
	default:
		return nil
	}
	re, err := e.compileJoinedRegex(toStringSlice(list.Value))
	if err != nil {
		return nil
	}
	attribute := key.Value
	return func(attributes map[string]string) (bool, error) {
		if re == nil {
			return false, nil
		}
		if err := re.Compile(); err != nil {
			return false, err
		}
		return re.MatchString(attributes[attribute]), nil
	}
}

func getOrBuildTrie(terms []string) *ahocorasick.Matcher {
	if len(terms) == 0 {
		return nil
	}
	normalized := make([]string, len(terms))
	for i, term := range terms {
		normalized[i] = strings.ToLower(term)
	}
	key := sortedKey(normalized)
	if v, ok := acTrieCache.Load(key); ok {
		return v.(*ahocorasick.Matcher)
	}
	trie := ahocorasick.CompileStrings(normalized)
	acTrieCache.Store(strings.Clone(key), trie)
	return trie
}

func (e *Runtime) matchesAny(values, patterns any) (bool, error) {
	re, err := e.getOrCompileJoinedRegex(toStringSlice(patterns))
	if err != nil || re == nil {
		return false, err
	}
	return anyString(values, re.MatchString), nil
}

func (e *Runtime) findMatch(s, pattern string) (string, error) {
	re, err := e.getOrCompileJoinedRegex([]string{pattern})
	if err != nil || re == nil {
		return "", err
	}
	return re.FindString(s), nil
}

func containsAny(values, terms any) bool {
	trie := getOrBuildTrie(toStringSlice(terms))
	return trie != nil && anyString(values, func(value string) bool {
		return len(trie.FindAllString(strings.ToLower(value))) > 0
	})
}

func startsWithAny(values, prefixes any) bool {
	prefixesList := toStringSlice(prefixes)
	return len(prefixesList) > 0 && anyString(values, func(value string) bool {
		for _, prefix := range prefixesList {
			if strings.HasPrefix(value, prefix) {
				return true
			}
		}
		return false
	})
}

func intersects(values, candidates any) bool {
	candidateList := toStringSlice(candidates)
	return len(candidateList) > 0 && anyString(values, func(value string) bool {
		return slices.Contains(candidateList, value)
	})
}

// anyString applies match to a string or every string in a list. Returning
// false for mixed-type lists keeps malformed dynamic Expr values conservative.
func anyString(value any, match func(string) bool) bool {
	switch value := value.(type) {
	case string:
		return match(value)
	case []string:
		if slices.ContainsFunc(value, match) {
			return true
		}
	case []any:
		for _, item := range value {
			if _, ok := item.(string); !ok {
				return false
			}
		}
		for _, item := range value {
			if match(item.(string)) {
				return true
			}
		}
	}
	return false
}

func toStringSlice(v any) []string {
	switch ss := v.(type) {
	case []string:
		return ss
	case []any:
		out := make([]string, 0, len(ss))
		for _, elem := range ss {
			s, ok := elem.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	default:
		return nil
	}
}

// ShannonEntropy returns the Shannon entropy of the bytes in s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]float64
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, f := range freq {
		if f > 0 {
			p := f / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

var newlineReplacerOnce = sync.OnceValue(func() *strings.Replacer {
	return strings.NewReplacer("\n", "", "\r", "")
})

func (rt *runtimeBindings) tokenCounterInstance() *tokenizer.Counter {
	if rt.tokenCounter == nil {
		if rt.tokenCounterProvider == nil {
			return nil
		}
		rt.tokenCounter = rt.tokenCounterProvider()
	}
	return rt.tokenCounter
}

func (rt *runtimeBindings) failsTokenEfficiency(secret string) bool {
	counter := rt.tokenCounterInstance()
	return counter != nil && failsTokenEfficiency(counter, secret)
}

func (rt *runtimeBindings) tokenRatio(secret string) float64 {
	counter := rt.tokenCounterInstance()
	if counter == nil {
		return 0
	}
	_, ratio, _ := calculateTokenRatio(counter, secret)
	return ratio
}

func calculateTokenRatio(counter *tokenizer.Counter, secret string) (string, float64, bool) {
	analyzed := secret
	if len(analyzed) < 20 && strings.ContainsAny(analyzed, "\n\r") {
		analyzed = newlineReplacerOnce().Replace(analyzed)
	}
	tokenCount := counter.Count(analyzed)
	if tokenCount == 0 {
		return analyzed, 0, false
	}
	return analyzed, float64(len(analyzed)) / float64(tokenCount), true
}

func failsTokenEfficiency(counter *tokenizer.Counter, secret string) bool {
	analyzed, ratio, ok := calculateTokenRatio(counter, secret)
	if !ok {
		return false
	}
	if words.ContainsWord(analyzed, 5) {
		return true
	}
	threshold := 2.5
	if len(analyzed) < 12 {
		threshold = 2.1
		if !words.ContainsWord(analyzed, 4) {
			threshold = 2.5
		}
	}
	return ratio >= threshold
}
