package redact

import (
	"cmp"
	"slices"
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/ahocorasick"
	"github.com/betterleaks/betterleaks/v2/scan"
)

const (
	acMinNeedles     = 5
	acMinWorkBytes   = 32 << 10
	acMaxPrefixLen   = 16
	acMaxBatchStates = 2048 // <= 2 MiB DFA table even with all 256 byte classes
)

type repeatNeedle struct {
	text  string
	value string
}

type prefixBucket struct {
	single int
	multi  map[int]map[string]int // needle length -> full needle -> needle index
}

func mergeSpanValues(raw string, matches []scan.SpanValue) []scan.SpanValue {
	slices.SortFunc(matches, func(a, b scan.SpanValue) int { return cmp.Compare(a.Start, b.Start) })
	merged := make([]scan.SpanValue, 0, len(matches))
	for i := 0; i < len(matches); {
		first := i
		span := matches[i].Span
		for i++; i < len(matches) && matches[i].Start < span.End; i++ {
			span.End = max(span.End, matches[i].End)
		}
		value := ""
		for _, m := range matches[first:i] {
			if m.Span != span {
				continue
			}
			if value == "" {
				value = m.Value
			} else if value != m.Value {
				value = ""
				break
			}
		}
		if value == "" {
			value = raw[span.Start:span.End]
		}
		merged = append(merged, scan.SpanValue{Span: span, Value: value})
	}
	return merged
}

func collectRepeatNeedles(raw string, matches, detected []scan.SpanValue) []repeatNeedle {
	if len(matches) > 0 && matches[0].Value != "" {
		first := matches[0].Value
		same := true
		for _, m := range matches {
			if m.Value != first || raw[m.Start:m.End] != first {
				same = false
				break
			}
		}
		if same {
			for _, d := range detected {
				if raw[d.Start:d.End] != first {
					same = false
					break
				}
			}
		}
		if same {
			return []repeatNeedle{{text: first, value: first}}
		}
	}

	index := make(map[string]int, len(detected))
	needles := make([]repeatNeedle, 0, len(detected))
	add := func(text, value string) {
		if text == "" {
			return
		}
		if i, ok := index[text]; ok {
			if needles[i].value != value {
				needles[i].value = text
			}
			return
		}
		index[text] = len(needles)
		needles = append(needles, repeatNeedle{text: text, value: value})
	}
	for _, m := range matches {
		add(m.Value, m.Value)
	}
	for _, d := range detected {
		add(raw[d.Start:d.End], d.Value)
	}
	return needles
}

// findRepeatSpans finds uncovered literal occurrences of needles in raw.
// A negative remaining budget is unlimited.
func findRepeatSpans(raw string, detected []scan.SpanValue, needles []repeatNeedle, remaining int) ([]scan.SpanValue, error) {
	if len(needles) == 0 || len(raw) == 0 {
		return nil, nil
	}
	if len(detected) == 1 && detected[0].Start == 0 && detected[0].End == len(raw) {
		return nil, nil
	}
	if len(needles) < acMinNeedles || len(raw) <= acMinWorkBytes/len(needles) {
		return findRepeatSpansIndex(raw, detected, needles, remaining)
	}
	return findRepeatSpansAC(raw, detected, needles, remaining)
}

func findRepeatSpansIndex(raw string, detected []scan.SpanValue, needles []repeatNeedle, remaining int) ([]scan.SpanValue, error) {
	var repeats []scan.SpanValue
	for _, n := range needles {
		if len(n.text) == 0 || len(n.text) > len(raw) {
			continue
		}
		detIdx := 0
		for pos := 0; pos+len(n.text) <= len(raw); {
			idx := strings.Index(raw[pos:], n.text)
			if idx < 0 {
				break
			}
			start := pos + idx
			end := start + len(n.text)
			pos = end
			for detIdx < len(detected) && detected[detIdx].End <= start {
				detIdx++
			}
			if detIdx < len(detected) && detected[detIdx].Start <= start && end <= detected[detIdx].End {
				continue
			}
			if remaining == 0 {
				return nil, scan.ErrSpanMatchLimit
			}
			if remaining > 0 {
				remaining--
			}
			repeats = append(repeats, scan.SpanValue{
				Span:  scan.Span{Start: start, End: end},
				Value: n.value,
			})
		}
	}
	return repeats, nil
}

func findRepeatSpansAC(raw string, detected []scan.SpanValue, needles []repeatNeedle, remaining int) ([]scan.SpanValue, error) {
	prefixIndex := make(map[string]int, len(needles))
	prefixes := make([]string, 0, len(needles))
	buckets := make([]prefixBucket, 0, len(needles))
	for id, n := range needles {
		if len(n.text) == 0 || len(n.text) > len(raw) {
			continue
		}
		prefix := n.text[:min(len(n.text), acMaxPrefixLen)]
		idx, ok := prefixIndex[prefix]
		if !ok {
			prefixIndex[prefix] = len(prefixes)
			prefixes = append(prefixes, prefix)
			buckets = append(buckets, prefixBucket{single: id, multi: nil})
			continue
		}
		b := &buckets[idx]
		if b.multi == nil {
			prev := needles[b.single].text
			b.multi = map[int]map[string]int{len(prev): {prev: b.single}}
			b.single = -1
		}
		byText := b.multi[len(n.text)]
		if byText == nil {
			byText = make(map[string]int)
			b.multi[len(n.text)] = byText
		}
		byText[n.text] = id
	}
	if len(prefixes) == 0 {
		return nil, nil
	}

	lastEnd := make([]int, len(needles))
	var repeats []scan.SpanValue
	var limitErr error
	emit := func(id, start, end int) bool {
		if start < lastEnd[id] {
			return true
		}
		lastEnd[id] = end
		if isSpanCovered(detected, start, end) {
			return true
		}
		if remaining == 0 {
			limitErr = scan.ErrSpanMatchLimit
			return false
		}
		if remaining > 0 {
			remaining--
		}
		repeats = append(repeats, scan.SpanValue{
			Span:  scan.Span{Start: start, End: end},
			Value: needles[id].value,
		})
		return true
	}

	for batchStart := 0; batchStart < len(prefixes); {
		batchEnd, states := batchStart, 1
		for batchEnd < len(prefixes) && (batchEnd == batchStart || states+len(prefixes[batchEnd]) <= acMaxBatchStates) {
			states += len(prefixes[batchEnd])
			batchEnd++
		}
		matcher := ahocorasick.Compile(prefixes[batchStart:batchEnd], false)
		matcher.Visit(raw, func(localID, start, _ int) bool {
			b := &buckets[batchStart+localID]
			if b.single >= 0 {
				id := b.single
				text := needles[id].text
				if start < lastEnd[id] || !strings.HasPrefix(raw[start:], text) {
					return true
				}
				return emit(id, start, start+len(text))
			}
			for length, byText := range b.multi {
				end := start + length
				if end > len(raw) {
					continue
				}
				if id, ok := byText[raw[start:end]]; ok && !emit(id, start, end) {
					return false
				}
			}
			return true
		})
		if limitErr != nil {
			return nil, limitErr
		}
		batchStart = batchEnd
	}
	return repeats, nil
}

func isSpanCovered(detected []scan.SpanValue, start, end int) bool {
	i := sort.Search(len(detected), func(i int) bool { return detected[i].Start > start }) - 1
	return i >= 0 && end <= detected[i].End
}
