package redact

import (
	"cmp"
	"math/bits"
	"slices"
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/ahocorasick"
	"github.com/betterleaks/betterleaks/v2/scan"
)

const (
	acMinNeedles   = 5
	acMaxPrefixLen = 16
	acMaxDFABytes  = 2 << 20
)

type repeatNeedle struct {
	text  string
	value string
}

type prefixBucket struct {
	single int
	byLen  []lenBucket
}

type lenBucket struct {
	length  int
	needles map[string]int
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

	values := make(map[string]string, len(detected))
	order := make([]string, 0, len(detected))
	add := func(text, value string) {
		if text == "" {
			return
		}
		if existing, ok := values[text]; ok {
			if existing != value {
				values[text] = ""
			}
			return
		}
		values[text] = value
		order = append(order, text)
	}
	for _, m := range matches {
		add(m.Value, m.Value)
	}
	for _, d := range detected {
		add(raw[d.Start:d.End], d.Value)
	}

	needles := make([]repeatNeedle, len(order))
	for i, text := range order {
		val := values[text]
		if val == "" {
			val = text
		}
		needles[i] = repeatNeedle{text: text, value: val}
	}
	return needles
}

func findRepeatSpans(raw string, detected []scan.SpanValue, needles []repeatNeedle, limit int) ([]scan.SpanValue, error) {
	if len(needles) == 0 || len(raw) == 0 {
		return nil, nil
	}
	if len(detected) == 1 && detected[0].Start == 0 && detected[0].End == len(raw) {
		return nil, nil
	}
	if len(needles) < acMinNeedles || (len(raw) < 4096 && len(needles) <= 8) {
		return findRepeatSpansIndex(raw, detected, needles, limit)
	}
	return findRepeatSpansAC(raw, detected, needles, limit)
}

func findRepeatSpansIndex(raw string, detected []scan.SpanValue, needles []repeatNeedle, limit int) ([]scan.SpanValue, error) {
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
			if limit > 0 && len(detected)+len(repeats) >= limit {
				return nil, scan.ErrSpanMatchLimit
			}
			repeats = append(repeats, scan.SpanValue{
				Span:  scan.Span{Start: start, End: end},
				Value: n.value,
			})
		}
	}
	return repeats, nil
}

func findRepeatSpansAC(raw string, detected []scan.SpanValue, needles []repeatNeedle, limit int) ([]scan.SpanValue, error) {
	prefixIndex := make(map[string]int, len(needles))
	prefixes := make([]string, 0, len(needles))
	buckets := make([]prefixBucket, 0, len(needles))

	addToBucket := func(b *prefixBucket, id int, text string) {
		if b.single >= 0 {
			prevID := b.single
			prevText := needles[prevID].text
			b.single = -1
			b.byLen = append(b.byLen, lenBucket{
				length:  len(prevText),
				needles: map[string]int{prevText: prevID},
			})
		}
		for i := range b.byLen {
			if b.byLen[i].length == len(text) {
				b.byLen[i].needles[text] = id
				return
			}
		}
		b.byLen = append(b.byLen, lenBucket{
			length:  len(text),
			needles: map[string]int{text: id},
		})
	}

	for id, n := range needles {
		if len(n.text) == 0 || len(n.text) > len(raw) {
			continue
		}
		prefix := n.text[:min(len(n.text), acMaxPrefixLen)]
		if idx, ok := prefixIndex[prefix]; ok {
			addToBucket(&buckets[idx], id, n.text)
		} else {
			prefixIndex[prefix] = len(prefixes)
			prefixes = append(prefixes, prefix)
			buckets = append(buckets, prefixBucket{single: id})
		}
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
		if limit > 0 && len(detected)+len(repeats) >= limit {
			limitErr = scan.ErrSpanMatchLimit
			return false
		}
		repeats = append(repeats, scan.SpanValue{
			Span:  scan.Span{Start: start, End: end},
			Value: needles[id].value,
		})
		return true
	}

	for batchStart := 0; batchStart < len(prefixes); {
		batchEnd := batchStart
		states := 1
		var used [256]bool
		usedCount := 0
		for batchEnd < len(prefixes) {
			p := prefixes[batchEnd]
			addedBytes := 0
			for i := 0; i < len(p); i++ {
				if !used[p[i]] {
					addedBytes++
				}
			}
			nextStates := states + len(p)
			reps := min(usedCount+addedBytes, 256)
			if reps < 256 {
				reps++
			}
			width := 1 << bits.Len(uint(max(reps-1, 0)))
			if batchEnd > batchStart && nextStates*width*4 > acMaxDFABytes {
				break
			}
			for i := 0; i < len(p); i++ {
				if !used[p[i]] {
					used[p[i]] = true
					usedCount++
				}
			}
			states = nextStates
			batchEnd++
		}
		matcher := ahocorasick.Compile(prefixes[batchStart:batchEnd], false)
		matcher.Visit(raw, func(localID, start, _ int) bool {
			bucket := &buckets[batchStart+localID]
			if bucket.single >= 0 {
				id := bucket.single
				text := needles[id].text
				if start < lastEnd[id] || !strings.HasPrefix(raw[start:], text) {
					return true
				}
				return emit(id, start, start+len(text))
			}
			for i := range bucket.byLen {
				lg := &bucket.byLen[i]
				end := start + lg.length
				if end > len(raw) {
					continue
				}
				if id, ok := lg.needles[raw[start:end]]; ok {
					if !emit(id, start, end) {
						return false
					}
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
