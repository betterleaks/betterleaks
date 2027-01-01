package gogit

import (
	"context"
	"errors"
	"hash/maphash"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/go-git/go-git/v5/plumbing/filemode"
)

type lineRun struct {
	raw  string
	line int
}

type byteRange struct{ start, end int }

// loadDest reads a changed/merged destination entry. If it is binary (and
// non-empty), loadDest streams any archive members to yield and returns handled=true.
func (w *worker) loadDest(ctx context.Context, to gitobj.ChangeEntry, attrs map[string]string, yield sources.FragmentsFunc) (string, bool, error) {
	dst, binary, err := w.content(ctx, to, true)
	if err != nil || !binary {
		return dst, false, err
	}
	if dst == "" {
		return "", true, nil
	}
	return "", true, w.archive(ctx, to.Name, dst, attrs, yield)
}

func (w *worker) change(ctx context.Context, c *gitobj.Change, attrs map[string]string, cloneAttrs bool, yield sources.FragmentsFunc) error {
	from, to := c.From, c.To
	if from.Name != "" && sameContent(from.TreeEntry, to.TreeEntry) {
		return nil
	}
	dst, handled, err := w.loadDest(ctx, to, attrs, yield)
	if err != nil || handled {
		return err
	}
	emit := func(raw string, line int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cloneAttrs {
			attrs, cloneAttrs = maps.Clone(attrs), false
		}
		return yield(sources.Fragment{Raw: raw, StartLine: line, StartColumnOffset: 0, Attributes: attrs}, nil)
	}
	if from.Name == "" || !sameKind(from.TreeEntry, to.TreeEntry) {
		return emit(dst, 1)
	}
	src, binary, err := w.content(ctx, from, false)
	if err != nil || binary {
		if err != nil {
			return err
		}
		return emit(dst, 1)
	}
	return w.differ.additions(ctx, src, dst, emit)
}

func (w *worker) mergeEdit(ctx context.Context, to gitobj.ChangeEntry, from []gitobj.ChangeEntry, attrs map[string]string, cloneAttrs bool, yield sources.FragmentsFunc) error {
	for _, parent := range from {
		if parent.Name != "" && sameContent(parent.TreeEntry, to.TreeEntry) {
			return nil
		}
	}
	dst, handled, err := w.loadDest(ctx, to, attrs, yield)
	if err != nil || handled {
		return err
	}
	var edits []lineRun
	hasTextParent := false
	for _, parent := range from {
		if parent.Name == "" || !sameKind(parent.TreeEntry, to.TreeEntry) {
			continue
		}
		src, parentBinary, err := w.content(ctx, parent, false)
		if err != nil {
			return err
		}
		if parentBinary {
			continue
		}
		var added []lineRun
		if err := w.differ.additions(ctx, src, dst, func(raw string, line int) error {
			added = append(added, lineRun{raw: raw, line: line})
			return nil
		}); err != nil {
			return err
		}
		if hasTextParent {
			edits = commonAdditions(edits, added)
		} else {
			edits, hasTextParent = added, true
		}
		if len(edits) == 0 {
			return nil
		}
	}
	if !hasTextParent {
		edits = []lineRun{{raw: dst, line: 1}}
	}
	if cloneAttrs {
		attrs = maps.Clone(attrs)
	}
	for _, e := range edits {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := yield(sources.Fragment{Raw: e.raw, StartLine: e.line, StartColumnOffset: 0, Attributes: attrs}, nil); err != nil {
			return err
		}
	}
	return nil
}

func commonAdditions(a, b []lineRun) []lineRun {
	var common []lineRun
	var x, y lineRun
	var xSliced, ySliced bool
	for {
		if x.raw == "" {
			if len(a) == 0 {
				return common
			}
			x, a, xSliced = a[0], a[1:], false
			continue
		}
		if y.raw == "" {
			if len(b) == 0 {
				return common
			}
			y, b, ySliced = b[0], b[1:], false
			continue
		}
		if x.line != y.line {
			if x.line < y.line {
				x, xSliced = x.from(y.line), true
			} else {
				y, ySliced = y.from(x.line), true
			}
			continue
		}
		n, raw := min(len(x.raw), len(y.raw)), ""
		switch {
		case n == len(x.raw) && !xSliced:
			raw = x.raw
		case n == len(y.raw) && !ySliced:
			raw = y.raw
		default:
			raw = strings.Clone(x.raw[:n])
		}
		next := x.line + strings.Count(raw, "\n")
		common = append(common, lineRun{raw: raw, line: x.line})
		x, xSliced = lineRun{raw: x.raw[n:], line: next}, true
		y, ySliced = lineRun{raw: y.raw[n:], line: next}, true
	}
}

func (a lineRun) from(line int) lineRun {
	for a.line < line && a.raw != "" {
		a = lineRun{raw: a.raw[lineEnd(a.raw, 0):], line: a.line + 1}
	}
	return a
}

func sameContent(a, b gitobj.TreeEntry) bool { return a.Hash == b.Hash && sameKind(a, b) }
func sameKind(a, b gitobj.TreeEntry) bool    { return uint32(a.Mode)&0170000 == uint32(b.Mode)&0170000 }

type lineDiffer struct {
	lines        lineTable
	old, current []int32
	positions    []int
	starts       []int
	inOld, inNew []int32
	classes      []byte
	ranges       []byteRange
	search       editSearch
}

func resize[T any](s []T, n int) []T {
	if cap(s) < n {
		return make([]T, n)
	}
	return s[:n]
}

func (d *lineDiffer) additions(ctx context.Context, src, dst string, emit func(string, int) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	const checkEvery = 256
	whole := dst
	prefix := commonLinePrefix(src, dst)
	src, dst = src[prefix:], dst[prefix:]
	suffix := commonLineSuffix(src, dst)
	src, dst = src[:len(src)-suffix], dst[:len(dst)-suffix]
	if dst == "" {
		return nil
	}
	emitWholeMiddle := func() error {
		if prefix == 0 && suffix == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			return emit(whole, 1)
		}
		one := [1]byteRange{{start: prefix, end: prefix + len(dst)}}
		return emitPartialRanges(ctx, whole, one[:], emit)
	}
	if src == "" {
		return emitWholeMiddle()
	}
	oldBreaks, newBreaks := strings.Count(src, "\n"), strings.Count(dst, "\n")
	if oldBreaks+newBreaks+2 > maxDiffLines {
		return emitWholeMiddle()
	}
	oldCount, newCount := oldBreaks, newBreaks
	if src[len(src)-1] != '\n' {
		oldCount++
	}
	if dst[len(dst)-1] != '\n' {
		newCount++
	}
	if oldCount == 1 && newCount == 1 {
		return emitWholeMiddle()
	}
	lines := &d.lines
	lines.reset(oldCount)
	largeDiff := oldCount > 12288 || newCount > 12288
	dropLarge := func() {
		if largeDiff {
			*d = lineDiffer{} //nolint:exhaustruct // Drop scratch space after a large diff.
			largeDiff = false
		}
	}
	defer func() {
		lines.release()
		dropLarge()
	}()
	d.classes = resize(d.classes, oldCount+newCount)
	oldClasses, newClasses := d.classes[:oldCount], d.classes[oldCount:]
	d.old = resize(d.old, oldCount)
	a := d.old[:0]
	for offset := 0; offset < len(src); {
		if len(a)%checkEvery == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		end := lineEnd(src, offset)
		id := lines.insert(src[offset:end])
		oldClasses[len(a)] = lines.blank[id]
		a, offset = append(a, id), end
	}
	maxID := lines.count
	d.inOld, d.inNew = resize(d.inOld, maxID+1), resize(d.inNew, maxID+1)
	inOld, inNew := d.inOld, d.inNew
	clear(inOld)
	clear(inNew)
	for _, id := range a {
		inOld[id]++
	}
	d.current, d.starts = resize(d.current, newCount), resize(d.starts, newCount)
	b, starts := d.current, d.starts
	for offset, pos := 0, 0; offset < len(dst); pos++ {
		if pos%checkEvery == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		end := lineEnd(dst, offset)
		id := lines.find(dst[offset:end])
		starts[pos], b[pos], newClasses[pos] = offset, id, lines.blank[id]
		inNew[id]++
		offset = end
	}
	classifyLines(oldClasses, a, inNew)
	classifyLines(newClasses, b, inOld)
	prune := func(ids []int32, classes []byte, keepPos *[]int) ([]int32, error) {
		out := ids[:0]
		for i, id := range ids {
			if i%checkEvery == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if searchable(classes, i) {
				out = append(out, id)
				if keepPos != nil {
					*keepPos = append(*keepPos, i)
				}
			}
		}
		return out, nil
	}
	old, err := prune(a, oldClasses, nil)
	if err != nil {
		return err
	}
	d.positions = resize(d.positions, newCount)
	positions := d.positions[:0]
	current, err := prune(b, newClasses, &positions)
	if err != nil {
		return err
	}
	lines.release()
	if err := ctx.Err(); err != nil {
		return err
	}
	var matched []bool
	var complete bool
	if len(current) > 0 {
		matched, complete = d.search.diff(ctx, old, current, maxID, diffTimeout)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !complete {
		dropLarge()
		return emitWholeMiddle()
	}
	ranges, next := d.ranges[:0], 0
	for i, ok := range matched {
		if ok {
			if pos := positions[i]; next < pos {
				ranges = append(ranges, byteRange{start: prefix + starts[next], end: prefix + starts[pos]})
			}
			next = positions[i] + 1
		}
	}
	if next < newCount {
		ranges = append(ranges, byteRange{start: prefix + starts[next], end: prefix + len(dst)})
	}
	d.ranges = ranges[:0]
	// Drop oversized diff scratch buffers before emitting so a slow consumer
	// does not retain multi-MB diff arrays while blocked in yield.
	dropLarge()
	return emitPartialRanges(ctx, whole, ranges, emit)
}

func lineEnd(s string, pos int) int {
	if nl := strings.IndexByte(s[pos:], '\n'); nl >= 0 {
		return pos + nl + 1
	}
	return len(s)
}

// pemExpandWindow bounds backward/forward context scanning around a partial
// diff hunk so rotated PEM private keys with unchanged BEGIN/END lines remain
// detectable without unbounded scans on huge files.
const (
	pemExpandWindow    = 16 << 10
	pemMaxMarkerLength = 140 // "-----BEGIN" (10) + max label/tail (125) + "-----" (5)
)

type pemMarker uint8

const (
	pemNone pemMarker = iota
	pemBeginPrivateKey
	pemBeginOther
	pemEndKey
	pemEndOther
)

type pemMarkerInfo struct {
	kind     pemMarker
	label    string
	pos, end int
}

// emitPartialRanges expands partial-diff hunks that land inside or touch an
// incomplete PEM private-key block, merges overlapping ranges, and emits each
// range with its exact 1-based line number in whole. Both backward context and
// forward lookahead advance monotonically so every byte of whole is scanned at
// most a constant number of times even on dash-heavy files with many hunks.
func emitPartialRanges(ctx context.Context, whole string, ranges []byteRange, emit func(string, int) error) error {
	var (
		prevPos        int
		prev           pemMarkerInfo
		fwdFrom, fwdTo = -1, 0
		fwd            pemMarkerInfo
		merged         = ranges[:0]
	)
	advancePrev := func(limit int) error {
		for prevPos < limit {
			m, err := nextPEMMarker(ctx, whole, prevPos, limit)
			if err != nil {
				return err
			}
			if m.kind == pemNone {
				prevPos = limit
				return nil
			}
			prev, prevPos = m, m.end
		}
		return nil
	}
	findForward := func(from int) (pemMarkerInfo, error) {
		winEnd := min(len(whole), from+pemExpandWindow)
		if fwdFrom >= 0 && from >= fwdFrom {
			if fwd.kind != pemNone && from <= fwd.pos {
				if fwd.end <= winEnd {
					return fwd, nil
				}
				return pemMarkerInfo{}, nil //nolint:exhaustruct // Zero sentinel means no marker in window.
			}
			if fwd.kind == pemNone {
				if winEnd <= fwdTo {
					return pemMarkerInfo{}, nil //nolint:exhaustruct // Already scanned past winEnd.
				}
				if fwdTo > from {
					// Back up by pemMaxMarkerLength so a marker straddling the
					// prior window boundary is never split and missed.
					m, err := nextPEMMarker(ctx, whole, max(from, fwdTo-pemMaxMarkerLength), winEnd)
					if err != nil {
						return pemMarkerInfo{}, err
					}
					fwdTo, fwd = winEnd, m
					return m, nil
				}
			}
		}
		m, err := nextPEMMarker(ctx, whole, from, winEnd)
		if err != nil {
			return pemMarkerInfo{}, err
		}
		fwdFrom, fwdTo, fwd = from, winEnd, m
		return m, nil
	}

	for i, r := range ranges {
		if i&63 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if len(merged) > 0 && r.end <= merged[len(merged)-1].end {
			continue
		}
		winStart := max(0, r.start-pemExpandWindow)
		if prevPos < winStart {
			prevPos = winStart
			prev = pemMarkerInfo{} //nolint:exhaustruct // Reset stale marker outside window.
		}
		if err := advancePrev(r.start); err != nil {
			return err
		}
		before := prev
		if before.pos < winStart {
			before = pemMarkerInfo{} //nolint:exhaustruct // Marker is older than pemExpandWindow.
		}
		var first, last pemMarkerInfo
		for prevPos < r.end {
			m, err := nextPEMMarker(ctx, whole, prevPos, r.end)
			if err != nil {
				return err
			}
			if m.kind == pemNone {
				prevPos = r.end
				break
			}
			if first.kind == pemNone {
				first = m
			}
			last, prev, prevPos = m, m, m.end
		}
		lo, hi := r.start, r.end
		if first.kind == pemNone {
			if before.kind == pemBeginPrivateKey {
				next, err := findForward(r.end)
				if err != nil {
					return err
				}
				if next.kind == pemEndKey && isMatchingPEMBlock(whole, before, next) {
					lo, hi = strings.LastIndexByte(whole[:before.pos], '\n')+1, lineEnd(whole, next.end)
				}
			}
		} else {
			if first.kind == pemEndKey && before.kind == pemBeginPrivateKey && isMatchingPEMBlock(whole, before, first) {
				lo = strings.LastIndexByte(whole[:before.pos], '\n') + 1
			}
			if last.kind == pemBeginPrivateKey {
				next, err := findForward(r.end)
				if err != nil {
					return err
				}
				if next.kind == pemEndKey && isMatchingPEMBlock(whole, last, next) {
					hi = lineEnd(whole, next.end)
				}
			}
		}
		for len(merged) > 0 && lo <= merged[len(merged)-1].end {
			lo, hi = min(lo, merged[len(merged)-1].start), max(hi, merged[len(merged)-1].end)
			merged = merged[:len(merged)-1]
		}
		merged = append(merged, byteRange{start: lo, end: hi})
	}
	lineNum, pos := 1, 0
	for _, r := range merged {
		if err := ctx.Err(); err != nil {
			return err
		}
		lineNum += strings.Count(whole[pos:r.start], "\n")
		pos = r.start
		raw := whole[r.start:r.end]
		if len(raw) < len(whole) {
			raw = strings.Clone(raw) // Avoid retaining a large blob for a small hunk.
		}
		if err := emit(raw, lineNum); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func nextPEMMarker(ctx context.Context, whole string, pos, limit int) (pemMarkerInfo, error) {
	for dashes := 0; pos < limit; dashes++ {
		if dashes&255 == 0 {
			if err := ctx.Err(); err != nil {
				return pemMarkerInfo{}, err
			}
		}
		idx := strings.Index(whole[pos:limit], "-----")
		if idx < 0 {
			return pemMarkerInfo{}, nil //nolint:exhaustruct // Zero sentinel means no marker.
		}
		for pos += idx; pos+5 < limit && whole[pos+5] == '-'; pos++ {
		}
		if m := parsePEMMarker(whole, pos, limit); m.kind != pemNone {
			return m, nil
		}
		pos += 5
	}
	return pemMarkerInfo{}, nil //nolint:exhaustruct // Zero sentinel means no marker.
}

func parsePEMMarker(s string, pos, limit int) pemMarkerInfo {
	if pos+13 > limit {
		return pemMarkerInfo{} //nolint:exhaustruct // Too short for any PEM marker.
	}
	isBegin, labelStart := strings.EqualFold(s[pos+5:pos+10], "BEGIN"), pos+10
	if !isBegin {
		if !strings.EqualFold(s[pos+5:pos+8], "END") {
			return pemMarkerInfo{} //nolint:exhaustruct // Not a BEGIN/END marker.
		}
		labelStart = pos + 8
	}
	tail := s[labelStart:min(limit, labelStart+125)]
	if nl := strings.IndexAny(tail, "\r\n"); nl >= 0 {
		tail = tail[:nl]
	}
	label, _, ok := strings.Cut(tail, "-----")
	if !ok {
		return pemMarkerInfo{} //nolint:exhaustruct // No closing dashes on line.
	}
	end, priv := labelStart+len(label)+5, isPrivateKeyLabel(label)
	var kind pemMarker
	switch {
	case isBegin && priv:
		kind = pemBeginPrivateKey
	case isBegin:
		kind = pemBeginOther
	case priv:
		kind = pemEndKey
	default:
		kind = pemEndOther
	}
	return pemMarkerInfo{kind: kind, label: strings.TrimSpace(label), pos: pos, end: end}
}

func isMatchingPEMBlock(whole string, begin, end pemMarkerInfo) bool {
	if !strings.EqualFold(begin.label, end.label) {
		return false
	}
	return looksLikePEMBody(whole[begin.end:end.pos])
}

// looksLikePEMBody distinguishes real PEM/PGP key bodies (across raw files,
// YAML/Markdown/heredocs, quoted/concatenated literals, comments, margins, and
// single-line escaped strings) from ordinary source code sitting between
// separate BEGIN/END string constants.
func looksLikePEMBody(body string) bool {
	if nl := strings.IndexByte(body, '\n'); nl >= 0 {
		body = body[nl+1:]
	}
	if nl := strings.LastIndexByte(body, '\n'); nl >= 0 {
		// Drop the prefix on the END line itself (e.g. `> `, `key += "`, `|`).
		body = body[:nl+1]
	}
	strongB64, cleanLines, otherLines := 0, 0, 0
	hasB64Special := false
	inHeader := true
	for len(body) > 0 {
		line := body
		if nl := strings.IndexByte(body, '\n'); nl >= 0 {
			line, body = body[:nl], body[nl+1:]
		} else {
			body = ""
		}
		line = strings.TrimSpace(line)
		if line == "" {
			inHeader = false
			continue
		}
		if inHeader && isPEMArmorHeader(line) {
			continue
		}
		inHeader = false
		strong, b64Special, clean := classifyPEMLine(line)
		switch {
		case strong:
			strongB64++
			hasB64Special = hasB64Special || b64Special
		case clean:
			cleanLines++
		default:
			otherLines++
			if otherLines > 2 {
				return false
			}
		}
	}
	if strongB64 > 0 {
		return (hasB64Special || strongB64 >= 2) && otherLines*4 <= strongB64+cleanLines
	}
	return otherLines == 0 && cleanLines > 0
}

// classifyPEMLine inspects one trimmed body line without hardcoding language
// wrapper syntax. A line is "strong" when a contiguous >=32-byte base64 run
// makes up at least half its non-whitespace bytes (handling Markdown quotes,
// YAML lists, Python b"...", PHP ".", key += "...", Scala |, and comments);
// "clean" covers short trailing base64 lines and synthetic test fixtures with
// a single payload token and no code punctuation.
func classifyPEMLine(line string) (bool, bool, bool) {
	nonSpace := 0
	curB64, maxB64, longB64 := 0, 0, 0
	curSpecial, maxSpecial := false, false
	curTok, maxTok := 0, 0
	tokens := 0
	hasCodePunct := false
	flushB64 := func() {
		if curB64 >= 24 {
			longB64 += curB64
		}
		curB64, curSpecial = 0, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == ' ' || c == '\t' || c == '\r' {
			flushB64()
			curTok = 0
			continue
		}
		nonSpace++
		// Break base64 runs across literal \n / \r escapes in quoted/single-line PEMs.
		if c == '\\' && i+1 < len(line) && (line[i+1] == 'n' || line[i+1] == 'r') {
			nonSpace++
			flushB64()
			curTok = 0
			i++
			continue
		}
		isB64 := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if isB64 {
			curB64++
			if (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
				curSpecial = true
			}
			if curB64 > maxB64 {
				maxB64, maxSpecial = curB64, curSpecial
			}
		} else {
			flushB64()
		}
		if isB64 || c == '_' || c == '-' {
			if curTok == 0 {
				tokens++
			}
			curTok++
			maxTok = max(maxTok, curTok)
		} else {
			curTok = 0
			if c == '{' || c == '}' || c == '(' || c == ')' || c == '[' || c == ']' {
				hasCodePunct = true
			}
		}
	}
	flushB64()
	if nonSpace == 0 {
		return false, false, true
	}
	if maxB64 >= 32 && longB64*2 >= nonSpace {
		return true, maxSpecial, false
	}
	if !hasCodePunct && maxB64 >= 16 && maxSpecial {
		return false, false, true
	}
	return false, false, !hasCodePunct && tokens == 1 && maxTok >= 6 && maxTok*2 >= nonSpace
}

func isPEMArmorHeader(s string) bool {
	// Skip leading quote/comment/margin characters before checking "Header: ...".
	for len(s) > 0 && (s[0] == '"' || s[0] == '\'' || s[0] == '>' || s[0] == '|' || s[0] == '#' || s[0] == ';' || s[0] == '-' || s[0] == '/' || s[0] == '*' || s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	name, _, ok := strings.Cut(s, ":")
	if !ok || len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func isPrivateKeyLabel(label string) bool {
	var prefix string
	switch {
	case len(label) >= 17 && strings.EqualFold(label[len(label)-17:], "PRIVATE KEY BLOCK"):
		prefix = label[:len(label)-17]
	case len(label) >= 11 && strings.EqualFold(label[len(label)-11:], "PRIVATE KEY"):
		prefix = label[:len(label)-11]
	default:
		return false
	}
	if len(prefix) > 100 {
		return false
	}
	for i := range len(prefix) {
		c := prefix[i]
		if c != ' ' && c != '_' && c != '-' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// lineTable assigns dense IDs to parent lines in first-seen order. Each slot
// packs a 32-bit hash tag with its ID, and release clears used slots and line
// references so scratch space never pins an old blob between diffs.
type lineTable struct {
	slots       []uint64
	lines       []string
	blank       []byte
	used        []int32
	mask, count int
}

const lineTagMask = uint64(0xffffffff) << 32

var lineSeed = maphash.MakeSeed()

func (t *lineTable) reset(n int) {
	size := 16
	for size < 2*n {
		size <<= 1
	}
	if len(t.slots) < size {
		t.slots = make([]uint64, size)
	}
	t.mask, t.count = len(t.slots)-1, 0
	t.lines, t.blank, t.used = resize(t.lines, n+1)[:1], resize(t.blank, n+1)[:1], resize(t.used, n+1)[:1]
}

func (t *lineTable) release() {
	if len(t.used) == 0 {
		return
	}
	t.count = 0
	if len(t.slots) > 1<<16 {
		*t = lineTable{} //nolint:exhaustruct // Drop oversized buffers between diffs.
		return
	}
	for _, i := range t.used[1:] {
		t.slots[i] = 0
	}
	clear(t.lines)
	t.lines, t.blank, t.used = t.lines[:0], t.blank[:0], t.used[:0]
}

func (t *lineTable) insert(line string) int32 {
	h := maphash.String(lineSeed, line)
	tag := h & lineTagMask
	for i := int(h) & t.mask; ; i = (i + 1) & t.mask {
		if s := t.slots[i]; s == 0 {
			t.count++
			t.slots[i] = tag | uint64(t.count)
			t.lines, t.blank, t.used = append(t.lines, line), append(t.blank, blankFlag(line)), append(t.used, int32(i))
			return int32(t.count)
		} else if s&lineTagMask == tag && t.lines[uint32(s)] == line {
			return int32(uint32(s))
		}
	}
}

func (t *lineTable) find(line string) int32 {
	if len(t.slots) == 0 {
		return 0
	}
	h := maphash.String(lineSeed, line)
	tag := h & lineTagMask
	for i := int(h) & t.mask; ; i = (i + 1) & t.mask {
		if s := t.slots[i]; s == 0 {
			return 0
		} else if s&lineTagMask == tag && t.lines[uint32(s)] == line {
			return int32(uint32(s))
		}
	}
}

// commonLinePrefix stops at a line boundary so appending to an unterminated
// final line replaces that line instead of emitting only the appended tail.
func commonLinePrefix(a, b string) int {
	n, i := min(len(a), len(b)), 0
	for i+4096 <= n && a[i:i+4096] == b[i:i+4096] {
		i += 4096
	}
	for i+64 <= n && a[i:i+64] == b[i:i+64] {
		i += 64
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return strings.LastIndexByte(a[:i], '\n') + 1
}

func commonLineSuffix(a, b string) int {
	n, i := min(len(a), len(b)), 0
	for i+4096 <= n && a[len(a)-i-4096:len(a)-i] == b[len(b)-i-4096:len(b)-i] {
		i += 4096
	}
	for i+64 <= n && a[len(a)-i-64:len(a)-i] == b[len(b)-i-64:len(b)-i] {
		i += 64
	}
	for i < n && a[len(a)-1-i] == b[len(b)-1-i] {
		i++
	}
	if (i == len(a) || a[len(a)-1-i] == '\n') && (i == len(b) || b[len(b)-1-i] == '\n') {
		return i
	}
	if k := strings.IndexByte(a[len(a)-i:], '\n'); k >= 0 {
		return i - k - 1
	}
	return 0
}

const (
	lineAbsent = iota
	lineMatched
	lineCommon
)

func blankFlag(line string) byte {
	for i := range len(line) {
		switch line[i] {
		case ' ', '\t', '\n', '\v', '\f', '\r':
			continue
		}
		if line[i] < utf8.RuneSelf {
			return 0
		}
		if strings.TrimSpace(line) == "" {
			return 1
		}
		return 0
	}
	return 1
}

// classifyLines marks lines absent from the other version, matched, or too
// common (Git's sqrt(N) threshold, plus blank lines) to anchor edits safely.
func classifyLines(classes []byte, lines, other []int32) {
	limit := 1
	for n := len(lines); n > 0; n >>= 2 {
		limit <<= 1
	}
	limit = min(limit, 1024)
	for i, id := range lines {
		switch n := int(other[id]); {
		case n == 0:
			classes[i] = lineAbsent
		case n >= limit || classes[i] == 1:
			classes[i] = lineCommon
		default:
			classes[i] = lineMatched
		}
	}
}

// searchable matches Git's xdl_clean_mmatch: omit a common/blank line surrounded
// by unmatched lines so it cannot split a new multiline block (such as a PEM key).
func searchable(classes []byte, i int) bool {
	if classes[i] != lineCommon {
		return classes[i] == lineMatched
	}
	absent, common := 0, 2
	for _, dir := range [2][2]int{{-1, max(i-100, 0) - 1}, {1, min(i+100, len(classes)-1) + 1}} {
		sideAbsent := 0
		for j := i + dir[0]; j != dir[1] && classes[j] != lineMatched; j += dir[0] {
			if classes[j] == lineAbsent {
				sideAbsent++
			} else {
				common++
			}
		}
		if sideAbsent == 0 {
			return true
		}
		absent += sideAbsent
	}
	return common*4 >= common+absent
}

// decodeText classifies raw blob content as text or binary and decodes UTF-16
// text so that it diffs by line.
func decodeText(ctx context.Context, raw string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if isBinary(raw) {
		return raw, true, nil
	}
	return codec.DecodeUTF16(raw), false, nil
}

// isBinary is Git's binary check, except that NULs don't count if nearly all of
// them pad UTF-16 text. A few can remain in such a file: a stray NUL, or
// characters like U+4E00 that come before the first ASCII. The shortest text
// that is recognized has eight, so one can always remain.
func isBinary(raw string) bool {
	raw = raw[:min(len(raw), binarySniffBytes)]
	nuls := strings.Count(raw, "\x00")
	return nuls > 0 && strings.Count(codec.DecodeUTF16(raw), "\x00")*8 > nuls
}

func (w *worker) content(ctx context.Context, e gitobj.ChangeEntry, isDest bool) (string, bool, error) {
	if e.TreeEntry.Mode == filemode.Submodule {
		return "Subproject commit " + e.TreeEntry.Hash.String() + "\n", false, nil
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	maxBlob := w.source.MaxBlobBytes
	if maxBlob == 0 {
		maxBlob = defaultMaxBlobBytes
	}
	checkArchive := isDest && w.source.MaxArchiveDepth > 0
	skip := binarySkipPolicy{
		path: e.Name, maxBlobBytes: maxBlob, checkArchive: checkArchive,
		enabled: !checkArchive || w.source.BuiltinArchiveFormats,
	}
	obj, err := w.store.readWithOptions(e.TreeEntry.Hash, true, skip)
	if errors.Is(err, errSkippedBinary) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if obj.kind != gitobj.BlobObject {
		return "", false, gitobj.ErrObjectNotFound
	}
	if err := w.source.checkBlobSize(e.TreeEntry.Hash, obj.Size()); err != nil {
		return "", false, err
	}
	return decodeText(ctx, obj.raw)
}

func (w *worker) archive(ctx context.Context, path, raw string, attrs map[string]string, yield sources.FragmentsFunc) error {
	if w.source.MaxArchiveDepth <= 0 || (w.source.BuiltinArchiveFormats && !filesystem.MaybeBuiltinArchive(path, raw)) {
		return nil
	}
	source := filesystem.File{
		Logger: w.source.Logger, Content: contextReader{ctx: ctx, r: strings.NewReader(raw)},
		Path: path, Symlink: "", DetectArchive: false, StrictArchives: false,
		Attributes: attrs, Prefilter: w.source.Prefilter,
		MaxArchiveDepth: w.source.MaxArchiveDepth, BuiltinArchiveFormats: w.source.BuiltinArchiveFormats,
	}
	return source.ArchiveFragments(ctx, yield)
}
