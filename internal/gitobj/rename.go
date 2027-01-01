package gitobj

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
)

type DiffTreeOptions = object.DiffTreeOptions

// UncachedObjectReader is an optional extension of ObjectReader for callers
// that want to read an object once without populating an underlying cache.
type UncachedObjectReader interface {
	EncodedObjectUncached(kind ObjectType, id Hash) (EncodedObject, error)
}

const (
	binarySniffLen  = 8000
	keyShift        = 32
	maxCountValue   = (1 << keyShift) - 1
	invIndexMinSrcs = 4
	invIndexMinDsts = 16
	maxInvPostings  = 250000
)

var errIndexFull = errors.New("index is full")

// DetectRenames pairs deleted and added entries that represent exact or inexact
// file renames, preserving go-git v5's scoring, limits, and path ordering.
func DetectRenames(changes Changes, opts *DiffTreeOptions) (Changes, error) {
	if opts == nil {
		opts = object.DefaultDiffTreeOptions
	}
	var added, deleted []*Change
	numModified := 0
	for _, c := range changes {
		switch {
		case c.From.Name == "" && c.To.Name == "":
			return nil, errors.New("malformed change: empty from and to")
		case c.From.Name == "":
			added = append(added, c)
		case c.To.Name == "":
			deleted = append(deleted, c)
		default:
			numModified++
		}
	}
	var renames []*Change
	if len(added) > 0 && len(deleted) > 0 {
		added, deleted, renames = detectExactRenames(added, deleted, int(opts.RenameLimit))
		if !opts.OnlyExactRenames && len(added) > 0 && len(deleted) > 0 {
			var inexact []*Change
			var err error
			if added, deleted, inexact, err = detectContentRenames(added, deleted, int(opts.RenameScore), int(opts.RenameLimit)); err != nil {
				return nil, err
			}
			renames = append(renames, inexact...)
		}
	}
	result := make(Changes, 0, len(added)+len(deleted)+numModified+len(renames))
	result = append(result, added...)
	result = append(result, deleted...)
	if numModified > 0 {
		for _, c := range changes {
			if c.From.Name != "" && c.To.Name != "" {
				result = append(result, c)
			}
		}
	}
	result = append(result, renames...)
	if !changesSorted(result) {
		slices.SortStableFunc(result, func(a, b *Change) int { return strings.Compare(changeSortName(a), changeSortName(b)) })
	}
	return result, nil
}

type similarityPair struct{ added, deleted, score int }

func comparePair(a, b similarityPair) int {
	if c := cmp.Compare(a.score, b.score); c != 0 {
		return c
	}
	if c := cmp.Compare(a.added, b.added); c != 0 {
		return c
	}
	return cmp.Compare(a.deleted, b.deleted)
}

func detectExactRenames(added, deleted []*Change, renameLimit int) ([]*Change, []*Change, []*Change) {
	if len(added) == 1 && len(deleted) == 1 {
		if added[0].To.TreeEntry.Hash == deleted[0].From.TreeEntry.Hash && added[0].To.TreeEntry.Mode == deleted[0].From.TreeEntry.Mode {
			return nil, nil, []*Change{{From: deleted[0].From, To: added[0].To}}
		}
		return added, deleted, nil
	}
	delByHash := make(map[Hash][]int, len(deleted))
	for i, c := range deleted {
		delByHash[c.From.TreeEntry.Hash] = append(delByHash[c.From.TreeEntry.Hash], i)
	}
	var addByHash map[Hash][]int
	var shared []Hash
	for i, c := range added {
		h := c.To.TreeEntry.Hash
		if _, ok := delByHash[h]; !ok {
			continue
		}
		if addByHash == nil {
			addByHash = make(map[Hash][]int, min(len(added), len(delByHash)))
		}
		if _, exists := addByHash[h]; !exists {
			shared = append(shared, h)
		}
		addByHash[h] = append(addByHash[h], i)
	}
	if len(shared) == 0 {
		return added, deleted, nil
	}
	var renames []*Change
	for _, h := range shared {
		adds, dels := addByHash[h], delByHash[h]
		if len(adds) > 1 && len(dels) > 1 {
			maxSize := len(adds) * len(dels)
			if renameLimit > 0 {
				maxSize = min(maxSize, renameLimit)
			}
			matrix := make([]similarityPair, 0, maxSize)
			for di, delPos := range dels {
				for ai, addPos := range adds {
					matrix = append(matrix, similarityPair{added: ai, deleted: di, score: nameSimilarityScore(added[addPos].To.Name, deleted[delPos].From.Name)})
					if len(matrix) >= maxSize {
						break
					}
				}
				if len(matrix) >= maxSize {
					break
				}
			}
			slices.SortFunc(matrix, comparePair)
			for i := len(matrix) - 1; i >= 0; i-- {
				ap, dp := adds[matrix[i].added], dels[matrix[i].deleted]
				if added[ap] != nil && deleted[dp] != nil {
					renames = append(renames, &Change{From: deleted[dp].From, To: added[ap].To})
					added[ap], deleted[dp] = nil, nil
				}
			}
			continue
		}
		addIdx, delIdx := adds[0], dels[0]
		if len(dels) > 1 {
			delIdx = bestNameMatch(added[addIdx].To.Name, deleted, dels)
		} else if len(adds) > 1 {
			addIdx = bestNameMatch(deleted[delIdx].From.Name, added, adds)
		}
		if addIdx >= 0 && delIdx >= 0 && added[addIdx].To.TreeEntry.Mode == deleted[delIdx].From.TreeEntry.Mode {
			renames = append(renames, &Change{From: deleted[delIdx].From, To: added[addIdx].To})
			added[addIdx], deleted[delIdx] = nil, nil
		}
	}
	if len(renames) > 0 {
		isNil := func(c *Change) bool { return c == nil }
		added, deleted = slices.DeleteFunc(added, isNil), slices.DeleteFunc(deleted, isNil)
	}
	return added, deleted, renames
}

func detectContentRenames(dsts, srcs []*Change, renameScore, renameLimit int) ([]*Change, []*Change, []*Change, error) {
	if renameLimit > 0 && max(len(dsts), len(srcs)) > renameLimit {
		return dsts, srcs, nil, nil
	}
	matrix, err := buildSimilarityMatrix(srcs, dsts, renameScore)
	if err != nil || len(matrix) == 0 {
		return dsts, srcs, nil, err
	}
	var renames []*Change
	for i := len(matrix) - 1; i >= 0; i-- {
		if p := matrix[i]; dsts[p.added] != nil && srcs[p.deleted] != nil {
			renames = append(renames, &Change{From: srcs[p.deleted].From, To: dsts[p.added].To})
			dsts[p.added], srcs[p.deleted] = nil, nil
		}
	}
	isNil := func(c *Change) bool { return c == nil }
	return slices.DeleteFunc(dsts, isNil), slices.DeleteFunc(srcs, isNil), renames, nil
}

type keyCountPair uint64

type invPosting struct{ next, dstIdx, count uint32 }

type simScratch struct {
	srcEntries, dstArena []keyCountPair
	invHead              map[uint32]uint32
	invPostings          []invPosting
	matchingDsts         []int
	commonBuf            []uint64
}

var simScratchPool = sync.Pool{New: func() any { return new(simScratch) }}

func putSimScratch(s *simScratch) {
	if cap(s.srcEntries) > 1<<14 || cap(s.dstArena) > 1<<16 || len(s.invHead) > 1<<15 || cap(s.invPostings) > 1<<15 {
		return
	}
	clear(s.invHead)
	s.srcEntries, s.dstArena, s.invPostings = s.srcEntries[:0], s.dstArena[:0], s.invPostings[:0]
	s.matchingDsts, s.commonBuf = s.matchingDsts[:0], s.commonBuf[:0]
	simScratchPool.Put(s)
}

type dstSimilarity struct {
	size              int64 // 0 = unloaded; otherwise blob.Size() + 1
	hashed            uint64
	start, end        int
	indexed, tooLarge bool
}

func buildSimilarityMatrix(srcs, dsts []*Change, renameScore int) ([]similarityPair, error) {
	isReg := func(e ChangeEntry) bool { return e.TreeEntry.Mode == filemode.Regular }
	if !slices.ContainsFunc(srcs, func(c *Change) bool { return isReg(c.From) }) ||
		!slices.ContainsFunc(dsts, func(c *Change) bool { return isReg(c.To) }) {
		return nil, nil
	}
	scratch := simScratchPool.Get().(*simScratch)
	defer putSimScratch(scratch)

	dstStates := make([]dstSimilarity, len(dsts))
	useInv := len(srcs) >= invIndexMinSrcs && len(dsts) >= invIndexMinDsts
	var matrix []similarityPair
	var commonBuf []uint64
	scorePair := func(srcIdx, dstIdx int, srcHashed, common uint64) {
		maxHashed := max(srcHashed, dstStates[dstIdx].hashed)
		if common == 0 && maxHashed != 0 && renameScore > 1 {
			return
		}
		contentScore := 10000
		if maxHashed != 0 {
			contentScore = int(common * 10000 / maxHashed)
		}
		nameScore := nameSimilarityScore(srcs[srcIdx].From.Name, dsts[dstIdx].To.Name) * 100
		if score := (contentScore*99 + nameScore) / 10000; score >= renameScore {
			matrix = append(matrix, similarityPair{added: dstIdx, deleted: srcIdx, score: score})
		}
	}

outerLoop:
	for srcIdx, src := range srcs {
		if !isReg(src.From) {
			continue
		}
		var from EncodedObject
		var srcSize int64
		var srcHashed uint64
		srcReady, matchingDsts := false, scratch.matchingDsts[:0]
		for dstIdx, dst := range dsts {
			ds := &dstStates[dstIdx]
			if !isReg(dst.To) || ds.tooLarge {
				continue
			}
			if srcSize == 0 {
				var err error
				if from, err = readBlob(src.From, true); err != nil {
					return nil, err
				}
				srcSize = from.Size() + 1
			}
			var to EncodedObject
			if ds.size == 0 {
				var err error
				if to, err = readBlob(dst.To, false); err != nil {
					return nil, err
				}
				ds.size = to.Size() + 1
			}
			if int(min(srcSize, ds.size)*100/max(srcSize, ds.size)) < renameScore {
				continue
			}
			if !srcReady {
				raw, err := objectText(from)
				if err != nil {
					return nil, err
				}
				from = nil
				if srcHashed, scratch.srcEntries, err = hashChunks(raw, scratch.srcEntries[:0]); err != nil {
					if errors.Is(err, errIndexFull) {
						continue outerLoop
					}
					return nil, err
				}
				srcReady = true
			}
			if !ds.indexed {
				if to == nil {
					var err error
					if to, err = readBlob(dst.To, false); err != nil {
						return nil, err
					}
				}
				raw, err := objectText(to)
				if err != nil {
					return nil, err
				}
				start := len(scratch.dstArena)
				var hashed uint64
				if hashed, scratch.dstArena, err = hashChunks(raw, scratch.dstArena); err != nil {
					scratch.dstArena = scratch.dstArena[:start]
					if errors.Is(err, errIndexFull) {
						ds.tooLarge = true
						continue
					}
					return nil, err
				}
				ds.hashed, ds.start, ds.end, ds.indexed = hashed, start, len(scratch.dstArena), true
				if useInv && !scratch.invAdd(scratch.dstArena[ds.start:ds.end], uint32(dstIdx)) {
					useInv = false
				}
			}
			if useInv {
				matchingDsts = append(matchingDsts, dstIdx)
			} else {
				scorePair(srcIdx, dstIdx, srcHashed, commonCount(scratch.srcEntries, scratch.dstArena[ds.start:ds.end]))
			}
		}
		scratch.matchingDsts = matchingDsts[:0]
		if len(matchingDsts) == 0 {
			continue
		}
		if !useInv || len(matchingDsts) <= 2 {
			for _, dstIdx := range matchingDsts {
				ds := &dstStates[dstIdx]
				scorePair(srcIdx, dstIdx, srcHashed, commonCount(scratch.srcEntries, scratch.dstArena[ds.start:ds.end]))
			}
			continue
		}
		if len(commonBuf) < len(dsts) {
			commonBuf = slices.Grow(scratch.commonBuf[:0], len(dsts))[:len(dsts)]
			scratch.commonBuf = commonBuf
		}
		for _, v := range scratch.srcEntries {
			srcCnt := uint32(v)
			for p := scratch.invHead[uint32(v>>keyShift)]; p != 0; p = scratch.invPostings[p].next {
				post := scratch.invPostings[p]
				commonBuf[post.dstIdx] += uint64(min(srcCnt, post.count))
			}
		}
		for _, dstIdx := range matchingDsts {
			scorePair(srcIdx, dstIdx, srcHashed, commonBuf[dstIdx])
		}
		clear(commonBuf)
	}
	slices.SortFunc(matrix, comparePair)
	return matrix, nil
}

func (s *simScratch) invAdd(entries []keyCountPair, dstIdx uint32) bool {
	if len(entries) == 0 {
		return true
	}
	if max(len(s.invPostings), 1)+len(entries) > maxInvPostings {
		return false
	}
	if len(s.invPostings) == 0 {
		s.invPostings = append(s.invPostings, invPosting{next: 0, dstIdx: 0, count: 0})
	}
	if s.invHead == nil {
		s.invHead = make(map[uint32]uint32, min(len(entries)*16, 1<<15))
	}
	s.invPostings = slices.Grow(s.invPostings, len(entries))
	for _, v := range entries {
		key, idx := uint32(v>>keyShift), uint32(len(s.invPostings))
		s.invPostings = append(s.invPostings, invPosting{next: s.invHead[key], dstIdx: dstIdx, count: uint32(v)})
		s.invHead[key] = idx
	}
	return true
}

func hashChunks(raw string, out []keyCountPair) (uint64, []keyCountPair, error) {
	if len(raw) == 0 {
		return 0, out, nil
	}
	isBin := strings.IndexByte(raw[:min(len(raw), binarySniffLen)], 0) >= 0
	hasCR := !isBin && strings.IndexByte(raw, '\r') >= 0
	start := len(out)
	out = slices.Grow(out, len(raw)/32+1)

	var hashed uint64
	for pos := 0; pos < len(raw); {
		hash := uint32(5381)
		var cnt uint64
		if !hasCR {
			chunk := raw[pos:min(pos+64, len(raw))]
			k := len(chunk)
			for j := range len(chunk) {
				if chunk[j] == '\n' {
					k = j + 1
					break
				}
				hash = (hash << 5) + hash + uint32(chunk[j])
			}
			pos, cnt = pos+k, uint64(k)
		} else {
			for n := 0; pos < len(raw); {
				n++
				c := raw[pos]
				pos++
				if c == '\r' && pos < len(raw) && pos&4095 != 0 && raw[pos] == '\n' {
					continue
				}
				cnt++
				if c == '\n' {
					break
				}
				hash = (hash << 5) + hash + uint32(c)
				if n >= 64 {
					break
				}
			}
		}
		hashed += cnt
		out = append(out, keyCountPair(uint64((hash*0x9e370001)>>1)<<keyShift|cnt))
	}
	slices.Sort(out[start:])
	w := start
	for i := start; i < len(out); i++ {
		if w > start && out[w-1]>>keyShift == out[i]>>keyShift {
			total := (uint64(out[w-1]) & maxCountValue) + (uint64(out[i]) & maxCountValue)
			if total > maxCountValue {
				return 0, out[:start], errIndexFull
			}
			out[w-1] = keyCountPair(uint64(out[w-1]>>keyShift)<<keyShift | total)
		} else {
			out[w] = out[i]
			w++
		}
	}
	return hashed, out[:w], nil
}

func readBlob(e ChangeEntry, uncached bool) (EncodedObject, error) {
	if e.Tree == nil || e.Tree.store == nil {
		return nil, ErrObjectNotFound
	}
	var o EncodedObject
	var err error
	if r, ok := e.Tree.store.(UncachedObjectReader); uncached && ok {
		o, err = r.EncodedObjectUncached(BlobObject, e.TreeEntry.Hash)
	} else {
		o, err = e.Tree.store.EncodedObject(BlobObject, e.TreeEntry.Hash)
	}
	if err != nil {
		return nil, err
	}
	if o.Type() != BlobObject {
		return nil, object.ErrUnsupportedObject
	}
	return o, nil
}

func commonCount(src, dst []keyCountPair) uint64 {
	if len(src) == 0 || len(dst) == 0 ||
		src[len(src)-1]>>keyShift < dst[0]>>keyShift ||
		dst[len(dst)-1]>>keyShift < src[0]>>keyShift {
		return 0
	}
	var common uint64
	for si, di := 0, 0; si < len(src) && di < len(dst); {
		sk, dk := src[si]>>keyShift, dst[di]>>keyShift
		switch {
		case sk == dk:
			common += uint64(min(src[si]&maxCountValue, dst[di]&maxCountValue))
			si++
			di++
		case sk < dk:
			si++
		default:
			di++
		}
	}
	return common
}

func bestNameMatch(name string, changes []*Change, indices []int) int {
	bestIdx, bestScore := -1, 0
	for _, idx := range indices {
		if score := nameSimilarityScore(name, changeSortName(changes[idx])); score > bestScore {
			bestScore, bestIdx = score, idx
		}
	}
	return bestIdx
}

func nameSimilarityScore(a, b string) int {
	aDir, bDir := strings.LastIndexByte(a, '/')+1, strings.LastIndexByte(b, '/')+1
	dirMin, dirMax := min(aDir, bDir), max(aDir, bDir)
	dirLtr, dirRtl := 100, 100
	if dirMax > 0 {
		sim := 0
		for sim < dirMin && a[sim] == b[sim] {
			sim++
		}
		if dirLtr = sim * 100 / dirMax; dirLtr < 100 {
			sim = 0
			for sim < dirMin && a[aDir-1-sim] == b[bDir-1-sim] {
				sim++
			}
			dirRtl = sim * 100 / dirMax
		}
	}
	fileMin, fileMax := min(len(a)-aDir, len(b)-bDir), max(len(a)-aDir, len(b)-bDir)
	fileScore := 0
	if fileMax > 0 {
		sim := 0
		for sim < fileMin && a[len(a)-1-sim] == b[len(b)-1-sim] {
			sim++
		}
		fileScore = sim * 100 / fileMax
	}
	return ((dirLtr+dirRtl)*25 + fileScore*50) / 100
}

func changeSortName(c *Change) string {
	if c.From.Name != "" {
		return c.From.Name
	}
	return c.To.Name
}

func changesSorted(changes Changes) bool {
	for i := 1; i < len(changes); i++ {
		if changeSortName(changes[i-1]) > changeSortName(changes[i]) {
			return false
		}
	}
	return true
}
