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

type Blob struct{ Hash Hash }

const (
	binarySniffLen      = 8000
	keyShift            = 32
	maxCountValue       = (1 << keyShift) - 1
	minHashBits         = 5       // 32 slots (256 B)
	maxInitHashBits     = 14      // 16384 slots (128 KiB)
	maxHashBits         = 30      // matches go-git/v5
	maxPooledTableCap   = 1 << 14 // 16384 slots (128 KiB)
	maxPooledSliceCap   = 1 << 14 // 16384 entries (128 KiB)
	maxPooledArenaCap   = 1 << 16 // 65536 entries (512 KiB)
	maxPooledInvKeys    = 1 << 15 // 32768 keys
	maxPooledInvPostCap = 1 << 15 // 32768 postings (384 KiB)
	invIndexMinSrcs     = 4
	invIndexMinDsts     = 16
	maxInvPostings      = 250000
)

var errIndexFull = errors.New("index is full")

// DetectRenames pairs deleted and added entries that represent exact or inexact
// file renames, preserving go-git v5's scoring, limits, and path ordering.
// SHA-1 and SHA-256 object IDs are compared natively without truncation.
func DetectRenames(changes Changes, opts *DiffTreeOptions) (Changes, error) {
	if opts == nil {
		opts = object.DefaultDiffTreeOptions
	}

	var (
		added       []*Change
		deleted     []*Change
		numModified int
	)
	for _, c := range changes {
		fromEmpty := c.From.Name == ""
		toEmpty := c.To.Name == ""
		switch {
		case fromEmpty && toEmpty:
			return nil, errors.New("malformed change: empty from and to")
		case fromEmpty:
			added = append(added, c)
		case toEmpty:
			deleted = append(deleted, c)
		default:
			numModified++
		}
	}

	var renames []*Change
	if len(added) > 0 && len(deleted) > 0 {
		d := renameDetector{
			added:       added,
			deleted:     deleted,
			renames:     nil,
			renameScore: int(opts.RenameScore),
			renameLimit: int(opts.RenameLimit),
		}
		d.detectExactRenames()
		if !opts.OnlyExactRenames && len(d.added) > 0 && len(d.deleted) > 0 {
			if err := d.detectContentRenames(); err != nil {
				return nil, err
			}
		}
		added = d.added
		deleted = d.deleted
		renames = d.renames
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
		slices.SortStableFunc(result, func(a, b *Change) int {
			return strings.Compare(changeSortName(a), changeSortName(b))
		})
	}
	return result, nil
}

type renameDetector struct {
	added       []*Change
	deleted     []*Change
	renames     []*Change
	renameScore int
	renameLimit int
}

// indexBucket stores one or more slice indices without allocating a backing
// slice for the common single-element case.
type indexBucket struct {
	first int
	rest  []int
}

func (b indexBucket) indices() []int {
	out := make([]int, 1+len(b.rest))
	out[0] = b.first
	copy(out[1:], b.rest)
	return out
}

func (d *renameDetector) detectExactRenames() {
	if len(d.added) == 1 && len(d.deleted) == 1 {
		add, del := d.added[0], d.deleted[0]
		if add.To.TreeEntry.Hash == del.From.TreeEntry.Hash && add.To.TreeEntry.Mode == del.From.TreeEntry.Mode {
			d.renames = append(d.renames, &Change{From: del.From, To: add.To})
			d.added = nil
			d.deleted = nil
		}
		return
	}

	delByHash := make(map[Hash]indexBucket, len(d.deleted))
	for i, c := range d.deleted {
		h := c.From.TreeEntry.Hash
		if b, ok := delByHash[h]; ok {
			b.rest = append(b.rest, i)
			delByHash[h] = b
		} else {
			delByHash[h] = indexBucket{first: i, rest: nil}
		}
	}

	var (
		addByHash    map[Hash]indexBucket
		sharedHashes []Hash
	)
	for i, c := range d.added {
		h := c.To.TreeEntry.Hash
		if _, ok := delByHash[h]; !ok {
			continue
		}
		if addByHash == nil {
			addByHash = make(map[Hash]indexBucket, min(len(d.added), len(delByHash)))
		}
		if b, ok := addByHash[h]; ok {
			b.rest = append(b.rest, i)
			addByHash[h] = b
		} else {
			addByHash[h] = indexBucket{first: i, rest: nil}
			sharedHashes = append(sharedHashes, h)
		}
	}
	if len(sharedHashes) == 0 {
		return
	}

	matched := false
	for _, h := range sharedHashes {
		addB := addByHash[h]
		delB := delByHash[h]
		var addIdx, delIdx int
		switch {
		case len(addB.rest) == 0 && len(delB.rest) == 0:
			addIdx, delIdx = addB.first, delB.first
		case len(addB.rest) == 0:
			addIdx = addB.first
			delIdx = bestNameMatch(d.added[addIdx].To.Name, d.deleted, delB)
		case len(delB.rest) == 0:
			delIdx = delB.first
			addIdx = bestNameMatch(d.deleted[delIdx].From.Name, d.added, addB)
		default:
			if d.matchExactMatrix(addB.indices(), delB.indices()) {
				matched = true
			}
			continue
		}
		// When no candidate matches by path or mode, keep the entries
		// unmatched instead of dropping them from the diff output.
		if addIdx < 0 || delIdx < 0 {
			continue
		}
		add, del := d.added[addIdx], d.deleted[delIdx]
		if add.To.TreeEntry.Mode == del.From.TreeEntry.Mode {
			d.renames = append(d.renames, &Change{From: del.From, To: add.To})
			d.added[addIdx] = nil
			d.deleted[delIdx] = nil
			matched = true
		}
	}

	if matched {
		d.added = slices.DeleteFunc(d.added, func(c *Change) bool { return c == nil })
		d.deleted = slices.DeleteFunc(d.deleted, func(c *Change) bool { return c == nil })
	}
}

func (d *renameDetector) matchExactMatrix(addIdxs, delIdxs []int) bool {
	maxSize := len(delIdxs) * len(addIdxs)
	if d.renameLimit > 0 && d.renameLimit < maxSize {
		maxSize = d.renameLimit
	}
	matrix := make([]similarityPair, 0, maxSize)
	for di, delPos := range delIdxs {
		delName := d.deleted[delPos].From.Name
		for ai, addPos := range addIdxs {
			score := nameSimilarityScore(d.added[addPos].To.Name, delName)
			matrix = append(matrix, similarityPair{added: ai, deleted: di, score: score})
			if len(matrix) >= maxSize {
				break
			}
		}
		if len(matrix) >= maxSize {
			break
		}
	}

	slices.SortFunc(matrix, comparePair)

	matched := false
	for i := len(matrix) - 1; i >= 0; i-- {
		addPos := addIdxs[matrix[i].added]
		delPos := delIdxs[matrix[i].deleted]
		add := d.added[addPos]
		del := d.deleted[delPos]
		if add == nil || del == nil {
			continue
		}
		d.renames = append(d.renames, &Change{From: del.From, To: add.To})
		d.added[addPos] = nil
		d.deleted[delPos] = nil
		matched = true
	}
	return matched
}

func (d *renameDetector) detectContentRenames() error {
	cnt := max(len(d.added), len(d.deleted))
	if d.renameLimit > 0 && cnt > d.renameLimit {
		return nil
	}

	srcs, dsts := d.deleted, d.added
	matrix, err := buildSimilarityMatrix(srcs, dsts, d.renameScore)
	if err != nil {
		return err
	}
	if len(matrix) == 0 {
		return nil
	}

	for i := len(matrix) - 1; i >= 0; i-- {
		pair := matrix[i]
		src := srcs[pair.deleted]
		dst := dsts[pair.added]
		if dst == nil || src == nil {
			continue
		}
		d.renames = append(d.renames, &Change{From: src.From, To: dst.To})
		dsts[pair.added] = nil
		srcs[pair.deleted] = nil
	}

	d.added = slices.DeleteFunc(dsts, func(c *Change) bool { return c == nil })
	d.deleted = slices.DeleteFunc(srcs, func(c *Change) bool { return c == nil })
	return nil
}

type similarityPair struct {
	added   int
	deleted int
	score   int
}

func comparePair(a, b similarityPair) int {
	if c := cmp.Compare(a.score, b.score); c != 0 {
		return c
	}
	if c := cmp.Compare(a.added, b.added); c != 0 {
		return c
	}
	return cmp.Compare(a.deleted, b.deleted)
}

type dstSimilarity struct {
	size     int64  // 0 = unloaded; otherwise blob.Size() + 1
	hashed   uint64 // total hashed byte weight
	start    int    // start index into simScratch.dstArena
	end      int    // end index into simScratch.dstArena
	indexed  bool
	tooLarge bool
}

func buildSimilarityMatrix(srcs, dsts []*Change, renameScore int) ([]similarityPair, error) {
	if !slices.ContainsFunc(srcs, func(c *Change) bool { return c.From.TreeEntry.Mode == filemode.Regular }) ||
		!slices.ContainsFunc(dsts, func(c *Change) bool { return c.To.TreeEntry.Mode == filemode.Regular }) {
		return nil, nil
	}

	scratch := simScratchPool.Get().(*simScratch)
	defer putSimScratch(scratch)

	dstStates := make([]dstSimilarity, len(dsts))
	var matrix []similarityPair

	useInv := len(srcs) >= invIndexMinSrcs && len(dsts) >= invIndexMinDsts
	matchingDsts := scratch.matchingDsts[:0]
	var commonBuf []uint64

	scorePair := func(srcIdx, dstIdx int, srcHashed, common uint64) {
		ds := &dstStates[dstIdx]
		maxHashed := max(srcHashed, ds.hashed)
		// When common == 0 on non-empty files, contentScore is 0 and nameScore
		// contributes at most 1 to the final 0..100 score.
		if common == 0 && maxHashed != 0 && renameScore > 1 {
			return
		}
		contentScore := 10000
		if maxHashed != 0 {
			contentScore = int(common * 10000 / maxHashed)
		}
		nameScore := nameSimilarityScore(srcs[srcIdx].From.Name, dsts[dstIdx].To.Name) * 100
		score := (contentScore*99 + nameScore) / 10000
		if score < renameScore {
			return
		}
		if matrix == nil {
			matrix = make([]similarityPair, 0, min(len(srcs), len(dsts)))
		}
		matrix = append(matrix, similarityPair{added: dstIdx, deleted: srcIdx, score: score})
	}

outerLoop:
	for srcIdx, src := range srcs {
		if src.From.TreeEntry.Mode != filemode.Regular {
			continue
		}

		var (
			from      EncodedObject
			srcSize   int64
			srcHashed uint64
			srcReady  bool
		)
		matchingDsts = matchingDsts[:0]

		for dstIdx, dst := range dsts {
			if dst.To.TreeEntry.Mode != filemode.Regular {
				continue
			}

			ds := &dstStates[dstIdx]
			if ds.tooLarge {
				continue
			}

			if srcSize == 0 {
				var err error
				from, err = readBlob(src.From, true)
				if err != nil {
					return nil, err
				}
				srcSize = from.Size() + 1
			}

			var to EncodedObject
			if ds.size == 0 {
				var err error
				to, err = readBlob(dst.To, false)
				if err != nil {
					return nil, err
				}
				ds.size = to.Size() + 1
			}

			minSize, maxSize := srcSize, ds.size
			if ds.size < srcSize {
				minSize, maxSize = ds.size, srcSize
			}
			if int(minSize*100/maxSize) < renameScore {
				continue
			}

			if !srcReady {
				raw, err := objectText(from)
				if err != nil {
					return nil, err
				}
				from = nil
				var entries []keyCountPair
				srcHashed, entries, err = scratch.hashRaw(raw, scratch.srcEntries[:0])
				scratch.srcEntries = entries
				if err != nil {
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
					to, err = readBlob(dst.To, false)
					if err != nil {
						return nil, err
					}
				}
				raw, err := objectText(to)
				if err != nil {
					return nil, err
				}
				start := len(scratch.dstArena)
				hashed, arena, err := scratch.hashRaw(raw, scratch.dstArena)
				scratch.dstArena = arena
				if err != nil {
					scratch.dstArena = scratch.dstArena[:start]
					if errors.Is(err, errIndexFull) {
						ds.tooLarge = true
						continue
					}
					return nil, err
				}
				ds.hashed = hashed
				ds.start = start
				ds.end = len(scratch.dstArena)
				ds.indexed = true

				if useInv && !scratch.invAdd(scratch.dstArena[ds.start:ds.end], uint32(dstIdx)) {
					useInv = false
				}
			}

			if useInv {
				matchingDsts = append(matchingDsts, dstIdx)
				continue
			}

			c := commonCount(scratch.srcEntries, scratch.dstArena[ds.start:ds.end])
			scorePair(srcIdx, dstIdx, srcHashed, c)
		}

		if len(matchingDsts) == 0 {
			continue
		}
		if !useInv || len(matchingDsts) <= 2 {
			for _, dstIdx := range matchingDsts {
				ds := &dstStates[dstIdx]
				c := commonCount(scratch.srcEntries, scratch.dstArena[ds.start:ds.end])
				scorePair(srcIdx, dstIdx, srcHashed, c)
			}
			continue
		}

		if len(commonBuf) < len(dsts) {
			commonBuf = slices.Grow(scratch.commonBuf[:0], len(dsts))[:len(dsts)]
			scratch.commonBuf = commonBuf
		}
		scratch.invAccumulate(scratch.srcEntries, commonBuf)
		for _, dstIdx := range matchingDsts {
			scorePair(srcIdx, dstIdx, srcHashed, commonBuf[dstIdx])
		}
		clear(commonBuf)
	}
	scratch.matchingDsts = matchingDsts[:0]

	slices.SortFunc(matrix, comparePair)
	return matrix, nil
}

func readBlob(e ChangeEntry, uncached bool) (EncodedObject, error) {
	if e.Tree == nil || e.Tree.store == nil {
		return nil, ErrObjectNotFound
	}
	var (
		o   EncodedObject
		err error
	)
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

// keyCountPair packs a 31-bit hash key in the upper 32 bits and its cumulative
// byte count in the lower 32 bits, matching go-git/v5's SimilarityIndex.
type keyCountPair uint64

type invPosting struct {
	next   uint32 // 1-based index into simScratch.invPostings; 0 means end
	dstIdx uint32
	count  uint32
}

// simScratch holds reusable open-addressing, arena, and inverted-index buffers
// for one in-flight buildSimilarityMatrix call.
// Invariant: between hashRaw calls, all elements in table[:cap(table)] are 0,
// and between buildSimilarityMatrix calls, invHead is empty or nil.
type simScratch struct {
	table        []keyCountPair
	srcEntries   []keyCountPair
	dstArena     []keyCountPair
	hashBits     int
	growAt       int
	numHashes    int
	invHead      map[uint32]uint32
	invPostings  []invPosting
	matchingDsts []int
	commonBuf    []uint64
}

var simScratchPool = sync.Pool{
	New: func() any { return new(simScratch) },
}

func resetSlice[S ~[]E, E any](s S, maxCap int) S {
	if cap(s) > maxCap {
		return nil
	}
	return s[:0]
}

func putSimScratch(s *simScratch) {
	s.table = resetSlice(s.table, maxPooledTableCap)
	s.srcEntries = resetSlice(s.srcEntries, maxPooledSliceCap)
	s.dstArena = resetSlice(s.dstArena, maxPooledArenaCap)
	if len(s.invHead) > maxPooledInvKeys {
		s.invHead = nil
	} else {
		clear(s.invHead)
	}
	s.invPostings = resetSlice(s.invPostings, maxPooledInvPostCap)
	s.matchingDsts = resetSlice(s.matchingDsts, maxPooledSliceCap)
	s.commonBuf = resetSlice(s.commonBuf, maxPooledSliceCap)
	s.hashBits = 0
	s.growAt = 0
	s.numHashes = 0
	simScratchPool.Put(s)
}

func (s *simScratch) invAdd(entries []keyCountPair, dstIdx uint32) bool {
	if len(entries) == 0 {
		return true
	}
	if max(len(s.invPostings), 1)+len(entries) > maxInvPostings {
		return false
	}
	if len(s.invPostings) == 0 {
		// Index 0 is reserved as the empty-head / end-of-list sentinel.
		s.invPostings = append(s.invPostings, invPosting{next: 0, dstIdx: 0, count: 0})
	}
	if s.invHead == nil {
		s.invHead = make(map[uint32]uint32, min(len(entries)*16, maxPooledInvKeys))
	}
	s.invPostings = slices.Grow(s.invPostings, len(entries))
	for _, v := range entries {
		key := uint32(v >> keyShift)
		idx := uint32(len(s.invPostings))
		s.invPostings = append(s.invPostings, invPosting{
			next:   s.invHead[key],
			dstIdx: dstIdx,
			count:  uint32(v),
		})
		s.invHead[key] = idx
	}
	return true
}

func (s *simScratch) invAccumulate(src []keyCountPair, common []uint64) {
	heads := s.invHead
	postings := s.invPostings
	for _, v := range src {
		p := heads[uint32(v>>keyShift)]
		if p == 0 {
			continue
		}
		srcCnt := uint32(v)
		for p != 0 {
			post := postings[p]
			common[post.dstIdx] += uint64(min(srcCnt, post.count))
			p = post.next
		}
	}
}

func shouldGrowAt(hashBits int) int {
	return (1 << uint(hashBits)) * (hashBits - 3) / hashBits
}

func initialHashBits(rawLen int) int {
	est := rawLen/32 + 1
	for bits := minHashBits; bits < maxInitHashBits; bits++ {
		if shouldGrowAt(bits) >= est {
			return bits
		}
	}
	return maxInitHashBits
}

func (s *simScratch) initTable(bits int) {
	size := 1 << uint(bits)
	if cap(s.table) >= size {
		s.table = s.table[:size]
	} else {
		s.table = make([]keyCountPair, size)
	}
	s.hashBits = bits
	s.growAt = shouldGrowAt(bits)
	s.numHashes = 0
}

func (s *simScratch) hashRaw(raw string, out []keyCountPair) (uint64, []keyCountPair, error) {
	if len(raw) == 0 {
		return 0, out, nil
	}

	s.initTable(initialHashBits(len(raw)))
	isBin := strings.IndexByte(raw[:min(len(raw), binarySniffLen)], 0) >= 0
	hasCR := !isBin && strings.IndexByte(raw, '\r') >= 0

	var hashed uint64
	if !hasCR {
		for pos := 0; pos < len(raw); {
			chunk := raw[pos:min(pos+64, len(raw))]
			hash := uint32(5381)
			k := len(chunk)
			for j := 0; j < len(chunk); j++ {
				c := chunk[j]
				if c == '\n' {
					k = j + 1
					break
				}
				hash = (hash << 5) + hash + uint32(c)
			}
			pos += k
			cnt := uint64(k)
			hashed += cnt
			if err := s.add(hash, cnt); err != nil {
				clear(s.table)
				return 0, out, err
			}
		}
	} else {
		for pos := 0; pos < len(raw); {
			hash := uint32(5381)
			var blockHashedCnt uint64
			n := 0
			for pos < len(raw) {
				n++
				c := raw[pos]
				pos++
				// Match go-git/v5's 4096-byte buffered reader boundary check
				// when ignoring CR in a CRLF sequence.
				if c == '\r' && pos < len(raw) && pos&4095 != 0 && raw[pos] == '\n' {
					continue
				}
				blockHashedCnt++
				if c == '\n' {
					break
				}
				hash = (hash << 5) + hash + uint32(c)
				if n >= 64 {
					break
				}
			}
			hashed += blockHashedCnt
			if err := s.add(hash, blockHashedCnt); err != nil {
				clear(s.table)
				return 0, out, err
			}
		}
	}

	start := len(out)
	out = slices.Grow(out, s.numHashes)
	for i, v := range s.table {
		if v != 0 {
			out = append(out, v)
			s.table[i] = 0
		}
	}
	slices.Sort(out[start:])
	return hashed, out, nil
}

func (s *simScratch) add(hash uint32, cnt uint64) error {
	key := (hash * 0x9e370001) >> 1
	shift := uint(31 - s.hashBits)
	mask := len(s.table) - 1
	j := int(key >> shift)
	for {
		v := s.table[j]
		if v == 0 {
			if s.numHashes >= s.growAt {
				if err := s.grow(); err != nil {
					return err
				}
				shift = uint(31 - s.hashBits)
				mask = len(s.table) - 1
				j = int(key >> shift)
				continue
			}
			s.table[j] = keyCountPair(uint64(key)<<keyShift | cnt)
			s.numHashes++
			return nil
		}
		if uint32(v>>keyShift) == key {
			total := (uint64(v) & maxCountValue) + cnt
			if total > maxCountValue {
				return errIndexFull
			}
			s.table[j] = keyCountPair(uint64(key)<<keyShift | total)
			return nil
		}
		j = (j + 1) & mask
	}
}

func (s *simScratch) grow() error {
	if s.hashBits == maxHashBits {
		return errIndexFull
	}

	old := s.table
	s.hashBits++
	s.growAt = shouldGrowAt(s.hashBits)
	newSize := 1 << uint(s.hashBits)
	table := make([]keyCountPair, newSize)

	shift := uint(31 - s.hashBits)
	mask := newSize - 1
	for _, v := range old {
		if v != 0 {
			j := int(uint32(v>>keyShift) >> shift)
			for table[j] != 0 {
				j = (j + 1) & mask
			}
			table[j] = v
		}
	}
	s.table = table
	return nil
}

func commonCount(src, dst []keyCountPair) uint64 {
	if len(src) == 0 || len(dst) == 0 {
		return 0
	}
	if src[len(src)-1]>>keyShift < dst[0]>>keyShift || dst[len(dst)-1]>>keyShift < src[0]>>keyShift {
		return 0
	}

	var common uint64
	si, di := uint(0), uint(0)
	srcLen, dstLen := uint(len(src)), uint(len(dst))
	for si < srcLen && di < dstLen {
		sv := src[si]
		dv := dst[di]
		sk := int64(sv >> keyShift)
		dk := int64(dv >> keyShift)
		if sk == dk {
			common += uint64(min(sv&maxCountValue, dv&maxCountValue))
		}
		si += uint(uint64(sk-dk-1) >> 63)
		di += uint(uint64(dk-sk-1) >> 63)
	}
	return common
}

func bestNameMatch(name string, changes []*Change, bucket indexBucket) int {
	bestIdx := -1
	bestScore := 0
	if score := nameSimilarityScore(name, changeSortName(changes[bucket.first])); score > bestScore {
		bestScore = score
		bestIdx = bucket.first
	}
	for _, idx := range bucket.rest {
		if score := nameSimilarityScore(name, changeSortName(changes[idx])); score > bestScore {
			bestScore = score
			bestIdx = idx
		}
	}
	return bestIdx
}

func nameSimilarityScore(a, b string) int {
	aDirLen := strings.LastIndexByte(a, '/') + 1
	bDirLen := strings.LastIndexByte(b, '/') + 1

	dirMin := min(aDirLen, bDirLen)
	dirMax := max(aDirLen, bDirLen)

	var dirScoreLtr, dirScoreRtl int
	if dirMax == 0 {
		dirScoreLtr = 100
		dirScoreRtl = 100
	} else {
		dirSim := 0
		for ; dirSim < dirMin; dirSim++ {
			if a[dirSim] != b[dirSim] {
				break
			}
		}
		dirScoreLtr = dirSim * 100 / dirMax

		if dirScoreLtr == 100 {
			dirScoreRtl = 100
		} else {
			for dirSim = 0; dirSim < dirMin; dirSim++ {
				if a[aDirLen-1-dirSim] != b[bDirLen-1-dirSim] {
					break
				}
			}
			dirScoreRtl = dirSim * 100 / dirMax
		}
	}

	fileMin := min(len(a)-aDirLen, len(b)-bDirLen)
	fileMax := max(len(a)-aDirLen, len(b)-bDirLen)
	fileScore := 0
	if fileMax > 0 {
		fileSim := 0
		for ; fileSim < fileMin; fileSim++ {
			if a[len(a)-1-fileSim] != b[len(b)-1-fileSim] {
				break
			}
		}
		fileScore = fileSim * 100 / fileMax
	}

	return (((dirScoreLtr + dirScoreRtl) * 25) + (fileScore * 50)) / 100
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
