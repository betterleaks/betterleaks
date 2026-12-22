package gogit

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

const (
	reftableMagic = "REFT"

	reftableHeaderLenV1 = 24
	reftableHeaderLenV2 = 28
	reftableFooterLenV1 = 68
	reftableFooterLenV2 = 72

	reftableHashIDSHA1   = "sha1"
	reftableHashIDSHA256 = "s256"

	reftableBlockRef   = 'r'
	reftableBlockIndex = 'i'
	reftableBlockObj   = 'o'
	reftableBlockLog   = 'g'

	reftableValDelete = 0
	reftableValHash   = 1
	reftableValTag    = 2
	reftableValSymref = 3

	reftableLogDelete = 0
	reftableLogUpdate = 1

	// Maximum value before shifting left 7 bits in Git's bijective offset-varint:
	// ((v+1)<<7)|0x7f == math.MaxUint64 for v == (1<<57)-2; (1<<57)-1 overflows uint64.
	reftableMaxVarintBeforeShift = (uint64(1) << 57) - 1

	reftableInlineMaxBytes    = 256 << 10 // Read small tables into memory to release descriptors.
	reftableInlineBudgetBytes = 8 << 20   // Cumulative inline table budget per stack.
)

// reftableStack is an immutable, read-only snapshot of a Git reftable stack
// (tables.list plus its ordered oldest-to-newest .ref tables). Methods on an
// open stack are safe for concurrent read access until Close is called.
// Non-inline tables share a bounded LRU open-file pool pinned to root.
type reftableStack struct {
	format    gitobj.ObjectFormat
	hashSize  int
	tables    []*reftableTable
	root      *os.Root
	mu        sync.Mutex
	cond      *sync.Cond
	maxOpen   int
	openFiles map[*reftableTable]struct{}
	clock     uint64
	closed    bool
	closeOnce sync.Once
}

type reftableTable struct {
	stack          *reftableStack
	name           string
	data           []byte
	file           *os.File
	info           os.FileInfo
	readers        int
	used           uint64
	size           int64
	version        uint8
	hdrLen         int
	ftrLen         int
	ftrOff         int64
	blockSize      uint32
	minUpdateIndex uint64
	maxUpdateIndex uint64
	hashSize       int
	refIndexPos    uint64
	objPos         uint64
	objIDLen       uint8
	objIndexPos    uint64
	logPos         uint64
	logIndexPos    uint64
	firstBlockType byte
}

type reftableBlock struct {
	table        *reftableTable
	typ          byte
	pos          int64
	end          int64
	recStartRel  int64
	body         []byte
	recEnd       int
	restartTable []byte
	restartCount int
}

type reftableLookupResult struct {
	ref        *gitobj.Reference
	found      bool
	deleted    bool
	stopSearch bool
}

type reftableLogKey struct {
	ref         string
	updateIndex uint64
}

// openReftableStack opens the reftable stack at <root>/reftable without
// following symlinks out of root or blocking on non-regular files.
func openReftableStack(ctx context.Context, root string, format gitobj.ObjectFormat) (*reftableStack, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	return openReftableStackAt(ctx, base, "reftable", format)
}

// openReftableStackAt opens a reftable stack at subpath inside parent,
// rejecting symlinks and non-directories at every path segment.
func openReftableStackAt(ctx context.Context, parent *os.Root, subpath string, format gitobj.ObjectFormat) (*reftableStack, error) {
	return openReftableStackWith(ctx, parent, subpath, format, reftableInlineMaxBytes, reftableMaxOpenFiles, nil)
}

func openReftableStackWith(
	ctx context.Context,
	parent *os.Root,
	subpath string,
	format gitobj.ObjectFormat,
	inlineMaxBytes int64,
	maxOpenFiles int,
	beforeTableOpen func(attempt int, name string),
) (*reftableStack, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxOpenFiles < 1 {
		maxOpenFiles = reftableMaxOpenFiles
	}
	hashSize, err := reftableHashSize(format)
	if err != nil {
		return nil, err
	}
	rtRoot, err := openReftableDir(parent, subpath)
	if err != nil {
		return nil, err
	}
	keepRoot := false
	defer func() {
		if !keepRoot {
			_ = rtRoot.Close()
		}
	}()

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names, err := readReftableList(ctx, rtRoot)
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return &reftableStack{
				format:    format,
				hashSize:  hashSize,
				tables:    nil,
				root:      nil,
				mu:        sync.Mutex{},
				cond:      nil,
				maxOpen:   maxOpenFiles,
				openFiles: nil,
				clock:     0,
				closed:    false,
				closeOnce: sync.Once{},
			}, nil
		}
		st := &reftableStack{
			format:    format,
			hashSize:  hashSize,
			tables:    make([]*reftableTable, 0, len(names)),
			root:      rtRoot,
			mu:        sync.Mutex{},
			cond:      nil,
			maxOpen:   maxOpenFiles,
			openFiles: make(map[*reftableTable]struct{}),
			clock:     0,
			closed:    false,
			closeOnce: sync.Once{},
		}
		st.cond = sync.NewCond(&st.mu)
		var inlineUsed int64
		retry := false
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				closeReftableTables(st.tables)
				return nil, err
			}
			if beforeTableOpen != nil {
				beforeTableOpen(attempt, name)
			}
			t, err := openReftableTable(ctx, st, rtRoot, name, format, hashSize, inlineMaxBytes, &inlineUsed)
			if err != nil {
				closeReftableTables(st.tables)
				if errors.Is(err, os.ErrNotExist) && attempt+1 < reftableMaxOpenAttempts {
					retry = true
					break
				}
				return nil, err
			}
			st.tables = append(st.tables, t)
		}
		if retry {
			continue
		}
		if len(st.openFiles) == 0 {
			// All tables fit inline; release the directory root immediately.
			st.root = nil
			st.openFiles = nil
		} else {
			keepRoot = true
		}
		return st, nil
	}
}

// Close releases any open file descriptors and directory root retained by the
// stack. It is nil-safe and idempotent.
func (st *reftableStack) Close() {
	if st == nil {
		return
	}
	st.closeOnce.Do(func() {
		st.mu.Lock()
		st.closed = true
		closeReftableTables(st.tables)
		clear(st.openFiles)
		st.tables = nil
		if st.root != nil {
			_ = st.root.Close()
			st.root = nil
		}
		if st.cond != nil {
			st.cond.Broadcast()
		}
		st.mu.Unlock()
	})
}

func closeReftableTables(tables []*reftableTable) {
	for _, t := range tables {
		if t != nil && t.file != nil {
			_ = t.file.Close()
			t.file = nil
		}
	}
}

// evictIdleLocked closes the least-recently-used idle table descriptor.
// Caller must hold st.mu. Returns true if an entry was evicted.
func (st *reftableStack) evictIdleLocked() (bool, error) {
	var oldest *reftableTable
	for t := range st.openFiles {
		if t.readers == 0 && (oldest == nil || t.used < oldest.used) {
			oldest = t
		}
	}
	if oldest == nil {
		return false, nil
	}
	err := oldest.file.Close()
	oldest.file = nil
	delete(st.openFiles, oldest)
	return true, err
}

func (t *reftableTable) acquireFile(ctx context.Context) (*os.File, error) {
	st := t.stack
	if st == nil {
		if t.file == nil {
			return nil, os.ErrClosed
		}
		return t.file, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	var stop func() bool
	defer func() {
		if stop != nil {
			stop()
		}
	}()

	for {
		if st.closed {
			return nil, os.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if t.file != nil {
			t.readers++
			st.clock++
			t.used = st.clock
			return t.file, nil
		}
		if len(st.openFiles) >= st.maxOpen {
			evicted, err := st.evictIdleLocked()
			if err != nil {
				return nil, err
			}
			if !evicted {
				if stop == nil {
					stop = context.AfterFunc(ctx, func() {
						st.mu.Lock()
						st.cond.Broadcast()
						st.mu.Unlock()
					})
				}
				st.cond.Wait()
				continue
			}
		}
		// Reopen under st.mu so concurrent opens never exceed maxOpen.
		if st.root == nil {
			return nil, os.ErrClosed
		}
		f, info, err := openReftableRegular(st.root, t.name)
		if err != nil {
			return nil, err
		}
		if !os.SameFile(t.info, info) || t.info.Size() != info.Size() || !t.info.ModTime().Equal(info.ModTime()) {
			_ = f.Close()
			return nil, fmt.Errorf("reftable %s changed while scanning", t.name)
		}
		t.file = f
		st.openFiles[t] = struct{}{}
		t.readers++
		st.clock++
		t.used = st.clock
		return f, nil
	}
}

func (t *reftableTable) releaseFile() {
	st := t.stack
	if st == nil {
		return
	}
	st.mu.Lock()
	t.readers--
	st.clock++
	t.used = st.clock
	if t.readers == 0 {
		st.cond.Broadcast()
	}
	st.mu.Unlock()
}

func reftableHashSize(format gitobj.ObjectFormat) (int, error) {
	switch format {
	case gitobj.SHA1, gitobj.UnsetObjectFormat:
		return 20, nil
	case gitobj.SHA256:
		return 32, nil
	default:
		return 0, fmt.Errorf("unsupported Git object format %q", format)
	}
}

func openReftableDir(parent *os.Root, subpath string) (*os.Root, error) {
	if parent == nil {
		return nil, errors.New("nil reftable root directory")
	}
	if filepath.IsAbs(subpath) {
		return nil, fmt.Errorf("reftable path %q must be relative", subpath)
	}
	clean := filepath.ToSlash(filepath.Clean(subpath))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return nil, fmt.Errorf("invalid reftable path %q", subpath)
	}
	var cur string
	for part := range strings.SplitSeq(clean, "/") {
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, err := parent.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("reftable path %s is not a directory", cur)
		}
	}
	return parent.OpenRoot(filepath.FromSlash(clean))
}

func openReftableRegular(rtRoot *os.Root, name string) (*os.File, os.FileInfo, error) {
	info, err := rtRoot.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("reftable file %q is not a regular file", name)
	}
	f, err := rtRoot.OpenFile(name, os.O_RDONLY|nonBlocking, 0)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errors.Join(err, fmt.Errorf("reftable file %q is not a regular file", name))
	}
	return f, finfo, nil
}

func isValidReftableFileName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\:\x00") || strings.Contains(name, "..") {
		return false
	}
	return filepath.Base(name) == name
}

func readReftableList(ctx context.Context, rtRoot *os.Root) ([]string, error) {
	f, info, err := openReftableRegular(rtRoot, "tables.list")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() > reftableMaxTablesListBytes {
		return nil, fmt.Errorf("reftable tables.list exceeds %d bytes", reftableMaxTablesListBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(contextReader{ctx: ctx, r: f}, reftableMaxTablesListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > reftableMaxTablesListBytes {
		return nil, fmt.Errorf("reftable tables.list exceeds %d bytes", reftableMaxTablesListBytes)
	}
	var names []string
	seen := make(map[string]struct{})
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if !isValidReftableFileName(line) {
			return nil, fmt.Errorf("invalid reftable filename %q in tables.list", line)
		}
		if _, dup := seen[line]; dup {
			return nil, fmt.Errorf("duplicate reftable filename %q in tables.list", line)
		}
		seen[line] = struct{}{}
		names = append(names, line)
		if len(names) > reftableMaxTables {
			return nil, fmt.Errorf("reftable stack exceeds %d tables", reftableMaxTables)
		}
	}
	return names, nil
}

func openReftableTable(
	ctx context.Context,
	st *reftableStack,
	rtRoot *os.Root,
	name string,
	format gitobj.ObjectFormat,
	hashSize int,
	inlineMaxBytes int64,
	inlineUsed *int64,
) (*reftableTable, error) {
	// Evict an idle table before opening a new file so the stack never exceeds
	// maxOpen table descriptors, even transiently while loading a large stack.
	if st != nil && len(st.openFiles) >= st.maxOpen {
		if _, err := st.evictIdleLocked(); err != nil {
			return nil, err
		}
	}
	f, info, err := openReftableRegular(rtRoot, name)
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size < reftableHeaderLenV1+reftableFooterLenV1 {
		_ = f.Close()
		return nil, fmt.Errorf("reftable %s is truncated", name)
	}
	if size > reftableMaxTableBytes {
		_ = f.Close()
		return nil, fmt.Errorf("reftable %s exceeds %d bytes", name, reftableMaxTableBytes)
	}
	if size <= inlineMaxBytes && *inlineUsed+size <= reftableInlineBudgetBytes {
		data := make([]byte, int(size))
		_, err := io.ReadFull(contextReader{ctx: ctx, r: f}, data)
		closeErr := f.Close()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("read reftable %s: %w", name, err), closeErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		*inlineUsed += size
		return parseReftableTable(ctx, name, data, nil, size, format, hashSize)
	}
	t, err := parseReftableTable(ctx, name, nil, f, size, format, hashSize)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	t.stack = st
	t.info = info
	if st != nil {
		st.clock++
		t.used = st.clock
		st.openFiles[t] = struct{}{}
	}
	return t, nil
}

func parseReftableBytes(ctx context.Context, name string, data []byte, format gitobj.ObjectFormat) (*reftableTable, error) {
	hashSize, err := reftableHashSize(format)
	if err != nil {
		return nil, err
	}
	return parseReftableTable(ctx, name, data, nil, int64(len(data)), format, hashSize)
}

func parseReftableTable(
	ctx context.Context,
	name string,
	data []byte,
	file *os.File,
	size int64,
	format gitobj.ObjectFormat,
	hashSize int,
) (*reftableTable, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if size < reftableHeaderLenV1+reftableFooterLenV1 {
		return nil, fmt.Errorf("reftable %s is truncated", name)
	}
	if size > reftableMaxTableBytes {
		return nil, fmt.Errorf("reftable %s exceeds %d bytes", name, reftableMaxTableBytes)
	}
	t := &reftableTable{
		stack:          nil,
		name:           name,
		data:           data,
		file:           file,
		info:           nil,
		readers:        0,
		used:           0,
		size:           size,
		version:        0,
		hdrLen:         0,
		ftrLen:         0,
		ftrOff:         0,
		blockSize:      0,
		minUpdateIndex: 0,
		maxUpdateIndex: 0,
		hashSize:       hashSize,
		refIndexPos:    0,
		objPos:         0,
		objIDLen:       0,
		objIndexPos:    0,
		logPos:         0,
		logIndexPos:    0,
		firstBlockType: 0,
	}
	var hdrBuf [reftableHeaderLenV2]byte
	if err := t.readAt(ctx, hdrBuf[:], 0); err != nil {
		return nil, fmt.Errorf("read reftable %s header: %w", name, err)
	}
	if string(hdrBuf[:4]) != reftableMagic {
		return nil, fmt.Errorf("reftable %s invalid magic", name)
	}
	t.version = hdrBuf[4]
	switch t.version {
	case 1:
		if format == gitobj.SHA256 {
			return nil, fmt.Errorf("reftable %s version 1 is incompatible with SHA-256", name)
		}
		t.hdrLen = reftableHeaderLenV1
		t.ftrLen = reftableFooterLenV1
	case 2:
		t.hdrLen = reftableHeaderLenV2
		t.ftrLen = reftableFooterLenV2
		if size < int64(t.hdrLen+t.ftrLen) {
			return nil, fmt.Errorf("reftable %s is truncated", name)
		}
		hashID := string(hdrBuf[24:28])
		wantHashID := reftableHashIDSHA1
		if hashSize == gitobj.SHA256Size {
			wantHashID = reftableHashIDSHA256
		}
		if hashID != wantHashID {
			return nil, fmt.Errorf("reftable %s hash_id %q does not match expected %q", name, hashID, wantHashID)
		}
	default:
		return nil, fmt.Errorf("reftable %s unsupported version %d", name, t.version)
	}

	t.blockSize = readUint24(hdrBuf[5:8])
	t.minUpdateIndex = binary.BigEndian.Uint64(hdrBuf[8:16])
	t.maxUpdateIndex = binary.BigEndian.Uint64(hdrBuf[16:24])
	if t.minUpdateIndex > t.maxUpdateIndex {
		return nil, fmt.Errorf("reftable %s invalid update index range", name)
	}

	t.ftrOff = size - int64(t.ftrLen)
	var ftrBuf [reftableFooterLenV2]byte
	ftr := ftrBuf[:t.ftrLen]
	if err := t.readAt(ctx, ftr, t.ftrOff); err != nil {
		return nil, fmt.Errorf("read reftable %s footer: %w", name, err)
	}
	if !bytes.Equal(hdrBuf[:t.hdrLen], ftr[:t.hdrLen]) {
		return nil, fmt.Errorf("reftable %s header and footer mismatch", name)
	}
	wantCRC := binary.BigEndian.Uint32(ftr[t.ftrLen-4 : t.ftrLen])
	if gotCRC := crc32.ChecksumIEEE(ftr[:t.ftrLen-4]); gotCRC != wantCRC {
		return nil, fmt.Errorf("reftable %s footer checksum mismatch", name)
	}

	off := t.hdrLen
	t.refIndexPos = binary.BigEndian.Uint64(ftr[off : off+8])
	objPosAndLen := binary.BigEndian.Uint64(ftr[off+8 : off+16])
	t.objPos = objPosAndLen >> 5
	t.objIDLen = uint8(objPosAndLen & 0x1f)
	t.objIndexPos = binary.BigEndian.Uint64(ftr[off+16 : off+24])
	t.logPos = binary.BigEndian.Uint64(ftr[off+24 : off+32])
	t.logIndexPos = binary.BigEndian.Uint64(ftr[off+32 : off+40])

	for _, pos := range []uint64{t.refIndexPos, t.objPos, t.objIndexPos, t.logPos, t.logIndexPos} {
		if pos != 0 && (pos < uint64(t.hdrLen+4) || pos >= uint64(t.ftrOff)) {
			return nil, fmt.Errorf("reftable %s footer offset %d out of bounds", name, pos)
		}
	}

	if int64(t.hdrLen) < t.ftrOff {
		if t.ftrOff-int64(t.hdrLen) < 4 {
			return nil, fmt.Errorf("reftable %s truncated first block header", name)
		}
		var first [1]byte
		if err := t.readAt(ctx, first[:], int64(t.hdrLen)); err != nil {
			return nil, fmt.Errorf("read reftable %s first block type: %w", name, err)
		}
		switch first[0] {
		case reftableBlockRef, reftableBlockIndex, reftableBlockObj, reftableBlockLog:
			t.firstBlockType = first[0]
		default:
			return nil, fmt.Errorf("reftable %s unknown first block type 0x%02x", name, first[0])
		}
	}
	if t.refIndexPos > 0 && t.firstBlockType != reftableBlockRef {
		return nil, fmt.Errorf("reftable %s has ref index without ref blocks", name)
	}
	return t, nil
}

func (t *reftableTable) readAt(ctx context.Context, dst []byte, off int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if off < 0 || int64(len(dst)) > t.size-off {
		return io.ErrUnexpectedEOF
	}
	if t.data != nil {
		copy(dst, t.data[off:off+int64(len(dst))])
		return nil
	}
	file, err := t.acquireFile(ctx)
	if err != nil {
		return err
	}
	defer t.releaseFile()
	total := 0
	for total < len(dst) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.ReadAt(dst[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) && total == len(dst) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (t *reftableTable) readAtPartial(ctx context.Context, dst []byte, off int64) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if off < 0 || off >= t.size {
		return 0, io.EOF
	}
	if t.data != nil {
		n := copy(dst, t.data[off:])
		return n, nil
	}
	file, err := t.acquireFile(ctx)
	if err != nil {
		return 0, err
	}
	defer t.releaseFile()
	return file.ReadAt(dst, off)
}

// readBlock reads the block header at pos and, when the block is uncompressed
// and matches want (or want == 0 for either 'r' or 'i'), reads its body and
// restart table. Otherwise it returns a header-only reftableBlock so callers
// stop without reading compressed 'g' spans or unwanted section blocks.
func (t *reftableTable) readBlock(ctx context.Context, pos int64, want byte) (*reftableBlock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hdrOff := pos
	recStartRel := int64(4)
	if pos == 0 {
		hdrOff = int64(t.hdrLen)
		recStartRel = int64(t.hdrLen) + 4
	}
	if hdrOff < 0 || hdrOff+4 > t.ftrOff {
		return nil, fmt.Errorf("reftable %s block header out of bounds at offset %d", t.name, pos)
	}
	var bhdr [4]byte
	if err := t.readAt(ctx, bhdr[:], hdrOff); err != nil {
		return nil, err
	}
	btype := bhdr[0]
	switch btype {
	case reftableBlockRef, reftableBlockIndex:
		if want != 0 && btype != want {
			return &reftableBlock{
				table:        t,
				typ:          btype,
				pos:          pos,
				end:          0,
				recStartRel:  recStartRel,
				body:         nil,
				recEnd:       0,
				restartTable: nil,
				restartCount: 0,
			}, nil
		}
	case reftableBlockObj, reftableBlockLog:
		// 'g' blocks are zlib-compressed (their header length is the
		// uncompressed length, not the on-disk span) and 'o' blocks are not
		// needed for ref lookups; stop before reading an uncompressed body.
		return &reftableBlock{
			table:        t,
			typ:          btype,
			pos:          pos,
			end:          0,
			recStartRel:  recStartRel,
			body:         nil,
			recEnd:       0,
			restartTable: nil,
			restartCount: 0,
		}, nil
	default:
		return nil, fmt.Errorf("reftable %s unknown block type 0x%02x at offset %d", t.name, btype, pos)
	}
	blen := int64(readUint24(bhdr[1:4]))
	if blen < recStartRel+2 {
		return nil, fmt.Errorf("reftable %s invalid block length %d at offset %d", t.name, blen, pos)
	}
	bend := pos + blen
	if bend > t.ftrOff {
		return nil, fmt.Errorf("reftable %s block at offset %d exceeds footer", t.name, pos)
	}
	bodyLen := int(blen - recStartRel)
	var body []byte
	if t.data != nil {
		body = t.data[hdrOff+4 : bend]
	} else {
		body = make([]byte, bodyLen)
		if err := t.readAt(ctx, body, hdrOff+4); err != nil {
			return nil, err
		}
	}
	restartCount := int(binary.BigEndian.Uint16(body[len(body)-2:]))
	restartBytes := 2 + 3*restartCount
	if restartBytes > len(body) {
		return nil, fmt.Errorf("reftable %s invalid restart count %d at offset %d", t.name, restartCount, pos)
	}
	recEnd := len(body) - restartBytes
	if recEnd > 0 && restartCount == 0 {
		return nil, fmt.Errorf("reftable %s block at offset %d has records without restarts", t.name, pos)
	}
	return &reftableBlock{
		table:        t,
		typ:          btype,
		pos:          pos,
		end:          bend,
		recStartRel:  recStartRel,
		body:         body,
		recEnd:       recEnd,
		restartTable: body[recEnd : len(body)-2],
		restartCount: restartCount,
	}, nil
}

// nextBlockPos returns the next block offset following a non-'g' block at
// [pos, bend), or t.ftrOff when the footer is reached.
func (t *reftableTable) nextBlockPos(ctx context.Context, pos, bend int64) (int64, error) {
	if bend >= t.ftrOff {
		return t.ftrOff, nil
	}
	if t.blockSize == 0 {
		return bend, nil
	}
	bs := int64(t.blockSize)
	if (bend-pos)%bs == 0 {
		return bend, nil
	}
	var peek [1]byte
	if err := t.readAt(ctx, peek[:], bend); err != nil {
		return 0, err
	}
	if peek[0] == reftableBlockLog {
		return bend, nil
	}
	if peek[0] != 0 {
		return 0, fmt.Errorf("reftable %s invalid padding byte 0x%02x at offset %d", t.name, peek[0], bend)
	}
	next := pos + ((bend-pos+bs-1)/bs)*bs
	if next > t.ftrOff {
		return 0, fmt.Errorf("reftable %s truncated block padding at offset %d", t.name, pos)
	}
	return next, nil
}

func (b *reftableBlock) restartBodyOffset(idx int) (int, error) {
	rawOff := int64(readUint24(b.restartTable[3*idx : 3*idx+3]))
	bodyOff := rawOff - b.recStartRel
	if bodyOff < 0 || bodyOff >= int64(b.recEnd) {
		return 0, fmt.Errorf("reftable %s restart offset %d out of bounds", b.table.name, rawOff)
	}
	return int(bodyOff), nil
}

func (b *reftableBlock) restartKey(idx int) (string, int, uint64, error) {
	off, err := b.restartBodyOffset(idx)
	if err != nil {
		return "", 0, 0, err
	}
	prefixLen, n, err := decodeReftableVarint(b.body[off:b.recEnd])
	if err != nil {
		return "", 0, 0, fmt.Errorf("reftable %s restart key: %w", b.table.name, err)
	}
	if prefixLen != 0 {
		return "", 0, 0, fmt.Errorf("reftable %s restart point %d has non-zero prefix length", b.table.name, idx)
	}
	off += n
	extra, n, err := decodeReftableVarint(b.body[off:b.recEnd])
	if err != nil {
		return "", 0, 0, fmt.Errorf("reftable %s restart key: %w", b.table.name, err)
	}
	off += n
	valType := extra & 0x7
	suffixLen := extra >> 3
	if suffixLen > reftableMaxKeyBytes || suffixLen > uint64(b.recEnd-off) {
		return "", 0, 0, fmt.Errorf("reftable %s restart key length out of bounds", b.table.name)
	}
	key := string(b.body[off : off+int(suffixLen)])
	off += int(suffixLen)
	return key, off, valType, nil
}

func (b *reftableBlock) bucketBounds(bucket int) (int, int, error) {
	startOff, err := b.restartBodyOffset(bucket)
	if err != nil {
		return 0, 0, err
	}
	endOff := b.recEnd
	if bucket+1 < b.restartCount {
		nextOff, err := b.restartBodyOffset(bucket + 1)
		if err != nil {
			return 0, 0, err
		}
		if nextOff <= startOff {
			return 0, 0, fmt.Errorf("reftable %s non-increasing restart offsets", b.table.name)
		}
		endOff = nextOff
	}
	return startOff, endOff, nil
}

func (b *reftableBlock) decodeIndexPos(off, endOff int) (int64, int, error) {
	pos, n, err := decodeReftableVarint(b.body[off:endOff])
	if err != nil {
		return 0, 0, fmt.Errorf("reftable %s index position: %w", b.table.name, err)
	}
	if pos >= uint64(b.table.ftrOff) || (pos != 0 && pos < uint64(b.table.hdrLen+4)) {
		return 0, 0, fmt.Errorf("reftable %s index child offset %d out of bounds", b.table.name, pos)
	}
	return int64(pos), off + n, nil
}

// searchIndex finds the first index record in b with key >= target and returns
// its child block offset. Returns (0, false, nil) if target > last key in b.
func (b *reftableBlock) searchIndex(target string) (int64, bool, error) {
	if b.recEnd == 0 || b.restartCount == 0 {
		return 0, false, nil
	}
	lo, hi := 0, b.restartCount
	for lo < hi {
		mid := lo + (hi-lo)/2
		key, valOff, valType, err := b.restartKey(mid)
		if err != nil {
			return 0, false, err
		}
		if valType != 0 {
			return 0, false, fmt.Errorf("reftable %s invalid index value type %d", b.table.name, valType)
		}
		cmp := strings.Compare(key, target)
		if cmp == 0 {
			pos, _, err := b.decodeIndexPos(valOff, b.recEnd)
			return pos, err == nil, err
		}
		if cmp < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		_, valOff, valType, err := b.restartKey(0)
		if err != nil {
			return 0, false, err
		}
		if valType != 0 {
			return 0, false, fmt.Errorf("reftable %s invalid index value type %d", b.table.name, valType)
		}
		pos, _, err := b.decodeIndexPos(valOff, b.recEnd)
		return pos, err == nil, err
	}
	startOff, endOff, err := b.bucketBounds(lo - 1)
	if err != nil {
		return 0, false, err
	}
	var prevKey []byte
	for off := startOff; off < endOff; {
		recStart := off
		key, valOff, valType, err := decodeRecordKey(b.body, off, endOff, prevKey, b.table.name)
		if err != nil {
			return 0, false, err
		}
		if valType != 0 {
			return 0, false, fmt.Errorf("reftable %s invalid index value type %d", b.table.name, valType)
		}
		pos, nextOff, err := b.decodeIndexPos(valOff, endOff)
		if err != nil {
			return 0, false, err
		}
		if nextOff <= recStart {
			return 0, false, fmt.Errorf("reftable %s non-advancing index record", b.table.name)
		}
		if strings.Compare(string(key), target) >= 0 {
			return pos, true, nil
		}
		prevKey = key
		off = nextOff
	}
	if lo < b.restartCount {
		_, valOff, valType, err := b.restartKey(lo)
		if err != nil {
			return 0, false, err
		}
		if valType != 0 {
			return 0, false, fmt.Errorf("reftable %s invalid index value type %d", b.table.name, valType)
		}
		pos, _, err := b.decodeIndexPos(valOff, b.recEnd)
		return pos, err == nil, err
	}
	return 0, false, nil
}

// searchRef searches a single 'r' block for target using binary search over
// restart points followed by a bounded scan within the candidate bucket.
func (b *reftableBlock) searchRef(target string) (reftableLookupResult, error) {
	var empty reftableLookupResult
	if b.recEnd == 0 || b.restartCount == 0 {
		return empty, nil
	}
	lo, hi := 0, b.restartCount
	for lo < hi {
		mid := lo + (hi-lo)/2
		key, valOff, valType, err := b.restartKey(mid)
		if err != nil {
			return empty, err
		}
		cmp := strings.Compare(key, target)
		if cmp == 0 {
			ref, deleted, _, err := decodeRefValue(b.body, valOff, b.recEnd, key, valType, b.table.hashSize, b.table.name)
			if err != nil {
				return empty, err
			}
			return reftableLookupResult{ref: ref, found: true, deleted: deleted, stopSearch: true}, nil
		}
		if cmp < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return reftableLookupResult{ref: nil, found: false, deleted: false, stopSearch: true}, nil
	}
	startOff, endOff, err := b.bucketBounds(lo - 1)
	if err != nil {
		return empty, err
	}
	var prevKey []byte
	for off := startOff; off < endOff; {
		recStart := off
		key, valOff, valType, err := decodeRecordKey(b.body, off, endOff, prevKey, b.table.name)
		if err != nil {
			return empty, err
		}
		cmp := strings.Compare(string(key), target)
		if cmp == 0 {
			ref, deleted, _, err := decodeRefValue(b.body, valOff, endOff, string(key), valType, b.table.hashSize, b.table.name)
			if err != nil {
				return empty, err
			}
			return reftableLookupResult{ref: ref, found: true, deleted: deleted, stopSearch: true}, nil
		}
		if cmp > 0 {
			return reftableLookupResult{ref: nil, found: false, deleted: false, stopSearch: true}, nil
		}
		nextOff, err := skipRefValue(b.body, valOff, endOff, valType, b.table.hashSize, b.table.name)
		if err != nil {
			return empty, err
		}
		if nextOff <= recStart {
			return empty, fmt.Errorf("reftable %s non-advancing ref record", b.table.name)
		}
		prevKey = key
		off = nextOff
	}
	return reftableLookupResult{ref: nil, found: false, deleted: false, stopSearch: lo < b.restartCount}, nil
}

// Lookup resolves name across the stack from newest table to oldest, honoring
// 0x0 deletion tombstones and validating reference and target safety.
func (st *reftableStack) Lookup(ctx context.Context, name gitobj.ReferenceName) (*gitobj.Reference, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !name.IsSafe() {
		return nil, gitobj.ErrReferenceNotFound
	}
	if st == nil || len(st.tables) == 0 {
		return nil, gitobj.ErrReferenceNotFound
	}
	target := name.String()
	for i := len(st.tables) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := st.tables[i].lookupRef(ctx, target)
		if err != nil {
			return nil, err
		}
		if res.found {
			if res.deleted {
				return nil, gitobj.ErrReferenceNotFound
			}
			return res.ref, nil
		}
	}
	return nil, gitobj.ErrReferenceNotFound
}

func (t *reftableTable) lookupRef(ctx context.Context, target string) (reftableLookupResult, error) {
	var empty reftableLookupResult
	if t.firstBlockType != reftableBlockRef {
		return empty, nil
	}
	if t.refIndexPos > 0 {
		return t.lookupRefIndexed(ctx, target)
	}
	pos := int64(0)
	for pos < t.ftrOff {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		blk, err := t.readBlock(ctx, pos, reftableBlockRef)
		if err != nil {
			return empty, err
		}
		if blk.typ != reftableBlockRef {
			break
		}
		res, err := blk.searchRef(target)
		if err != nil || res.found || res.stopSearch {
			return res, err
		}
		next, err := t.nextBlockPos(ctx, pos, blk.end)
		if err != nil {
			return empty, err
		}
		if next <= pos {
			return empty, fmt.Errorf("reftable %s non-advancing block offset %d", t.name, pos)
		}
		pos = next
	}
	return empty, nil
}

func (t *reftableTable) lookupRefIndexed(ctx context.Context, target string) (reftableLookupResult, error) {
	var empty reftableLookupResult
	// Git only builds a parent index level when >=4 blocks exist at the current
	// level, so ref_index_position may point to the first of 2–3 sibling 'i'
	// blocks at the top level. Scan consecutive top-level 'i' siblings first.
	pos := int64(t.refIndexPos)
	var childPos int64
	haveChild := false
	for sibling := range reftableMaxIndexSiblings {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if pos >= t.ftrOff {
			break
		}
		blk, err := t.readBlock(ctx, pos, reftableBlockIndex)
		if err != nil {
			return empty, err
		}
		if blk.typ != reftableBlockIndex {
			if sibling == 0 {
				return empty, fmt.Errorf("reftable %s expected index block at offset %d, got 0x%02x", t.name, pos, blk.typ)
			}
			break
		}
		cp, ok, err := blk.searchIndex(target)
		if err != nil {
			return empty, err
		}
		if ok {
			if cp >= pos {
				return empty, fmt.Errorf("reftable %s index child offset %d does not precede parent %d", t.name, cp, pos)
			}
			childPos = cp
			haveChild = true
			break
		}
		next, err := t.nextBlockPos(ctx, pos, blk.end)
		if err != nil {
			return empty, err
		}
		if next <= pos {
			return empty, fmt.Errorf("reftable %s non-advancing index block offset %d", t.name, pos)
		}
		pos = next
		if sibling == reftableMaxIndexSiblings-1 && pos < t.ftrOff {
			var peek [1]byte
			if err := t.readAt(ctx, peek[:], pos); err != nil {
				return empty, err
			}
			if peek[0] == reftableBlockIndex {
				return empty, fmt.Errorf("reftable %s top-level index siblings exceed %d", t.name, reftableMaxIndexSiblings)
			}
		}
	}
	if !haveChild {
		return empty, nil
	}

	curPos := childPos
	for range reftableMaxIndexDepth {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		blk, err := t.readBlock(ctx, curPos, 0)
		if err != nil {
			return empty, err
		}
		switch blk.typ {
		case reftableBlockRef:
			return blk.searchRef(target)
		case reftableBlockIndex:
			cp, ok, err := blk.searchIndex(target)
			if err != nil {
				return empty, err
			}
			if !ok {
				return empty, nil
			}
			if cp >= curPos {
				return empty, fmt.Errorf("reftable %s index child offset %d does not precede parent %d", t.name, cp, curPos)
			}
			curPos = cp
		default:
			return empty, fmt.Errorf("reftable %s unexpected block type 0x%02x at offset %d", t.name, blk.typ, curPos)
		}
	}
	return empty, fmt.Errorf("reftable %s index depth exceeds %d", t.name, reftableMaxIndexDepth)
}

// IterRefs streams all 'r' blocks across the stack, merges newest-over-oldest
// honoring 0x0 deletion tombstones, and returns the sorted slice of live refs.
func (st *reftableStack) IterRefs(ctx context.Context) ([]*gitobj.Reference, error) {
	return st.iterRefs(ctx, nil)
}

func (st *reftableStack) iterRefs(ctx context.Context, keep func(string) bool) ([]*gitobj.Reference, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if st == nil || len(st.tables) == 0 {
		return nil, nil
	}
	merged := make(map[gitobj.ReferenceName]*gitobj.Reference)
	var retainedBytes int64
	for i := len(st.tables) - 1; i >= 0; i-- {
		t := st.tables[i]
		if t.firstBlockType != reftableBlockRef {
			continue
		}
		if err := t.walkRefBlocks(ctx, keep, merged, func(name gitobj.ReferenceName, ref *gitobj.Reference, deleted bool) error {
			if len(merged) >= reftableMaxRefs {
				return fmt.Errorf("reftable stack exceeds %d references", reftableMaxRefs)
			}
			entryBytes := int64(len(name))
			if !deleted && ref != nil && ref.Type() == gitobj.SymbolicReference {
				entryBytes += int64(len(ref.Target()))
			}
			if retainedBytes+entryBytes > reftableMaxRefBytes {
				return fmt.Errorf("reftable stack references exceed %d bytes", reftableMaxRefBytes)
			}
			retainedBytes += entryBytes
			if deleted {
				merged[name] = nil
				return nil
			}
			merged[name] = ref
			return nil
		}); err != nil {
			return nil, err
		}
	}
	refs := make([]*gitobj.Reference, 0, len(merged))
	for _, ref := range merged {
		if ref != nil {
			refs = append(refs, ref)
		}
	}
	slices.SortFunc(refs, func(a, b *gitobj.Reference) int {
		return strings.Compare(a.Name().String(), b.Name().String())
	})
	return refs, nil
}

func (t *reftableTable) walkRefBlocks(
	ctx context.Context,
	keep func(string) bool,
	merged map[gitobj.ReferenceName]*gitobj.Reference,
	visit func(name gitobj.ReferenceName, ref *gitobj.Reference, deleted bool) error,
) error {
	pos := int64(0)
	for pos < t.ftrOff {
		if err := ctx.Err(); err != nil {
			return err
		}
		blk, err := t.readBlock(ctx, pos, reftableBlockRef)
		if err != nil {
			return err
		}
		if blk.typ != reftableBlockRef {
			break
		}
		var prevKey []byte
		for off, count := 0, 0; off < blk.recEnd; count++ {
			if count&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			recStart := off
			key, valOff, valType, err := decodeRecordKey(blk.body, off, blk.recEnd, prevKey, t.name)
			if err != nil {
				return err
			}
			keyStr := string(key)
			refName := gitobj.ReferenceName(keyStr)
			skip := false
			if !refName.IsSafe() {
				if strings.HasPrefix(keyStr, "refs/") {
					return fmt.Errorf("unsafe Git reference name %q", refName)
				}
				// Git permits arbitrary non-refs/ root refs (e.g. MY-HEAD, FOO_1)
				// in reftable that ReferenceName.IsSafe rejects for files-backend
				// path safety. Skip them while keeping prevKey intact for prefix
				// decompression.
				skip = true
			} else if keep != nil && !keep(keyStr) {
				skip = true
			} else if _, shadowed := merged[refName]; shadowed {
				skip = true
			}
			if skip {
				nextOff, err := skipRefValue(blk.body, valOff, blk.recEnd, valType, t.hashSize, t.name)
				if err != nil {
					return err
				}
				if nextOff <= recStart {
					return fmt.Errorf("reftable %s non-advancing ref record", t.name)
				}
				prevKey = key
				off = nextOff
				continue
			}
			ref, deleted, nextOff, err := decodeRefValue(blk.body, valOff, blk.recEnd, keyStr, valType, t.hashSize, t.name)
			if err != nil {
				return err
			}
			if nextOff <= recStart {
				return fmt.Errorf("reftable %s non-advancing ref record", t.name)
			}
			if err := visit(refName, ref, deleted); err != nil {
				return err
			}
			prevKey = key
			off = nextOff
		}
		next, err := t.nextBlockPos(ctx, pos, blk.end)
		if err != nil {
			return err
		}
		if next <= pos {
			return fmt.Errorf("reftable %s non-advancing block offset %d", t.name, pos)
		}
		pos = next
	}
	return ctx.Err()
}

func (t *reftableTable) hasLogs() bool {
	return t.logPos > 0 || t.firstBlockType == reftableBlockLog
}

// WalkLogs streams all 'g' (zlib-compressed) log blocks across the stack from
// newest table to oldest, suppressing older entries shadowed by a newer table's
// record or 0x0 deletion tombstone for the same (ref, updateIndex), and
// skipping Git's empty-reflog expire sentinel.
func (st *reftableStack) WalkLogs(
	ctx context.Context,
	visit func(table string, ref string, updateIndex uint64, entry reflogEntry) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if st == nil || len(st.tables) == 0 {
		return nil
	}
	oldestLogTable := -1
	logTables := 0
	for i, t := range st.tables {
		if t.hasLogs() {
			if oldestLogTable < 0 {
				oldestLogTable = i
			}
			logTables++
		}
	}
	if logTables == 0 {
		return nil
	}
	var seen map[reftableLogKey]struct{}
	if logTables > 1 {
		seen = make(map[reftableLogKey]struct{})
	}
	var totalUncomp int64
	var seenBytes int64
	for i := len(st.tables) - 1; i >= oldestLogTable; i-- {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !st.tables[i].hasLogs() {
			continue
		}
		trackSeen := i > oldestLogTable
		if err := st.tables[i].walkLogBlocks(ctx, seen, trackSeen, &totalUncomp, &seenBytes, visit); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (t *reftableTable) walkLogBlocks(
	ctx context.Context,
	seen map[reftableLogKey]struct{},
	trackSeen bool,
	totalUncomp *int64,
	seenBytes *int64,
	visit func(table string, ref string, updateIndex uint64, entry reflogEntry) error,
) error {
	var pos int64
	switch {
	case t.logPos > 0:
		pos = int64(t.logPos)
	case t.firstBlockType == reftableBlockLog:
		pos = 0
	default:
		return nil
	}

	first := true
	for pos < t.ftrOff {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdrOff := pos
		hdrOverhead := int64(4)
		if pos == 0 {
			hdrOff = int64(t.hdrLen)
			hdrOverhead = int64(t.hdrLen) + 4
		}
		if hdrOff+4 > t.ftrOff {
			return fmt.Errorf("reftable %s truncated log block header at offset %d", t.name, pos)
		}
		var bhdr [4]byte
		if err := t.readAt(ctx, bhdr[:], hdrOff); err != nil {
			return err
		}
		if bhdr[0] != reftableBlockLog {
			// In a multi-level log index, child 'i' blocks precede the top-level
			// index block at logIndexPos; accept the start of the log index section
			// whenever logIndexPos > 0 and pos <= logIndexPos, verifying the root
			// index block type when pos < logIndexPos.
			if !first && bhdr[0] == reftableBlockIndex && t.logIndexPos > 0 && pos <= int64(t.logIndexPos) {
				if pos < int64(t.logIndexPos) {
					var rootType [1]byte
					if err := t.readAt(ctx, rootType[:], int64(t.logIndexPos)); err != nil {
						return err
					}
					if rootType[0] != reftableBlockIndex {
						return fmt.Errorf("reftable %s expected log index block at offset %d, got 0x%02x", t.name, t.logIndexPos, rootType[0])
					}
				}
				break
			}
			return fmt.Errorf("reftable %s expected log block at offset %d, got 0x%02x", t.name, pos, bhdr[0])
		}
		first = false

		blockLen := int64(readUint24(bhdr[1:4]))
		if blockLen < hdrOverhead+2 {
			return fmt.Errorf("reftable %s invalid log block length %d at offset %d", t.name, blockLen, pos)
		}
		wantUncomp := blockLen - hdrOverhead
		if wantUncomp > reftableMaxLogBlockBytes {
			return fmt.Errorf("reftable %s log block uncompressed size %d exceeds %d", t.name, wantUncomp, reftableMaxLogBlockBytes)
		}
		if *totalUncomp+wantUncomp > reftableMaxTotalLogBytes {
			return fmt.Errorf("reftable %s cumulative log size exceeds %d bytes", t.name, reftableMaxTotalLogBytes)
		}
		*totalUncomp += wantUncomp

		compStart := hdrOff + 4
		decomp, nextPos, err := t.inflateLogBlock(ctx, compStart, wantUncomp)
		if err != nil {
			return err
		}
		if nextPos <= compStart || nextPos > t.ftrOff {
			return fmt.Errorf("reftable %s non-advancing log block at offset %d", t.name, pos)
		}
		if err := t.parseLogBlockRecords(ctx, decomp, seen, trackSeen, seenBytes, visit); err != nil {
			return err
		}
		pos = nextPos
	}
	return ctx.Err()
}

func (t *reftableTable) inflateLogBlock(ctx context.Context, compStart, wantUncomp int64) ([]byte, int64, error) {
	br := &reftableByteReader{
		ctx:    ctx,
		table:  t,
		off:    compStart,
		end:    t.ftrOff,
		buf:    [4096]byte{},
		bufLen: 0,
		bufPos: 0,
	}
	zr, err := zlib.NewReader(br)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, fmt.Errorf("reftable %s invalid log zlib stream", t.name)
	}
	decomp, readErr := io.ReadAll(io.LimitReader(contextReader{ctx: ctx, r: zr}, wantUncomp+1))
	closeErr := zr.Close()
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, fmt.Errorf("reftable %s log decompression failed", t.name)
	}
	if closeErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, fmt.Errorf("reftable %s log zlib checksum failed", t.name)
	}
	if int64(len(decomp)) != wantUncomp {
		return nil, 0, fmt.Errorf("reftable %s log block uncompressed size mismatch", t.name)
	}
	return decomp, br.off, nil
}

func (t *reftableTable) parseLogBlockRecords(
	ctx context.Context,
	decomp []byte,
	seen map[reftableLogKey]struct{},
	trackSeen bool,
	seenBytes *int64,
	visit func(table string, ref string, updateIndex uint64, entry reflogEntry) error,
) error {
	if len(decomp) < 2 {
		return fmt.Errorf("reftable %s truncated log block", t.name)
	}
	restartCount := int(binary.BigEndian.Uint16(decomp[len(decomp)-2:]))
	restartBytes := 2 + 3*restartCount
	if restartBytes > len(decomp) {
		return fmt.Errorf("reftable %s invalid log block restart count %d", t.name, restartCount)
	}
	recEnd := len(decomp) - restartBytes
	if recEnd > 0 && restartCount == 0 {
		return fmt.Errorf("reftable %s log block has records without restarts", t.name)
	}

	var prevKey []byte
	var prevRefBytes []byte
	var prevRefName string
	prevRefCharged := false
	recordSeen := func(logKey reftableLogKey) error {
		if len(seen) >= reftableMaxLogSeenEntries {
			return fmt.Errorf("reftable %s log index exceeds %d entries", t.name, reftableMaxLogSeenEntries)
		}
		if !prevRefCharged {
			if *seenBytes+int64(len(logKey.ref)) > reftableMaxLogSeenBytes {
				return fmt.Errorf("reftable %s log index exceeds %d bytes", t.name, reftableMaxLogSeenBytes)
			}
			*seenBytes += int64(len(logKey.ref))
			prevRefCharged = true
		}
		seen[logKey] = struct{}{}
		return nil
	}
	for off, count := 0, 0; off < recEnd; count++ {
		if count&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		recStart := off
		key, valOff, valType, err := decodeRecordKey(decomp, off, recEnd, prevKey, t.name)
		if err != nil {
			return err
		}
		if len(key) < 9 || key[len(key)-9] != 0 {
			return fmt.Errorf("reftable %s malformed log record key", t.name)
		}
		refBytes := key[:len(key)-9]
		if len(refBytes) == 0 || bytes.IndexByte(refBytes, 0) >= 0 {
			return fmt.Errorf("reftable %s malformed log record key", t.name)
		}
		var refName string
		if len(prevRefBytes) > 0 && bytes.Equal(refBytes, prevRefBytes) {
			refName = prevRefName
		} else {
			refName = string(refBytes)
			prevRefName = refName
			prevRefCharged = false
		}
		prevRefBytes = refBytes
		updateIndex := ^binary.BigEndian.Uint64(key[len(key)-8:])
		logKey := reftableLogKey{ref: refName, updateIndex: updateIndex}

		switch valType {
		case reftableLogDelete:
			off = valOff
			if seen != nil && trackSeen {
				if _, exists := seen[logKey]; !exists {
					if err := recordSeen(logKey); err != nil {
						return err
					}
				}
			}
		case reftableLogUpdate:
			entry, isSentinel, nextOff, err := decodeLogValue(decomp, valOff, recEnd, len(refName), t.hashSize, t.name)
			if err != nil {
				return err
			}
			off = nextOff
			if seen != nil {
				if _, shadowed := seen[logKey]; shadowed {
					break
				}
				if trackSeen {
					if err := recordSeen(logKey); err != nil {
						return err
					}
				}
			}
			if isSentinel {
				break
			}
			if err := visit(t.name, refName, updateIndex, entry); err != nil {
				return err
			}
		default:
			return fmt.Errorf("reftable %s unsupported log value type %d", t.name, valType)
		}
		if off <= recStart {
			return fmt.Errorf("reftable %s non-advancing log record", t.name)
		}
		prevKey = key
	}
	return nil
}

// decodeRecordKey decodes prefix_len, (suffix_len<<3)|val_type, and suffix from
// buf[off:endOff] using prevKey.
func decodeRecordKey(buf []byte, off, endOff int, prevKey []byte, tableName string) ([]byte, int, uint64, error) {
	prefixLen, n, err := decodeReftableVarint(buf[off:endOff])
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reftable %s record prefix: %w", tableName, err)
	}
	off += n
	extra, n, err := decodeReftableVarint(buf[off:endOff])
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reftable %s record header: %w", tableName, err)
	}
	off += n
	valType := extra & 0x7
	suffixLen := extra >> 3
	if prefixLen > uint64(len(prevKey)) {
		return nil, 0, 0, fmt.Errorf("reftable %s invalid prefix length %d", tableName, prefixLen)
	}
	if suffixLen > uint64(endOff-off) {
		return nil, 0, 0, fmt.Errorf("reftable %s truncated record key", tableName)
	}
	keyLen := prefixLen + suffixLen
	if keyLen < prefixLen || keyLen > reftableMaxKeyBytes {
		return nil, 0, 0, fmt.Errorf("reftable %s key length exceeds %d", tableName, reftableMaxKeyBytes)
	}
	key := make([]byte, int(keyLen))
	copy(key, prevKey[:int(prefixLen)])
	copy(key[int(prefixLen):], buf[off:off+int(suffixLen)])
	off += int(suffixLen)
	return key, off, valType, nil
}

func decodeRefValue(
	buf []byte,
	off, endOff int,
	refName string,
	valType uint64,
	hashSize int,
	tableName string,
) (*gitobj.Reference, bool, int, error) {
	_, n, err := decodeReftableVarint(buf[off:endOff])
	if err != nil {
		return nil, false, 0, fmt.Errorf("reftable %s ref update index delta: %w", tableName, err)
	}
	off += n

	name := gitobj.ReferenceName(refName)
	switch valType {
	case reftableValDelete:
		return nil, true, off, nil
	case reftableValHash:
		if endOff-off < hashSize {
			return nil, false, 0, fmt.Errorf("reftable %s truncated ref hash", tableName)
		}
		var id gitobj.Hash
		id.ResetBySize(hashSize)
		_, _ = id.Write(buf[off : off+hashSize])
		return gitobj.NewHashReference(name, id), false, off + hashSize, nil
	case reftableValTag:
		if endOff-off < 2*hashSize {
			return nil, false, 0, fmt.Errorf("reftable %s truncated annotated tag ref", tableName)
		}
		// Annotated tags store [tag OID][peeled OID]; return the tag OID.
		var id gitobj.Hash
		id.ResetBySize(hashSize)
		_, _ = id.Write(buf[off : off+hashSize])
		return gitobj.NewHashReference(name, id), false, off + 2*hashSize, nil
	case reftableValSymref:
		targetBytes, n, err := readReftableBytes(buf[off:endOff], reftableMaxSymrefBytes)
		if err != nil {
			return nil, false, 0, fmt.Errorf("reftable %s symref target: %w", tableName, err)
		}
		target := gitobj.ReferenceName(string(targetBytes))
		if !target.IsSafe() {
			return nil, false, 0, fmt.Errorf("unsafe Git symbolic reference target %q", target)
		}
		return gitobj.NewSymbolicReference(name, target), false, off + n, nil
	default:
		return nil, false, 0, fmt.Errorf("reftable %s unsupported ref value type %d", tableName, valType)
	}
}

func skipRefValue(buf []byte, off, endOff int, valType uint64, hashSize int, tableName string) (int, error) {
	_, n, err := decodeReftableVarint(buf[off:endOff])
	if err != nil {
		return 0, fmt.Errorf("reftable %s ref update index delta: %w", tableName, err)
	}
	off += n
	switch valType {
	case reftableValDelete:
		return off, nil
	case reftableValHash:
		if endOff-off < hashSize {
			return 0, fmt.Errorf("reftable %s truncated ref hash", tableName)
		}
		return off + hashSize, nil
	case reftableValTag:
		if endOff-off < 2*hashSize {
			return 0, fmt.Errorf("reftable %s truncated annotated tag ref", tableName)
		}
		return off + 2*hashSize, nil
	case reftableValSymref:
		_, n, err := readReftableBytes(buf[off:endOff], reftableMaxSymrefBytes)
		if err != nil {
			return 0, fmt.Errorf("reftable %s symref target: %w", tableName, err)
		}
		return off + n, nil
	default:
		return 0, fmt.Errorf("reftable %s unsupported ref value type %d", tableName, valType)
	}
}

// decodeLogValue decodes a val_type == 0x1 log record without ever echoing
// secret-bearing identity or message bytes in returned errors.
func decodeLogValue(
	buf []byte,
	off, endOff int,
	refLen, hashSize int,
	tableName string,
) (reflogEntry, bool, int, error) {
	var zero reflogEntry
	bad := fmt.Errorf("reftable %s: malformed log record", tableName)
	if endOff-off < 2*hashSize {
		return zero, false, 0, bad
	}
	var oldID, newID gitobj.Hash
	oldID.ResetBySize(hashSize)
	_, _ = oldID.Write(buf[off : off+hashSize])
	off += hashSize
	newID.ResetBySize(hashSize)
	_, _ = newID.Write(buf[off : off+hashSize])
	off += hashSize

	nameBytes, n, err := readReftableBytes(buf[off:endOff], maxReflogRecord)
	if err != nil {
		return zero, false, 0, bad
	}
	off += n

	emailBytes, n, err := readReftableBytes(buf[off:endOff], maxReflogRecord)
	if err != nil {
		return zero, false, 0, bad
	}
	off += n

	secs, n, err := decodeReftableVarint(buf[off:endOff])
	if err != nil {
		return zero, false, 0, bad
	}
	off += n

	if endOff-off < 2 {
		return zero, false, 0, bad
	}
	tzRaw := int16(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2

	msgBytes, n, err := readReftableBytes(buf[off:endOff], maxReflogRecord)
	if err != nil {
		return zero, false, 0, bad
	}
	off += n

	if refLen+len(nameBytes)+len(emailBytes)+len(msgBytes) > maxReflogRecord {
		return zero, false, 0, fmt.Errorf("reftable %s: log record exceeds %d bytes", tableName, maxReflogRecord)
	}

	// C Git stores tz_offset as signed HHMM (hours*100 + minutes, e.g. +0530 -> 530,
	// -0600 -> -600), whereas gitformat-reftable and JGit store signed minutes from
	// UTC (e.g. -0600 -> -360, -0800 -> -480, +0100 -> 60). Accept both encodings
	// so neither C Git nor spec/JGit repositories fail reflog scans; reflog.go
	// always exports the UTC instant derived from secs.
	tzHours := int(tzRaw) / 100
	tzMins := int(tzRaw) % 100
	validHHMM := tzHours >= -23 && tzHours <= 23 && tzMins > -60 && tzMins < 60
	validMinutes := tzRaw >= -1439 && tzRaw <= 1439
	var offsetSec int
	switch {
	case validHHMM:
		offsetSec = tzHours*3600 + tzMins*60
	case validMinutes:
		offsetSec = int(tzRaw) * 60
	default:
		return zero, false, 0, bad
	}

	if secs > math.MaxInt64 {
		return zero, false, 0, bad
	}
	utc := time.Unix(int64(secs), 0).UTC()
	if utc.Year() < 0 || utc.Year() > 9999 {
		return zero, false, 0, bad
	}
	when := utc
	if offsetSec != 0 {
		when = time.Unix(int64(secs), 0).In(time.FixedZone("", offsetSec))
	}

	// Git always appends a trailing '\n' to reftable log messages; strip at
	// most one so messages match files-format reflogs.
	msg := strings.TrimSuffix(string(msgBytes), "\n")
	isSentinel := oldID.IsZero() && newID.IsZero() && len(nameBytes) == 0 && len(emailBytes) == 0 && secs == 0 && tzRaw == 0 && msg == ""

	return reflogEntry{
		old:     oldID,
		new:     newID,
		name:    string(nameBytes),
		email:   string(emailBytes),
		message: msg,
		when:    when,
	}, isSentinel, off, nil
}

func readReftableBytes(b []byte, limit int) ([]byte, int, error) {
	length, n, err := decodeReftableVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(limit) || length > uint64(len(b)-n) {
		return nil, 0, errors.New("reftable byte string length out of bounds")
	}
	end := n + int(length)
	return b[n:end], end, nil
}

// decodeReftableVarint decodes Git's bijective big-endian offset-varint.
func decodeReftableVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("truncated reftable varint")
	}
	c := b[0]
	val := uint64(c & 0x7f)
	i := 1
	for c&0x80 != 0 {
		if i >= len(b) {
			return 0, 0, errors.New("truncated reftable varint")
		}
		if val >= reftableMaxVarintBeforeShift {
			return 0, 0, errors.New("reftable varint overflow")
		}
		c = b[i]
		i++
		val = ((val + 1) << 7) | uint64(c&0x7f)
	}
	return val, i, nil
}

func readUint24(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}

// reftableByteReader implements io.Reader and io.ByteReader over a table range
// so compress/zlib never reads ahead past the end of a 'g' block's zlib stream.
// After decompression finishes, off holds the exact offset of the next block.
type reftableByteReader struct {
	ctx    context.Context
	table  *reftableTable
	off    int64
	end    int64
	buf    [4096]byte
	bufLen int
	bufPos int
}

func (r *reftableByteReader) fill() error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if r.off >= r.end {
		return io.EOF
	}
	toRead := min(int64(len(r.buf)), r.end-r.off)
	n, err := r.table.readAtPartial(r.ctx, r.buf[:toRead], r.off)
	if n > 0 {
		r.bufPos = 0
		r.bufLen = n
		return nil
	}
	if err == nil {
		return io.EOF
	}
	return err
}

func (r *reftableByteReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.off >= r.end {
		return 0, io.EOF
	}
	if r.table.data != nil {
		n := copy(p, r.table.data[r.off:r.end])
		r.off += int64(n)
		return n, nil
	}
	if r.bufPos >= r.bufLen {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.bufPos:r.bufLen])
	r.bufPos += n
	r.off += int64(n)
	return n, nil
}

func (r *reftableByteReader) ReadByte() (byte, error) {
	if r.off&0x3ff == 0 {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if r.off >= r.end {
		return 0, io.EOF
	}
	if r.table.data != nil {
		b := r.table.data[r.off]
		r.off++
		return b, nil
	}
	if r.bufPos >= r.bufLen {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	b := r.buf[r.bufPos]
	r.bufPos++
	r.off++
	return b, nil
}
