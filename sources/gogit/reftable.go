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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// reftables is a stack of immutable tables, oldest first. A stack holds the
// refs and reflogs of a Git directory in place of HEAD, refs/, packed-refs, and
// logs/, and its newer records replace older ones. A scan needs every ref or
// every log entry, so tables are read front to back, and their indexes, restart
// points, and object maps are skipped.
type reftables []reftable

type reftable struct {
	name                string
	data                string // Everything before the footer.
	header, align, logs int    // Header size (first block offset), ref block alignment, first log block offset.
	hashSize            int
}

type limitedFileReader func(path string, limit int64) (string, error)

func rootFileReader(root *os.Root) limitedFileReader {
	return func(path string, limit int64) (string, error) { return readLimitedRoot(root, path, limit) }
}

func openReftables(ctx context.Context, readFile limitedFileReader, dir string, hashSize int) (reftables, error) {
	stack, err := readReftables(ctx, readFile, dir, hashSize)
	// Compaction replaces tables.list and then deletes the tables it merged.
	// A missing table therefore means the list was out of date.
	for retry := 0; retry < 3 && errors.Is(err, os.ErrNotExist); retry++ {
		stack, err = readReftables(ctx, readFile, dir, hashSize)
	}
	return stack, err
}

func readReftables(ctx context.Context, readFile limitedFileReader, dir string, hashSize int) (reftables, error) {
	list, err := readFile(filepath.Join(dir, "tables.list"), 1<<20)
	if err != nil {
		return nil, err
	}
	var stack reftables
	budget := int64(maxReftableBytes)
	for _, name := range strings.Fields(list) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := readFile(filepath.Join(dir, name), budget)
		if err != nil {
			return nil, err
		}
		budget -= int64(len(data))
		t, err := parseReftable(name, data, hashSize)
		if err != nil {
			return nil, err
		}
		stack = append(stack, t)
	}
	if len(stack) == 0 {
		// Every stack records at least HEAD; never treat a damaged stack as empty.
		return nil, fmt.Errorf("%s lists no tables", dir)
	}
	return stack, nil
}

func parseReftable(name, data string, hashSize int) (reftable, error) {
	t := reftable{name: name, data: data, header: 24, align: 0, logs: 0, hashSize: hashSize}
	hashID := "sha1"
	if hashSize == gitobj.SHA256Size {
		hashID = "s256"
	}
	switch {
	case strings.HasPrefix(data, "REFT\x01") && hashID == "sha1":
	case strings.HasPrefix(data, "REFT\x02") && len(data) >= 28 && data[24:28] == hashID:
		t.header = 28
	default:
		return t, fmt.Errorf("reftable %s has an unsupported version or object format", name)
	}
	// The footer repeats the header, followed by five section offsets and a CRC32.
	end := len(data) - t.header - 44
	if end < t.header || data[end:end+t.header] != data[:t.header] {
		return t, fmt.Errorf("reftable %s is truncated", name)
	}
	footer := []byte(data[end:])
	if sum := len(footer) - 4; crc32.ChecksumIEEE(footer[:sum]) != binary.BigEndian.Uint32(footer[sum:]) {
		return t, fmt.Errorf("reftable %s has a corrupt footer", name)
	}
	t.data, t.logs = data[:end], t.header
	t.align = int(binary.BigEndian.Uint32(footer[4:]) & 0xffffff)
	// A table containing only logs may leave the logs section offset unset.
	if logs := binary.BigEndian.Uint64(footer[t.header+24:]); logs != 0 {
		if logs >= uint64(end) || data[logs] != 'g' {
			return t, fmt.Errorf("reftable %s has an invalid log offset", name)
		}
		t.logs = int(logs)
	}
	return t, nil
}

// records visits the run of blocks of one kind starting at pos. Prefix
// compression can expand a few bytes into huge keys, so keyBytes bounds the
// expanded key volume across the whole stack.
func (t reftable) records(ctx context.Context, kind byte, pos int, keyBytes *int, visit func(key []byte, valueType uint64, value *reftableCursor) error) error {
	corrupt := fmt.Errorf("reftable %s has a corrupt %q block", t.name, kind)
	var key []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if pos == len(t.data) || t.data[pos] != kind && strings.IndexByte("riog", t.data[pos]) >= 0 {
			return nil
		}
		if t.data[pos] != kind || len(t.data)-pos < 4 {
			return corrupt
		}
		size := int(binary.BigEndian.Uint32([]byte(t.data[pos:pos+4]))&0xffffff) - 4
		if pos == t.header {
			size -= t.header
		}
		pos += 4
		if size < 2 {
			return corrupt
		}
		var block string
		if kind == 'g' {
			r := strings.NewReader(t.data[pos:])
			z, err := zlib.NewReader(r)
			if err != nil {
				return corrupt
			}
			raw, err := io.ReadAll(io.LimitReader(z, int64(size)+1))
			if err != nil || len(raw) != size {
				return corrupt
			}
			block, pos = string(raw), len(t.data)-r.Len()
		} else {
			if size > len(t.data)-pos {
				return corrupt
			}
			block, pos = t.data[pos:pos+size], pos+size
			// Stop at the next block boundary so a zeroed block is not skipped as padding.
			for t.align > 0 && pos%t.align != 0 && pos < len(t.data) && t.data[pos] == 0 {
				pos++
			}
		}
		// Each block ends with 3-byte restart offsets and their 2-byte count.
		end := size - 2 - 3*int(binary.BigEndian.Uint16([]byte(block[size-2:])))
		if end < 0 {
			return corrupt
		}
		value := reftableCursor{data: block[:end], hashSize: t.hashSize, bad: false}
		key = key[:0]
		for value.data != "" {
			prefix, suffix := value.varint(), value.varint()
			valueType, tail := suffix&7, value.take(suffix>>3)
			if value.bad || prefix > uint64(len(key)) || prefix == 0 && tail == "" {
				return corrupt
			}
			key = append(key[:prefix], tail...)
			if *keyBytes += len(key) + 128; *keyBytes > maxReftableKeyBytes {
				return fmt.Errorf("reftable keys exceed %d bytes", maxReftableKeyBytes)
			}
			if err := visit(key, valueType, &value); err != nil {
				return err
			}
			if value.bad {
				return corrupt
			}
		}
	}
}

// reftableCursor consumes block fields; reading past the end yields zero values
// and sets bad so callers need only one check after reading a record.
type reftableCursor struct {
	data     string
	hashSize int
	bad      bool
}

func (c *reftableCursor) take(n uint64) string {
	if n > uint64(len(c.data)) {
		c.data, c.bad = "", true
		return ""
	}
	field := c.data[:n]
	c.data = c.data[n:]
	return field
}

// varint decodes Git's bijective varint (same encoding as pack OFS_DELTA offsets).
func (c *reftableCursor) varint() uint64 {
	for v := uint64(0); ; v = (v + 1) << 7 {
		b := c.take(1)
		if c.bad {
			return 0
		}
		v |= uint64(b[0] & 0x7f)
		if b[0] < 0x80 {
			return v
		}
	}
}

// text clones the decoded field so callers do not pin the whole table.
func (c *reftableCursor) text() string { return strings.Clone(c.take(c.varint())) }

func (c *reftableCursor) hash() gitobj.Hash {
	var id gitobj.Hash
	id.ResetBySize(c.hashSize)
	_, _ = id.Write([]byte(c.take(uint64(c.hashSize))))
	return id
}

func (stack reftables) readRefs(ctx context.Context) (map[gitobj.ReferenceName]*gitobj.Reference, error) {
	refs, keyBytes := make(map[gitobj.ReferenceName]*gitobj.Reference), 0
	for _, t := range stack {
		if err := t.records(ctx, 'r', t.header, &keyBytes, func(key []byte, valueType uint64, value *reftableCursor) error {
			name := gitobj.ReferenceName(key)
			value.varint() // Update index.
			switch valueType {
			case 0:
				delete(refs, name)
			case 1:
				refs[name] = gitobj.NewHashReference(name, value.hash())
			case 2: // Annotated tag plus its peeled target hash.
				refs[name] = gitobj.NewHashReference(name, value.hash())
				value.hash()
			case 3:
				refs[name] = gitobj.NewSymbolicReference(name, gitobj.ReferenceName(value.text()))
			default:
				value.bad = true
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return refs, nil
}

// walkLogs streams reflog entries newest-table-first because newer tables
// replace or delete older entries. It omits recording keys from the oldest
// table (i == 0), which is normally the largest.
func (stack reftables) walkLogs(ctx context.Context, visit func(table, ref string, e reflogEntry) error) error {
	seen, keyBytes := make(map[string]struct{}), 0
	for i, t := range slices.Backward(stack) {
		if err := t.records(ctx, 'g', t.logs, &keyBytes, func(key []byte, valueType uint64, value *reftableCursor) error {
			var e reflogEntry
			switch valueType {
			case 0: // Deleted log entry.
			case 1:
				e.old, e.new = value.hash(), value.hash()
				e.name, e.email = value.text(), value.text()
				e.when = time.Unix(int64(value.varint()), 0).UTC()
				value.take(2) // Time zone offset; dates are reported in UTC.
				e.message = strings.TrimSuffix(value.text(), "\n")
			default:
				value.bad = true
			}
			ref, updateIndex, _ := bytes.Cut(key, []byte{0})
			if value.bad = value.bad || len(updateIndex) != 8; value.bad {
				return nil
			}
			if _, replaced := seen[string(key)]; replaced {
				return nil
			}
			if i > 0 {
				seen[string(key)] = struct{}{}
			}
			// Git records two zero IDs to mark an empty reflog.
			if e.old.IsZero() && e.new.IsZero() {
				return nil
			}
			return visit(t.name, string(ref), e)
		}); err != nil {
			return err
		}
	}
	return nil
}
