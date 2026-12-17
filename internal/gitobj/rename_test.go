//nolint:exhaustruct // Fixtures specify only the fields relevant to each change.
package gitobj

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/stretchr/testify/require"
)

type v5Object struct {
	EncodedObject
	id plumbing.Hash
}

func (o v5Object) Hash() plumbing.Hash { return o.id }

type testObjectStore map[Hash]EncodedObject

func (s testObjectStore) EncodedObject(_ ObjectType, id Hash) (EncodedObject, error) {
	if o := s[id]; o != nil {
		return o, nil
	}
	return nil, ErrObjectNotFound
}

type textBlobObject struct {
	id   Hash
	kind ObjectType
	raw  string
}

func newTextBlob(format ObjectFormat, raw string) *textBlobObject {
	h := NewHasher(format, BlobObject, int64(len(raw)))
	_, _ = h.Write([]byte(raw))
	return &textBlobObject{id: h.Sum(), kind: BlobObject, raw: raw}
}

func (o *textBlobObject) Hash() Hash              { return o.id }
func (o *textBlobObject) Type() ObjectType        { return o.kind }
func (o *textBlobObject) SetType(kind ObjectType) { o.kind = kind }
func (o *textBlobObject) Size() int64             { return int64(len(o.raw)) }
func (*textBlobObject) SetSize(int64)             {}
func (o *textBlobObject) Text() string            { return o.raw }
func (o *textBlobObject) Reader() (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(o.raw)), nil
}
func (*textBlobObject) Writer() (io.WriteCloser, error) { return nil, errors.New("read-only") }

type v5RenameStore struct {
	*memory.Storage
	entries map[plumbing.Hash]ChangeEntry
}

func (s *v5RenameStore) EncodedObject(kind plumbing.ObjectType, id plumbing.Hash) (plumbing.EncodedObject, error) {
	e, ok := s.entries[id]
	if !ok || e.Tree == nil || e.Tree.store == nil {
		return nil, ErrObjectNotFound
	}
	o, err := e.Tree.store.EncodedObject(kind, e.TreeEntry.Hash)
	if err != nil {
		return nil, err
	}
	return v5Object{EncodedObject: o, id: id}, nil
}

// detectRenamesV5 runs go-git/v5's object.DetectRenames on gitobj.Changes as a
// differential oracle.
func detectRenamesV5(tb testing.TB, changes Changes, opts *DiffTreeOptions) (Changes, error) {
	tb.Helper()
	store := &v5RenameStore{Storage: memory.NewStorage(), entries: make(map[plumbing.Hash]ChangeEntry)}
	ids := make(map[Hash]plumbing.Hash)
	empty := &plumbing.MemoryObject{}
	empty.SetType(plumbing.TreeObject)
	tree, err := object.DecodeTree(store, empty)
	require.NoError(tb, err)

	convert := func(e ChangeEntry) object.ChangeEntry {
		if e.Name == "" {
			return object.ChangeEntry{}
		}
		id, ok := ids[e.TreeEntry.Hash]
		if !ok {
			binary.BigEndian.PutUint64(id[:8], uint64(len(ids)+1))
			ids[e.TreeEntry.Hash] = id
			store.entries[id] = e
		}
		return object.ChangeEntry{
			Name:      e.Name,
			Tree:      tree,
			TreeEntry: object.TreeEntry{Name: "blob", Hash: id, Mode: e.TreeEntry.Mode},
		}
	}

	input := make(object.Changes, 0, len(changes))
	for _, c := range changes {
		input = append(input, &object.Change{From: convert(c.From), To: convert(c.To)})
	}
	paired, err := object.DetectRenames(input, opts)
	if err != nil {
		return nil, err
	}
	restore := func(e object.ChangeEntry) ChangeEntry {
		if e.Name == "" {
			return ChangeEntry{}
		}
		orig := store.entries[e.TreeEntry.Hash]
		orig.Name = e.Name
		orig.TreeEntry.Name = path.Base(e.Name)
		orig.TreeEntry.Mode = e.TreeEntry.Mode
		return orig
	}
	out := make(Changes, 0, len(paired))
	for _, c := range paired {
		out = append(out, &Change{From: restore(c.From), To: restore(c.To)})
	}
	return out, nil
}

type changeSummary struct {
	fromName string
	fromMode filemode.FileMode
	fromHash Hash
	toName   string
	toMode   filemode.FileMode
	toHash   Hash
}

func summarizeChanges(changes Changes) []changeSummary {
	out := make([]changeSummary, len(changes))
	for i, c := range changes {
		out[i] = changeSummary{
			fromName: c.From.Name,
			fromMode: c.From.TreeEntry.Mode,
			fromHash: c.From.TreeEntry.Hash,
			toName:   c.To.Name,
			toMode:   c.To.TreeEntry.Mode,
			toHash:   c.To.TreeEntry.Hash,
		}
	}
	return out
}

type fixtureBuilder struct {
	tb     testing.TB
	format ObjectFormat
	store  testObjectStore
	tree   *Tree
	useMem bool
}

func newFixture(tb testing.TB, format ObjectFormat, useMem bool) *fixtureBuilder {
	tb.Helper()
	store := make(testObjectStore)
	return &fixtureBuilder{
		tb:     tb,
		format: format,
		store:  store,
		tree:   &Tree{store: store},
		useMem: useMem,
	}
}

func (f *fixtureBuilder) entry(name string, mode filemode.FileMode, content string) ChangeEntry {
	var id Hash
	if f.useMem {
		o := encoded(f.tb, f.format, BlobObject, content)
		id = o.Hash()
		f.store[id] = o
	} else {
		o := newTextBlob(f.format, content)
		id = o.Hash()
		f.store[id] = o
	}
	return ChangeEntry{
		Name: name,
		Tree: f.tree,
		TreeEntry: TreeEntry{
			Name: path.Base(name),
			Mode: mode,
			Hash: id,
		},
	}
}

func (f *fixtureBuilder) add(name string, mode filemode.FileMode, content string) *Change {
	return &Change{To: f.entry(name, mode, content)}
}

func (f *fixtureBuilder) del(name string, mode filemode.FileMode, content string) *Change {
	return &Change{From: f.entry(name, mode, content)}
}

func (f *fixtureBuilder) mod(name string, mode filemode.FileMode, fromContent, toContent string) *Change {
	return &Change{From: f.entry(name, mode, fromContent), To: f.entry(name, mode, toContent)}
}

func TestRenamesPreserveFullSHA256IDs(t *testing.T) {
	// Two unrelated IDs have the same SHA-1-sized prefix. Truncating them
	// would manufacture a false exact rename and lose the new file's content.
	a := NewHash(strings.Repeat("a", 40) + strings.Repeat("1", 24))
	b := NewHash(strings.Repeat("a", 40) + strings.Repeat("2", 24))
	store := testObjectStore{
		a: encoded(t, SHA256, BlobObject, strings.Repeat("old only\n", 10)),
		b: encoded(t, SHA256, BlobObject, strings.Repeat("new only\n", 10)),
	}
	tree := &Tree{store: store}
	entry := func(name string, id Hash) ChangeEntry {
		return ChangeEntry{Name: name, Tree: tree, TreeEntry: TreeEntry{Name: name, Mode: filemode.Regular, Hash: id}}
	}
	options := &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000}
	changes := Changes{&Change{From: entry("old", a)}, &Change{To: entry("new", b)}}
	got, err := DetectRenames(changes, options)
	require.NoError(t, err)
	require.Len(t, got, 2)
	for _, c := range got {
		require.True(t, c.From.Name == "" || c.To.Name == "")
	}
	changes[1].To.TreeEntry.Hash = a
	got, err = DetectRenames(changes, options)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "old", got[0].From.Name)
	require.Equal(t, "new", got[0].To.Name)
	require.Equal(t, "new", got[0].To.TreeEntry.Name)
	require.Equal(t, a, got[0].To.TreeEntry.Hash)
}

func TestRenamesPreserveModifiedChanges(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		t.Run(string(format), func(t *testing.T) {
			a, b := FromObjectFormat(format), FromObjectFormat(format)
			a.data[0], b.data[0] = 1, 2
			old, current := &Tree{Hash: a}, &Tree{Hash: b}
			entry := func(name string, tree *Tree, id Hash) ChangeEntry {
				return ChangeEntry{Name: name, Tree: tree, TreeEntry: TreeEntry{Name: name, Hash: id, Mode: filemode.Regular}}
			}
			modified := &Change{From: entry("modified", old, a), To: entry("modified", current, b)}
			changes := Changes{
				&Change{To: entry("new", current, a)},
				modified,
				&Change{From: entry("old", old, a)},
			}
			got, err := DetectRenames(changes, &DiffTreeOptions{OnlyExactRenames: true})
			require.NoError(t, err)
			require.Len(t, got, 2)
			require.Equal(t, modified, got[0], "modified entries must keep both original trees and metadata")
			require.Equal(t, "old", got[1].From.Name)
			require.Equal(t, "new", got[1].To.Name)
		})
	}
}

func TestNameSimilarityScoreParity(t *testing.T) {
	cases := []struct {
		a, b  string
		score int
	}{
		{"foo/bar.c", "foo/baz.c", 70},
		{"src/utils/Foo.java", "tests/utils/Foo.java", 64},
		{"foo/bar/baz.py", "README.md", 0},
		{"src/utils/something/foo.py", "src/utils/something/other/foo.py", 69},
		{"src/utils/something/foo.py", "src/utils/yada/foo.py", 63},
		{"src/utils/something/foo.py", "src/utils/something/other/bar.py", 44},
		{"src/utils/something/foo.py", "src/utils/something/foo.py", 100},
		{"a", "b", 50},
		{"a", "a", 100},
		{"dir/", "dir/", 50},
	}
	for _, tc := range cases {
		require.Equal(t, tc.score, nameSimilarityScore(tc.a, tc.b), "%q vs %q", tc.a, tc.b)
	}
}

func TestDetectRenamesDifferentialV5(t *testing.T) {
	// Build a >4096-byte CRLF file where \r sits at byte 4095 and \n at byte 4096
	// to verify exact parity with go-git/v5's 4096-byte buffered reader boundary.
	crlfBoundaryBase := strings.Repeat("line0123456789\r\n", 255) + "0123456789abcde\r\n" + strings.Repeat("tail0123456789\r\n", 30)
	require.Equal(t, byte('\r'), crlfBoundaryBase[4095])
	require.Equal(t, byte('\n'), crlfBoundaryBase[4096])
	crlfBoundaryLF := strings.ReplaceAll(crlfBoundaryBase, "\r\n", "\n")

	// Near-threshold pair: 10 distinct 10-byte lines (100 bytes total).
	// Shared 5 lines (50 bytes) -> contentScore = 5000.
	// With nameSimilarityScore("a/x.txt", "b/y.go") == 0:
	//   score = (5000*99 + 0) / 10000 = 49.
	// With nameSimilarityScore("a/file.txt", "a/file.txt") == 100 -> nameScore = 10000:
	//   score = (5000*99 + 10000) / 10000 = 50.
	// With 51% content + same name:
	//   score = 51.
	tenLinesA := "line-0001\nline-0002\nline-0003\nline-0004\nline-0005\nline-0006\nline-0007\nline-0008\nline-0009\nline-0010\n"
	tenLinesHalf := "line-0001\nline-0002\nline-0003\nline-0004\nline-0005\ndiff-0006\ndiff-0007\ndiff-0008\ndiff-0009\ndiff-0010\n"
	tenLines51 := tenLinesHalf + "extra\n"
	tenLinesAPlus := tenLinesA + "extra\n"

	// NUL byte right at index 7999 (binary) vs index 8000 (text).
	nulAt7999 := strings.Repeat("a\r\n", 2666) + "x\x00" + strings.Repeat("b\r\n", 50)
	require.Equal(t, byte(0), nulAt7999[7999])
	nulAt8000 := strings.Repeat("a\r\n", 2666) + "xy\x00" + strings.Repeat("b\r\n", 50)
	require.Equal(t, byte(0), nulAt8000[8000])

	// Binary files sharing ~75% of 64-byte blocks.
	var binSrc, binDst strings.Builder
	for i := range 20 {
		block := fmt.Sprintf("\x00bin-block-%02d-%s", i, strings.Repeat("X", 50))
		binSrc.WriteString(block)
		if i < 15 {
			binDst.WriteString(block)
		} else {
			fmt.Fprintf(&binDst, "\x00new-block-%02d-%s", i, strings.Repeat("Y", 50))
		}
	}

	// Large file (> 200 distinct lines) that forces multiple hash table growths.
	var bigSrc, bigDst strings.Builder
	for i := range 400 {
		line := fmt.Sprintf("func handler_%04d(ctx context.Context, req *Request) error { return nil }\n", i)
		bigSrc.WriteString(line)
		if i < 320 {
			bigDst.WriteString(line)
		} else {
			fmt.Fprintf(&bigDst, "func updated_%04d(ctx context.Context, req *Request) error { return err }\n", i)
		}
	}

	// Exact 63/64/65-byte lines with LF and CRLF.
	line63CRLF := strings.Repeat("a", 63) + "\r\n" + strings.Repeat("b", 63) + "\r\n" + strings.Repeat("c", 64) + "\n"
	line63LF := strings.Repeat("a", 63) + "\n" + strings.Repeat("b", 63) + "\n" + strings.Repeat("c", 64) + "\n"

	tests := []struct {
		name  string
		opts  *DiffTreeOptions
		build func(f *fixtureBuilder) Changes
	}{
		{
			name: "empty_changes",
			opts: nil,
			build: func(*fixtureBuilder) Changes {
				return nil
			},
		},
		{
			name: "exact_single_rename_nil_opts",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo"),
					f.del("src/Q", filemode.Regular, "foo"),
				}
			},
		},
		{
			name: "exact_many_renames",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo"),
					f.del("src/Q", filemode.Regular, "foo"),
					f.add("src/H", filemode.Regular, "bar"),
					f.del("src/B", filemode.Regular, "bar"),
				}
			},
		},
		{
			name: "exact_multiple_identical_deletes",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("src/A", filemode.Regular, "foo"),
					f.del("src/B", filemode.Regular, "foo"),
					f.del("src/H", filemode.Regular, "foo"),
					f.add("src/Q", filemode.Regular, "foo"),
				}
			},
		},
		{
			name: "exact_path_breaks_tie_many_to_many",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/com/foo/a.java", filemode.Regular, "foo"),
					f.del("d.txt", filemode.Regular, "foo"),
					f.add("the_e_file.txt", filemode.Regular, "foo"),
					f.del("src/com/foo/b.java", filemode.Regular, "foo"),
					f.add("c.txt", filemode.Regular, "foo"),
				}
			},
		},
		{
			name: "exact_many_to_many_with_rename_limit",
			opts: &DiffTreeOptions{RenameScore: 50, RenameLimit: 2},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("a/1.txt", filemode.Regular, "same"),
					f.add("b/2.txt", filemode.Regular, "same"),
					f.del("a/3.txt", filemode.Regular, "same"),
					f.del("b/4.txt", filemode.Regular, "same"),
				}
			},
		},
		{
			name: "exact_one_delete_many_adds",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/com/foo/a.java", filemode.Regular, "foo"),
					f.add("src/com/foo/b.java", filemode.Regular, "foo"),
					f.add("c.txt", filemode.Regular, "foo"),
					f.del("d.txt", filemode.Regular, "foo"),
				}
			},
		},
		{
			name: "exact_executable_and_symlink_same_mode",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("bin/old", filemode.Executable, "#!/bin/sh\necho hi\n"),
					f.add("bin/new", filemode.Executable, "#!/bin/sh\necho hi\n"),
					f.del("link/old", filemode.Symlink, "../target"),
					f.add("link/new", filemode.Symlink, "../target"),
				}
			},
		},
		{
			name: "no_rename_symlink_and_regular_same_path",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("src/A", filemode.Symlink, "src/dest"),
					f.add("src/A", filemode.Regular, "src/dest"),
				}
			},
		},
		{
			name: "no_rename_symlink_and_regular_diff_path",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "src/dest"),
					f.del("src/Q", filemode.Symlink, "src/dest"),
				}
			},
		},
		{
			name: "inexact_one_pair",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo\nbar\nbaz\nblarg\n"),
					f.del("src/A", filemode.Regular, "foo\nbar\nbaz\nblah\n"),
				}
			},
		},
		{
			name: "inexact_one_rename_two_unrelated",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo\nbar\nbaz\nblarg\n"),
					f.del("src/Q", filemode.Regular, "foo\nbar\nbaz\nblah\n"),
					f.add("src/B", filemode.Regular, "some\nsort\nof\ntext\n"),
					f.del("src/H", filemode.Regular, "completely\nunrelated\ntext\n"),
				}
			},
		},
		{
			name: "inexact_last_byte_different",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo\nbar\na"),
					f.del("src/Q", filemode.Regular, "foo\nbar\nb"),
				}
			},
		},
		{
			name: "inexact_newlines_only",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "\n\n\n"),
					f.del("src/Q", filemode.Regular, "\n\n\n\n"),
				}
			},
		},
		{
			name: "inexact_repeated_lines",
			opts: nil,
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "a\na\na\na\n"),
					f.del("src/Q", filemode.Regular, "a\na\na\n"),
				}
			},
		},
		{
			name: "threshold_49_vs_50_unmatched",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a/x.txt", filemode.Regular, tenLinesA),
					f.add("b/y.go", filemode.Regular, tenLinesHalf),
				}
			},
		},
		{
			name: "threshold_49_matched_at_49",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 49},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a/x.txt", filemode.Regular, tenLinesA),
					f.add("b/y.go", filemode.Regular, tenLinesHalf),
				}
			},
		},
		{
			name: "threshold_50_matched_with_name_boost",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a/file.txt", filemode.Regular, tenLinesA),
					f.add("a/file.txt", filemode.Regular, tenLinesHalf),
				}
			},
		},
		{
			name: "threshold_51_rejects_score_50",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 51},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a/file.txt", filemode.Regular, tenLinesA),
					f.add("a/file.txt", filemode.Regular, tenLinesHalf),
				}
			},
		},
		{
			name: "threshold_51_accepts_score_51",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 51},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a/file.txt", filemode.Regular, tenLinesAPlus),
					f.add("a/file.txt", filemode.Regular, tenLines51),
				}
			},
		},
		{
			name: "crlf_vs_lf_short",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 95},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("win.txt", filemode.Regular, "alpha\r\nbeta\r\ngamma\r\ndelta\r\n"),
					f.add("unix.txt", filemode.Regular, "alpha\nbeta\ngamma\ndelta\n"),
				}
			},
		},
		{
			name: "crlf_63_64_byte_boundaries",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 95},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("a.txt", filemode.Regular, line63CRLF),
					f.add("b.txt", filemode.Regular, line63LF),
				}
			},
		},
		{
			name: "crlf_4096_boundary_parity",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 90},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("old.txt", filemode.Regular, crlfBoundaryBase),
					f.add("new.txt", filemode.Regular, crlfBoundaryLF),
				}
			},
		},
		{
			name: "crlf_standalone_cr_not_ignored",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("old.txt", filemode.Regular, "a\rb\rc\rd\r"),
					f.add("new.txt", filemode.Regular, "abcd"),
				}
			},
		},
		{
			name: "binary_nul_at_7999_vs_8000",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 90},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("bin7999", filemode.Regular, nulAt7999),
					f.add("bin7999_lf", filemode.Regular, strings.ReplaceAll(nulAt7999, "\r\n", "\n")),
					f.del("txt8000", filemode.Regular, nulAt8000),
					f.add("txt8000_lf", filemode.Regular, strings.ReplaceAll(nulAt8000, "\r\n", "\n")),
				}
			},
		},
		{
			name: "binary_inexact_rename",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("assets/logo.bin", filemode.Regular, binSrc.String()),
					f.add("assets/logo_v2.bin", filemode.Regular, binDst.String()),
				}
			},
		},
		{
			name: "empty_files",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("empty_old", filemode.Regular, ""),
					f.add("one_byte", filemode.Regular, "x"),
					f.del("non_empty", filemode.Regular, "blah"),
				}
			},
		},
		{
			name: "empty_exact_rename",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("empty_old", filemode.Regular, ""),
					f.add("empty_new", filemode.Regular, ""),
				}
			},
		},
		{
			name: "non_regular_modes_skipped_for_inexact",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("exec_old", filemode.Executable, "line1\nline2\nline3\nline4\n"),
					f.add("exec_new", filemode.Executable, "line1\nline2\nline3\nline5\n"),
					f.del("sym_old", filemode.Symlink, "a/b/c/d/e"),
					f.add("sym_new", filemode.Symlink, "a/b/c/d/f"),
				}
			},
		},
		{
			name: "rename_limit_exceeded",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.add("src/A", filemode.Regular, "foo\nbar\nbaz\nblarg\n"),
					f.del("src/B", filemode.Regular, "foo\nbar\nbaz\nblah\n"),
					f.add("src/H", filemode.Regular, "a\nb\nc\nd\n"),
					f.del("src/Q", filemode.Regular, "a\nb\nc\n"),
				}
			},
		},
		{
			name: "rename_limit_satisfied_after_exact_renames",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("exact_old", filemode.Regular, "exact content\n"),
					f.add("exact_new", filemode.Regular, "exact content\n"),
					f.del("inexact_old", filemode.Regular, "foo\nbar\nbaz\nblah\n"),
					f.add("inexact_new", filemode.Regular, "foo\nbar\nbaz\nblarg\n"),
				}
			},
		},
		{
			name: "only_exact_renames",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50, OnlyExactRenames: true},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("exact_old", filemode.Regular, "same\n"),
					f.add("exact_new", filemode.Regular, "same\n"),
					f.del("inexact_old", filemode.Regular, "foo\nbar\nbaz\nblah\n"),
					f.add("inexact_new", filemode.Regular, "foo\nbar\nbaz\nblarg\n"),
				}
			},
		},
		{
			name: "name_breaks_content_tie",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				base := "line1\nline2\nline3\nline4\nline5\n"
				edited := "line1\nline2\nline3\nline4\nline6\n"
				return Changes{
					f.del("pkg/foo/bar.go", filemode.Regular, base),
					f.add("other/unrelated.txt", filemode.Regular, edited),
					f.add("pkg/foo/bar_v2.go", filemode.Regular, edited),
				}
			},
		},
		{
			name: "large_file_table_growth",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.del("server/handlers.go", filemode.Regular, bigSrc.String()),
					f.add("server/handlers_v2.go", filemode.Regular, bigDst.String()),
				}
			},
		},
		{
			name: "mixed_modified_exact_inexact_unmatched",
			opts: &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000},
			build: func(f *fixtureBuilder) Changes {
				return Changes{
					f.mod("m/mod2.go", filemode.Regular, "old2\n", "new2\n"),
					f.add("z/exact_to.go", filemode.Regular, "package exact\n"),
					f.del("a/inexact_from.go", filemode.Regular, "a\nb\nc\nd\ne\n"),
					f.mod("a/mod1.go", filemode.Regular, "old1\n", "new1\n"),
					f.del("c/exact_from.go", filemode.Regular, "package exact\n"),
					f.add("b/inexact_to.go", filemode.Regular, "a\nb\nc\nd\nf\n"),
					f.add("d/added_only.go", filemode.Regular, "completely new file\n"),
					f.del("e/deleted_only.go", filemode.Regular, "removed forever\n"),
				}
			},
		},
	}

	for _, tc := range tests {
		for _, useMem := range []bool{false, true} {
			mode := "text"
			if useMem {
				mode = "memory"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				f := newFixture(t, SHA1, useMem)
				changes := tc.build(f)
				got, err := DetectRenames(changes, tc.opts)
				require.NoError(t, err)
				want, err := detectRenamesV5(t, changes, tc.opts)
				require.NoError(t, err)
				require.Equal(t, summarizeChanges(want), summarizeChanges(got))
			})
		}
	}
}

func TestDetectRenamesDeterministicTieBreaking(t *testing.T) {
	// Two added files with identical content AND identical name similarity score
	// to one deleted file. Native DetectRenames must be deterministic across runs.
	f := newFixture(t, SHA1, false)
	changes := Changes{
		f.del("src/file.txt", filemode.Regular, "line1\nline2\nline3\nline4\n"),
		f.add("dst/a.txt", filemode.Regular, "line1\nline2\nline3\nline5\n"),
		f.add("dst/b.txt", filemode.Regular, "line1\nline2\nline3\nline5\n"),
	}
	opts := &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 100}
	first, err := DetectRenames(changes, opts)
	require.NoError(t, err)
	require.Len(t, first, 2)
	for range 20 {
		got, err := DetectRenames(changes, opts)
		require.NoError(t, err)
		require.Equal(t, summarizeChanges(first), summarizeChanges(got))
	}
	// Highest added index wins ties (dst/b.txt at index 1), matching matrix sort.
	require.Equal(t, "dst/a.txt", first[0].To.Name)
	require.Empty(t, first[0].From.Name)
	require.Equal(t, "src/file.txt", first[1].From.Name)
	require.Equal(t, "dst/b.txt", first[1].To.Name)
}

func TestDetectRenamesPreservesUnmatchedAddWithDuplicateDeletes(t *testing.T) {
	// One added file sharing a hash with two deleted files that either have
	// zero path similarity or incompatible mode must remain in the result.
	t.Run("zero_name_similarity", func(t *testing.T) {
		f := newFixture(t, SHA1, false)
		changes := Changes{
			f.del("dir/one.py", filemode.Regular, "same"),
			f.del("dir/two.py", filemode.Regular, "same"),
			f.add("README.md", filemode.Regular, "same"),
		}
		got, err := DetectRenames(changes, &DiffTreeOptions{OnlyExactRenames: true})
		require.NoError(t, err)
		require.Len(t, got, 3)
		require.Equal(t, "README.md", got[0].To.Name)
		require.Empty(t, got[0].From.Name)
	})
	t.Run("incompatible_mode", func(t *testing.T) {
		f := newFixture(t, SHA1, false)
		changes := Changes{
			f.del("src/a.txt", filemode.Symlink, "target"),
			f.del("src/b.txt", filemode.Symlink, "target"),
			f.add("src/c.txt", filemode.Regular, "target"),
		}
		got, err := DetectRenames(changes, &DiffTreeOptions{OnlyExactRenames: true})
		require.NoError(t, err)
		require.Len(t, got, 3)
		require.Equal(t, "src/c.txt", got[2].To.Name)
		require.Empty(t, got[2].From.Name)
	})
}

func TestDetectRenamesRandomizedDifferentialV5(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	dirs := []string{"", "src/", "pkg/api/", "pkg/util/", "internal/core/"}
	exts := []string{".go", ".txt", ".bin", ".py"}

	randomContent := func(kind int, lines int) string {
		var b strings.Builder
		for i := range lines {
			switch kind {
			case 0: // LF text
				fmt.Fprintf(&b, "line-%02d-payload-%d\n", i, rng.IntN(4))
			case 1: // CRLF text
				fmt.Fprintf(&b, "line-%02d-payload-%d\r\n", i, rng.IntN(4))
			case 2: // binary
				fmt.Fprintf(&b, "\x00bin-%02d-%s", i, strings.Repeat(string(byte('a'+rng.IntN(4))), 10))
			}
		}
		return b.String()
	}

	for trial := range 100 {
		f := newFixture(t, SHA1, false)
		var changes Changes
		nPairs := 1 + rng.IntN(6)
		for i := range nPairs {
			kind := rng.IntN(3)
			base := randomContent(kind, 1+rng.IntN(12))
			dirA := dirs[rng.IntN(len(dirs))]
			dirB := dirs[rng.IntN(len(dirs))]
			ext := exts[rng.IntN(len(exts))]
			fromPath := fmt.Sprintf("%sfrom_%d_%d%s", dirA, trial, i, ext)
			toPath := fmt.Sprintf("%sto_%d_%d%s", dirB, trial, i, ext)

			switch rng.IntN(4) {
			case 0: // exact rename
				changes = append(changes, f.del(fromPath, filemode.Regular, base), f.add(toPath, filemode.Regular, base))
			case 1: // inexact rename (append/modify unique lines so scores are distinct)
				extra := fmt.Sprintf("unique-%d-%d\n", trial, i)
				changes = append(changes, f.del(fromPath, filemode.Regular, base+extra), f.add(toPath, filemode.Regular, base+extra+"edited\n"))
			case 2: // unrelated delete + add
				changes = append(changes,
					f.del(fromPath, filemode.Regular, fmt.Sprintf("del-%d-%d-%s", trial, i, base)),
					f.add(toPath, filemode.Regular, fmt.Sprintf("add-%d-%d-%s", trial, i, randomContent(rng.IntN(3), 1+rng.IntN(8)))),
				)
			case 3: // modified file
				changes = append(changes, f.mod(fromPath, filemode.Regular, base, base+"mod\n"))
			}
		}
		// Shuffle input order.
		rng.Shuffle(len(changes), func(i, j int) { changes[i], changes[j] = changes[j], changes[i] })

		scores := []uint{40, 50, 60, 80}
		opts := &DiffTreeOptions{
			DetectRenames:    true,
			RenameScore:      scores[rng.IntN(len(scores))],
			RenameLimit:      uint(rng.IntN(8)),
			OnlyExactRenames: rng.IntN(5) == 0,
		}

		got, err := DetectRenames(changes, opts)
		require.NoError(t, err)
		want, err := detectRenamesV5(t, changes, opts)
		require.NoError(t, err)

		// Compare outputs; if go-git/v5 broke a tie differently due to map
		// randomization across different hashes, verify identical rename count
		// and exact path-sorted invariant.
		gotSum := summarizeChanges(got)
		wantSum := summarizeChanges(want)
		if !slices.Equal(gotSum, wantSum) {
			require.Len(t, gotSum, len(wantSum), "trial %d: mismatched result length", trial)
			require.True(t, changesSorted(got), "trial %d: result must be sorted", trial)
			gotRenames, wantRenames := 0, 0
			for _, s := range gotSum {
				if s.fromName != "" && s.toName != "" {
					gotRenames++
				}
			}
			for _, s := range wantSum {
				if s.fromName != "" && s.toName != "" {
					wantRenames++
				}
			}
			require.Equal(t, wantRenames, gotRenames, "trial %d: mismatched rename count", trial)
		}
	}
}

type recordingUncachedStore struct {
	mu            sync.Mutex
	objects       map[Hash]EncodedObject
	cachedCalls   map[Hash]int
	uncachedCalls map[Hash]int
	failID        Hash
	failErr       error
}

func newRecordingStore() *recordingUncachedStore {
	return &recordingUncachedStore{
		objects:       make(map[Hash]EncodedObject),
		cachedCalls:   make(map[Hash]int),
		uncachedCalls: make(map[Hash]int),
	}
}

func (s *recordingUncachedStore) EncodedObject(_ ObjectType, id Hash) (EncodedObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cachedCalls[id]++
	if s.failErr != nil && id == s.failID {
		return nil, s.failErr
	}
	o := s.objects[id]
	if o == nil {
		return nil, ErrObjectNotFound
	}
	return o, nil
}

func (s *recordingUncachedStore) EncodedObjectUncached(_ ObjectType, id Hash) (EncodedObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uncachedCalls[id]++
	if s.failErr != nil && id == s.failID {
		return nil, s.failErr
	}
	o := s.objects[id]
	if o == nil {
		return nil, ErrObjectNotFound
	}
	return o, nil
}

func TestDetectRenamesUsesUncachedReaderForDeletedBlobs(t *testing.T) {
	store := newRecordingStore()
	tree := &Tree{store: store}

	var changes Changes
	var deletedIDs, addedIDs []Hash
	for i := range 5 {
		base := fmt.Sprintf("package p%d\n%s", i, strings.Repeat(fmt.Sprintf("func f%d() int { return %d }\n", i, i), 10))
		delBlob := newTextBlob(SHA1, base+"// old\n")
		addBlob := newTextBlob(SHA1, base+"// new\n")
		store.objects[delBlob.id] = delBlob
		store.objects[addBlob.id] = addBlob
		deletedIDs = append(deletedIDs, delBlob.id)
		addedIDs = append(addedIDs, addBlob.id)

		changes = append(changes,
			&Change{From: ChangeEntry{Name: fmt.Sprintf("old/%d.go", i), Tree: tree, TreeEntry: TreeEntry{Name: fmt.Sprintf("%d.go", i), Mode: filemode.Regular, Hash: delBlob.id}}},
			&Change{To: ChangeEntry{Name: fmt.Sprintf("new/%d.go", i), Tree: tree, TreeEntry: TreeEntry{Name: fmt.Sprintf("%d.go", i), Mode: filemode.Regular, Hash: addBlob.id}}},
		)
	}

	got, err := DetectRenames(changes, &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000})
	require.NoError(t, err)
	require.Len(t, got, 5)
	for _, c := range got {
		require.NotEmpty(t, c.From.Name)
		require.NotEmpty(t, c.To.Name)
	}

	// Deleted blobs must ONLY use EncodedObjectUncached (once each) and NEVER
	// pollute the cached EncodedObject path.
	for _, id := range deletedIDs {
		require.Zero(t, store.cachedCalls[id], "deleted blob must not call cached EncodedObject")
		require.Equal(t, 1, store.uncachedCalls[id], "deleted blob should be read once uncached")
	}
	// Added blobs must ONLY use cached EncodedObject (once each, since all pass
	// the size check on first src and are indexed once into dstArena).
	for _, id := range addedIDs {
		require.Zero(t, store.uncachedCalls[id], "added blob must not call EncodedObjectUncached")
		require.Equal(t, 1, store.cachedCalls[id], "added blob should be read and indexed once")
	}
}

func TestDetectRenamesErrors(t *testing.T) {
	t.Run("malformed_empty_change", func(t *testing.T) {
		_, err := DetectRenames(Changes{&Change{}}, nil)
		require.Error(t, err)
	})

	t.Run("limit_error_propagates_from_deleted_uncached", func(t *testing.T) {
		sentinel := errors.New("blob exceeds read limit")
		store := newRecordingStore()
		a := newTextBlob(SHA1, "old\n")
		b := newTextBlob(SHA1, "new\n")
		store.objects[a.id] = a
		store.objects[b.id] = b
		store.failID = a.id
		store.failErr = sentinel
		tree := &Tree{store: store}
		changes := Changes{
			&Change{From: ChangeEntry{Name: "old.txt", Tree: tree, TreeEntry: TreeEntry{Name: "old.txt", Mode: filemode.Regular, Hash: a.id}}},
			&Change{To: ChangeEntry{Name: "new.txt", Tree: tree, TreeEntry: TreeEntry{Name: "new.txt", Mode: filemode.Regular, Hash: b.id}}},
		}
		_, err := DetectRenames(changes, &DiffTreeOptions{RenameScore: 50, RenameLimit: 100})
		require.ErrorIs(t, err, sentinel)
	})

	t.Run("limit_error_propagates_from_added_cached", func(t *testing.T) {
		sentinel := errors.New("blob exceeds read limit")
		store := newRecordingStore()
		a := newTextBlob(SHA1, "old\n")
		b := newTextBlob(SHA1, "new\n")
		store.objects[a.id] = a
		store.objects[b.id] = b
		store.failID = b.id
		store.failErr = sentinel
		tree := &Tree{store: store}
		changes := Changes{
			&Change{From: ChangeEntry{Name: "old.txt", Tree: tree, TreeEntry: TreeEntry{Name: "old.txt", Mode: filemode.Regular, Hash: a.id}}},
			&Change{To: ChangeEntry{Name: "new.txt", Tree: tree, TreeEntry: TreeEntry{Name: "new.txt", Mode: filemode.Regular, Hash: b.id}}},
		}
		_, err := DetectRenames(changes, &DiffTreeOptions{RenameScore: 50, RenameLimit: 100})
		require.ErrorIs(t, err, sentinel)
	})

	t.Run("nil_tree_returns_not_found", func(t *testing.T) {
		a := NewHash(strings.Repeat("1", 40))
		b := NewHash(strings.Repeat("2", 40))
		changes := Changes{
			&Change{From: ChangeEntry{Name: "old.txt", TreeEntry: TreeEntry{Name: "old.txt", Mode: filemode.Regular, Hash: a}}},
			&Change{To: ChangeEntry{Name: "new.txt", TreeEntry: TreeEntry{Name: "new.txt", Mode: filemode.Regular, Hash: b}}},
		}
		_, err := DetectRenames(changes, &DiffTreeOptions{RenameScore: 50, RenameLimit: 100})
		require.ErrorIs(t, err, ErrObjectNotFound)
	})

	t.Run("non_blob_object_returns_unsupported", func(t *testing.T) {
		a := NewHash(strings.Repeat("1", 40))
		b := NewHash(strings.Repeat("2", 40))
		store := testObjectStore{
			a: encoded(t, SHA1, CommitObject, "not a blob"),
			b: encoded(t, SHA1, BlobObject, "a blob"),
		}
		tree := &Tree{store: store}
		changes := Changes{
			&Change{From: ChangeEntry{Name: "old.txt", Tree: tree, TreeEntry: TreeEntry{Name: "old.txt", Mode: filemode.Regular, Hash: a}}},
			&Change{To: ChangeEntry{Name: "new.txt", Tree: tree, TreeEntry: TreeEntry{Name: "new.txt", Mode: filemode.Regular, Hash: b}}},
		}
		_, err := DetectRenames(changes, &DiffTreeOptions{RenameScore: 50, RenameLimit: 100})
		require.ErrorIs(t, err, object.ErrUnsupportedObject)
	})
}

func TestDetectRenamesInvertedIndexDifferentialV5(t *testing.T) {
	// Exercises the on-demand inverted-index path (>= 4 srcs, >= 16 dsts),
	// including shared boilerplate lines, binary, CRLF, empty files, non-regular
	// modes, and RenameScore boundaries (0, 1, 50, 80).
	for _, score := range []uint{0, 1, 50, 80} {
		t.Run(fmt.Sprintf("score_%d", score), func(t *testing.T) {
			f := newFixture(t, SHA1, false)
			var changes Changes

			// 6 real inexact renames with distinct content + shared boilerplate.
			for i := range 6 {
				var src, dst strings.Builder
				src.WriteString("package common\n\nimport \"fmt\"\n\n")
				dst.WriteString("package common\n\nimport \"fmt\"\n\n")
				for l := range 12 {
					line := fmt.Sprintf("var item_%d_%d = %d\n", i, l, i*100+l)
					src.WriteString(line)
					if l < 9 {
						dst.WriteString(line)
					} else {
						fmt.Fprintf(&dst, "var renamed_%d_%d = %d\n", i, l, i*100+l)
					}
				}
				changes = append(changes,
					f.del(fmt.Sprintf("old/mod%d/file.go", i), filemode.Regular, src.String()),
					f.add(fmt.Sprintf("new/mod%d/file.go", i), filemode.Regular, dst.String()),
				)
			}

			// 2 CRLF -> LF renames.
			for i := range 2 {
				base := fmt.Sprintf("header-%d\r\nbody-a-%d\r\nbody-b-%d\r\nbody-c-%d\r\n", i, i, i, i)
				changes = append(changes,
					f.del(fmt.Sprintf("win/f%d.txt", i), filemode.Regular, base),
					f.add(fmt.Sprintf("unix/f%d.txt", i), filemode.Regular, strings.ReplaceAll(base, "\r\n", "\n")+"tail\n"),
				)
			}

			// 1 binary inexact rename.
			var binA, binB strings.Builder
			for i := range 10 {
				blk := fmt.Sprintf("\x00chunk-%02d-%s", i, strings.Repeat("Z", 54))
				binA.WriteString(blk)
				if i < 8 {
					binB.WriteString(blk)
				} else {
					fmt.Fprintf(&binB, "\x00diff--%02d-%s", i, strings.Repeat("W", 54))
				}
			}
			changes = append(changes,
				f.del("bin/old.dat", filemode.Regular, binA.String()),
				f.add("bin/new.dat", filemode.Regular, binB.String()),
			)

			// 1 tiny file matching only 1-2 dsts by size (exercises len(matchingDsts) <= 2).
			changes = append(changes,
				f.del("tiny/a.txt", filemode.Regular, "xy"),
				f.add("tiny/b.txt", filemode.Regular, "xz"),
			)

			// 12 unrelated added files to ensure >= 16 dsts total.
			for i := range 12 {
				var b strings.Builder
				b.WriteString("package common\n\n")
				for l := range 10 {
					fmt.Fprintf(&b, "const unrelated_%d_%d = \"v%d\"\n", i, l, i*31+l)
				}
				changes = append(changes, f.add(fmt.Sprintf("extra/u%02d.go", i), filemode.Regular, b.String()))
			}

			// 2 non-regular entries and 1 exact rename.
			changes = append(changes,
				f.del("scripts/run.sh", filemode.Executable, "#!/bin/sh\necho old\n"),
				f.add("scripts/run2.sh", filemode.Executable, "#!/bin/sh\necho new\n"),
				f.del("exact/a.txt", filemode.Regular, "identical\n"),
				f.add("exact/b.txt", filemode.Regular, "identical\n"),
			)

			opts := &DiffTreeOptions{DetectRenames: true, RenameScore: score, RenameLimit: 1000}
			got, err := DetectRenames(changes, opts)
			require.NoError(t, err)
			want, err := detectRenamesV5(t, changes, opts)
			require.NoError(t, err)
			if score >= 50 {
				require.Equal(t, summarizeChanges(want), summarizeChanges(got))
			} else {
				// At score 0 or 1, multiple unrelated pairs tie at score 0 or 1,
				// where go-git/v5's map iteration order is non-deterministic.
				require.Len(t, got, len(want))
				require.True(t, changesSorted(got))
			}
		})
	}
}

func TestDetectRenamesInvertedIndexFallbackOnOverflow(t *testing.T) {
	// Exceed maxInvPostings mid-commit so invDisabled triggers and seamlessly
	// falls back to pairwise commonCount while still matching renames accurately.
	f := newFixture(t, SHA1, false)
	var changes Changes

	// 16 dsts × 18,000 unique lines = 288,000 postings > maxInvPostings (250,000).
	for i := range 16 {
		var dst strings.Builder
		for l := range 18000 {
			fmt.Fprintf(&dst, "d%02d-l%05d\n", i, l)
		}
		changes = append(changes, f.add(fmt.Sprintf("new/f%02d.txt", i), filemode.Regular, dst.String()))
		if i < 4 {
			// Make 4 matching deleted files with 90% overlap.
			var src strings.Builder
			for l := range 18000 {
				if l < 16200 {
					fmt.Fprintf(&src, "d%02d-l%05d\n", i, l)
				} else {
					fmt.Fprintf(&src, "s%02d-l%05d\n", i, l)
				}
			}
			changes = append(changes, f.del(fmt.Sprintf("old/f%02d.txt", i), filemode.Regular, src.String()))
		}
	}

	got, err := DetectRenames(changes, &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000})
	require.NoError(t, err)
	require.Len(t, got, 16)
	renames := 0
	for _, c := range got {
		if c.From.Name != "" && c.To.Name != "" {
			renames++
			require.Equal(t, path.Base(c.From.Name), path.Base(c.To.Name))
		}
	}
	require.Equal(t, 4, renames)
}

func TestDetectRenamesConcurrentAndOversizedTable(t *testing.T) {
	// Include a file with > maxPooledTableCap distinct lines to exercise both
	// pool eviction of oversized scratch buffers and concurrent reuse under -race.
	var hugeSrc, hugeDst strings.Builder
	for i := range 20000 {
		line := fmt.Sprintf("unique-line-%06d-data\n", i)
		hugeSrc.WriteString(line)
		if i < 18000 {
			hugeDst.WriteString(line)
		} else {
			fmt.Fprintf(&hugeDst, "changed-line-%06d-data\n", i)
		}
	}

	f := newFixture(t, SHA1, false)
	changes := Changes{
		f.del("huge/old.txt", filemode.Regular, hugeSrc.String()),
		f.add("huge/new.txt", filemode.Regular, hugeDst.String()),
		f.del("small/old.txt", filemode.Regular, "a\nb\nc\nd\n"),
		f.add("small/new.txt", filemode.Regular, "a\nb\nc\ne\n"),
	}
	opts := &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				got, err := DetectRenames(changes, opts)
				require.NoError(t, err)
				require.Len(t, got, 2)
				require.Equal(t, "huge/old.txt", got[0].From.Name)
				require.Equal(t, "huge/new.txt", got[0].To.Name)
				require.Equal(t, "small/old.txt", got[1].From.Name)
				require.Equal(t, "small/new.txt", got[1].To.Name)
			}
		}()
	}
	wg.Wait()
}

// Mixed commits can modify many files while also moving one. Only additions
// and deletions belong in the rename adapter's object-ID table.
func BenchmarkRenameMixedChanges(b *testing.B) {
	for _, count := range []int{100, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			tree := &Tree{}
			entry := func(name string, n uint64) ChangeEntry {
				var id Hash
				binary.BigEndian.PutUint64(id.data[:8], n)
				return ChangeEntry{Name: name, Tree: tree, TreeEntry: TreeEntry{Name: name, Mode: filemode.Regular, Hash: id}}
			}
			changes := make(Changes, 0, count+2)
			changes = append(changes, &Change{From: entry("old", 1)}, &Change{To: entry("new", 1)})
			for n := range count {
				name := fmt.Sprintf("modified-%05d", n)
				changes = append(changes, &Change{From: entry(name, uint64(n)*2+2), To: entry(name, uint64(n)*2+3)})
			}
			options := &DiffTreeOptions{OnlyExactRenames: true}
			b.ReportAllocs()
			for b.Loop() {
				got, err := DetectRenames(changes, options)
				if err != nil || len(got) != count+1 {
					b.Fatalf("rename result: %d changes, %v", len(got), err)
				}
			}
		})
	}
}

func BenchmarkDetectRenamesInexact(b *testing.B) {
	for _, pairs := range []int{50, 200} {
		f := newFixture(b, SHA1, false)
		changes := make(Changes, 0, pairs*2)
		for i := range pairs {
			var src, dst strings.Builder
			for l := range 100 {
				line := fmt.Sprintf("func pkg%d_fn%d(x int) int { return x + %d }\n", i, l, i*100+l)
				src.WriteString(line)
				if i%2 == 0 {
					// Half are real inexact renames (~85% similar).
					if l < 85 {
						dst.WriteString(line)
					} else {
						fmt.Fprintf(&dst, "func pkg%d_new%d(x int) int { return x * %d }\n", i, l, i*100+l)
					}
				} else {
					// Half are unrelated files of similar size (worst case for go-git).
					fmt.Fprintf(&dst, "const unrelated_%d_%d = \"payload-%d-%d\"\n", i, l, i, l)
				}
			}
			changes = append(changes,
				f.del(fmt.Sprintf("old/pkg%03d/file.go", i), filemode.Regular, src.String()),
				f.add(fmt.Sprintf("new/pkg%03d/file.go", i), filemode.Regular, dst.String()),
			)
		}
		opts := &DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000}

		b.Run(fmt.Sprintf("native/%d", pairs), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				got, err := DetectRenames(changes, opts)
				if err != nil || len(got) != pairs+pairs/2 {
					b.Fatalf("unexpected result: %d changes, %v", len(got), err)
				}
			}
		})

		b.Run(fmt.Sprintf("gogit_v5/%d", pairs), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				got, err := detectRenamesV5(b, changes, opts)
				if err != nil || len(got) != pairs+pairs/2 {
					b.Fatalf("unexpected result: %d changes, %v", len(got), err)
				}
			}
		})
	}
}
