//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/stretchr/testify/require"
)

func requireReftableGit(t *testing.T) {
	t.Helper()
	if !probeReftableGit() {
		t.Skip("git binary lacks --ref-format=reftable support")
	}
}

func gitReftable(t *testing.T, repo string, extraEnv []string, args ...string) string {
	t.Helper()
	binaryPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git fixture generator unavailable")
	}
	cmd := exec.Command(binaryPath, append([]string{"-C", repo}, args...)...)
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Reftable Author",
		"GIT_AUTHOR_EMAIL=author@example.test",
		"GIT_COMMITTER_NAME=Reftable Committer",
		"GIT_COMMITTER_EMAIL=committer@example.test",
	)
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func gitReftableInput(t *testing.T, repo, stdin string, extraEnv []string, args ...string) string {
	t.Helper()
	binaryPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git fixture generator unavailable")
	}
	cmd := exec.Command(binaryPath, append([]string{"-C", repo}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Reftable Author",
		"GIT_AUTHOR_EMAIL=author@example.test",
		"GIT_COMMITTER_NAME=Reftable Committer",
		"GIT_COMMITTER_EMAIL=committer@example.test",
	)
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func initReftableRepo(t *testing.T, format gitobj.ObjectFormat) string {
	t.Helper()
	requireReftableGit(t)
	repo := t.TempDir()
	args := []string{"init", "-q", "-b", "main", "--ref-format=reftable"}
	if format == gitobj.SHA256 {
		args = append(args, "--object-format=sha256")
	}
	gitReftable(t, repo, nil, args...)
	return repo
}

func commitReftableFile(t *testing.T, repo, name, content, msg string, env []string) string {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(content), 0600))
	gitReftable(t, repo, env, "add", name)
	gitReftable(t, repo, env, "commit", "-qm", msg)
	return gitReftable(t, repo, nil, "rev-parse", "HEAD")
}

// openStackModes opens the same reftable stack in both inline-memory mode and
// file-backed ReadAt mode so every test exercises both code paths.
func openStackModes(t *testing.T, gitDir string, format gitobj.ObjectFormat, fn func(t *testing.T, st *reftableStack)) {
	t.Helper()
	for _, tc := range []struct {
		name      string
		inlineMax int64
	}{
		{name: "inline", inlineMax: reftableInlineMaxBytes},
		{name: "file-backed", inlineMax: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			var st *reftableStack
			var err error
			if tc.inlineMax == reftableInlineMaxBytes {
				st, err = openReftableStack(t.Context(), gitDir, format)
			} else {
				base, openErr := os.OpenRoot(gitDir)
				require.NoError(t, openErr)
				defer base.Close()
				st, err = openReftableStackWith(t.Context(), base, "reftable", format, 0, reftableMaxOpenFiles, nil)
			}
			require.NoError(t, err)
			defer st.Close()
			fn(t, st)
		})
	}
}

// --- Synthetic reftable encoder helpers for edge cases, adversarial inputs & fuzz seeds ---

func encodeReftableVarint(v uint64) []byte {
	var buf [10]byte
	i := len(buf) - 1
	buf[i] = byte(v & 0x7f)
	for v >>= 7; v != 0; v >>= 7 {
		v--
		i--
		buf[i] = 0x80 | byte(v&0x7f)
	}
	return append([]byte(nil), buf[i:]...)
}

func appendUint24(dst []byte, v uint32) []byte {
	return append(dst, byte(v>>16), byte(v>>8), byte(v))
}

func buildReftableHeader(version uint8, blockSize uint32, minUI, maxUI uint64, hashID string) []byte {
	var hdr []byte
	hdr = append(hdr, reftableMagic...)
	hdr = append(hdr, version)
	hdr = appendUint24(hdr, blockSize)
	hdr = binary.BigEndian.AppendUint64(hdr, minUI)
	hdr = binary.BigEndian.AppendUint64(hdr, maxUI)
	if version == 2 {
		hdr = append(hdr, hashID...)
	}
	return hdr
}

func buildReftableFooter(hdr []byte, refIdxPos, objPosAndLen, objIdxPos, logPos, logIdxPos uint64) []byte {
	ftr := append([]byte(nil), hdr...)
	ftr = binary.BigEndian.AppendUint64(ftr, refIdxPos)
	ftr = binary.BigEndian.AppendUint64(ftr, objPosAndLen)
	ftr = binary.BigEndian.AppendUint64(ftr, objIdxPos)
	ftr = binary.BigEndian.AppendUint64(ftr, logPos)
	ftr = binary.BigEndian.AppendUint64(ftr, logIdxPos)
	crc := crc32.ChecksumIEEE(ftr)
	ftr = binary.BigEndian.AppendUint32(ftr, crc)
	return ftr
}

type synthRecord struct {
	key     []byte
	valType uint64
	payload []byte
}

func encodeUncompressedBlockBody(recs []synthRecord, baseRelOff uint32, restartInterval int) []byte {
	if restartInterval <= 0 {
		restartInterval = 16
	}
	var body []byte
	var restarts []uint32
	var prev []byte
	for i, rec := range recs {
		prefix := 0
		if i%restartInterval == 0 {
			restarts = append(restarts, baseRelOff+uint32(len(body)))
		} else {
			for prefix < len(prev) && prefix < len(rec.key) && prev[prefix] == rec.key[prefix] {
				prefix++
			}
		}
		suffix := rec.key[prefix:]
		body = append(body, encodeReftableVarint(uint64(prefix))...)
		body = append(body, encodeReftableVarint((uint64(len(suffix))<<3)|rec.valType)...)
		body = append(body, suffix...)
		body = append(body, rec.payload...)
		prev = rec.key
	}
	for _, r := range restarts {
		body = appendUint24(body, r)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(restarts)))
	return body
}

func encodeRefBlock(isBlock0 bool, hdrLen int, recs []synthRecord, restartInterval int) []byte {
	rel := uint32(4)
	if isBlock0 {
		rel = uint32(hdrLen + 4)
	}
	body := encodeUncompressedBlockBody(recs, rel, restartInterval)
	var out []byte
	out = append(out, reftableBlockRef)
	out = appendUint24(out, rel+uint32(len(body)))
	out = append(out, body...)
	return out
}

func encodeIndexBlock(isBlock0 bool, hdrLen int, recs []synthRecord, restartInterval int) []byte {
	rel := uint32(4)
	if isBlock0 {
		rel = uint32(hdrLen + 4)
	}
	body := encodeUncompressedBlockBody(recs, rel, restartInterval)
	var out []byte
	out = append(out, reftableBlockIndex)
	out = appendUint24(out, rel+uint32(len(body)))
	out = append(out, body...)
	return out
}

func encodeLogBlock(isBlock0 bool, hdrLen int, recs []synthRecord, restartInterval int) []byte {
	rel := uint32(4)
	if isBlock0 {
		rel = uint32(hdrLen + 4)
	}
	body := encodeUncompressedBlockBody(recs, rel, restartInterval)
	var comp bytes.Buffer
	zw := zlib.NewWriter(&comp)
	_, _ = zw.Write(body)
	_ = zw.Close()
	var out []byte
	out = append(out, reftableBlockLog)
	out = appendUint24(out, rel+uint32(len(body)))
	out = append(out, comp.Bytes()...)
	return out
}

func encodeLogKey(ref string, ui uint64) []byte {
	k := make([]byte, len(ref)+1+8)
	copy(k, ref)
	k[len(ref)] = 0
	binary.BigEndian.PutUint64(k[len(ref)+1:], ^ui)
	return k
}

func encodeLogPayload(oldID, newID []byte, name, email string, secs uint64, tz int16, msg string) []byte {
	var p []byte
	p = append(p, oldID...)
	p = append(p, newID...)
	p = append(p, encodeReftableVarint(uint64(len(name)))...)
	p = append(p, name...)
	p = append(p, encodeReftableVarint(uint64(len(email)))...)
	p = append(p, email...)
	p = append(p, encodeReftableVarint(secs)...)
	p = binary.BigEndian.AppendUint16(p, uint16(tz))
	p = append(p, encodeReftableVarint(uint64(len(msg)))...)
	p = append(p, msg...)
	return p
}

func encodeHashPayload(uiDelta uint64, hash []byte) []byte {
	var p []byte
	p = append(p, encodeReftableVarint(uiDelta)...)
	p = append(p, hash...)
	return p
}

func encodeSymrefPayload(uiDelta uint64, target string) []byte {
	var p []byte
	p = append(p, encodeReftableVarint(uiDelta)...)
	p = append(p, encodeReftableVarint(uint64(len(target)))...)
	p = append(p, target...)
	return p
}

func writeSyntheticStack(t *testing.T, tableBytes map[string][]byte, order []string) string {
	t.Helper()
	root := t.TempDir()
	rtDir := filepath.Join(root, "reftable")
	require.NoError(t, os.MkdirAll(rtDir, 0700))
	for name, raw := range tableBytes {
		require.NoError(t, os.WriteFile(filepath.Join(rtDir, name), raw, 0600))
	}
	var list strings.Builder
	for _, name := range order {
		list.WriteString(name)
		list.WriteByte('\n')
	}
	require.NoError(t, os.WriteFile(filepath.Join(rtDir, "tables.list"), []byte(list.String()), 0600))
	return root
}

// --- Tests ---

func TestReftableVarint(t *testing.T) {
	for _, v := range []uint64{
		0, 1, 127, 128, 129, 16511, 16512, 1 << 20, 1 << 32, 1 << 56,
		math.MaxUint64 - 1, math.MaxUint64,
	} {
		enc := encodeReftableVarint(v)
		got, n, err := decodeReftableVarint(enc)
		require.NoError(t, err, "value=%d", v)
		require.Equal(t, v, got)
		require.Equal(t, len(enc), n)
	}
	// Exact MaxUint64 wire encoding verified against Git.
	maxWire := []byte{0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7f}
	got, n, err := decodeReftableVarint(maxWire)
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), got)
	require.Equal(t, 10, n)

	for _, bad := range []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "empty", raw: nil, want: "truncated"},
		{name: "truncated-1", raw: []byte{0x80}, want: "truncated"},
		{name: "truncated-3", raw: []byte{0x81, 0x82, 0x83}, want: "truncated"},
		{name: "overflow-max+1", raw: []byte{0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x80, 0x00}, want: "overflow"},
		{name: "overflow-10byte", raw: []byte{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, want: "overflow"},
		{name: "overflow-11byte", raw: bytes.Repeat([]byte{0x80}, 11), want: "overflow"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			_, _, err := decodeReftableVarint(bad.raw)
			require.ErrorContains(t, err, bad.want)
		})
	}
}

func TestReftableUnbornAndEmpty(t *testing.T) {
	// Nil-safe and idempotent Close.
	var nilStack *reftableStack
	nilStack.Close()

	// Real unborn repositories (SHA-1 v1 and SHA-256 v2).
	for _, format := range []gitobj.ObjectFormat{gitobj.SHA1, gitobj.SHA256} {
		t.Run("unborn-"+string(format), func(t *testing.T) {
			repo := initReftableRepo(t, format)
			gitDir := filepath.Join(repo, ".git")
			openStackModes(t, gitDir, format, func(t *testing.T, st *reftableStack) {
				head, err := st.Lookup(t.Context(), gitobj.HEAD)
				require.NoError(t, err)
				require.Equal(t, gitobj.SymbolicReference, head.Type())
				require.Equal(t, gitobj.ReferenceName("refs/heads/main"), head.Target())

				_, err = st.Lookup(t.Context(), "refs/heads/main")
				require.ErrorIs(t, err, gitobj.ErrReferenceNotFound)

				refs, err := st.IterRefs(t.Context())
				require.NoError(t, err)
				require.Len(t, refs, 1)
				require.Equal(t, gitobj.HEAD, refs[0].Name())

				var logCount int
				require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
					logCount++
					return nil
				}))
				require.Zero(t, logCount)

				// Idempotent Close.
				st.Close()
				st.Close()
			})
		})
	}

	t.Run("empty-tables-list", func(t *testing.T) {
		root := writeSyntheticStack(t, nil, nil)
		st, err := openReftableStack(t.Context(), root, gitobj.SHA1)
		require.NoError(t, err)
		defer st.Close()
		_, err = st.Lookup(t.Context(), gitobj.HEAD)
		require.ErrorIs(t, err, gitobj.ErrReferenceNotFound)
		refs, err := st.IterRefs(t.Context())
		require.NoError(t, err)
		require.Empty(t, refs)
		require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			t.Fatal("unexpected log entry in empty stack")
			return nil
		}))
	})

	t.Run("empty-0-block-tables", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			ver    uint8
			hashID string
			format gitobj.ObjectFormat
		}{
			{name: "v1-sha1", ver: 1, hashID: "", format: gitobj.SHA1},
			{name: "v2-sha1", ver: 2, hashID: reftableHashIDSHA1, format: gitobj.SHA1},
			{name: "v2-sha256", ver: 2, hashID: reftableHashIDSHA256, format: gitobj.SHA256},
		} {
			t.Run(tc.name, func(t *testing.T) {
				hdr := buildReftableHeader(tc.ver, 4096, 1, 1, tc.hashID)
				raw := append(append([]byte(nil), hdr...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
				root := writeSyntheticStack(t, map[string][]byte{"empty.ref": raw}, []string{"empty.ref"})
				st, err := openReftableStack(t.Context(), root, tc.format)
				require.NoError(t, err)
				defer st.Close()
				_, err = st.Lookup(t.Context(), gitobj.HEAD)
				require.ErrorIs(t, err, gitobj.ErrReferenceNotFound)
				refs, err := st.IterRefs(t.Context())
				require.NoError(t, err)
				require.Empty(t, refs)
				require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
					t.Fatal("unexpected log entry")
					return nil
				}))
			})
		}
	})

	t.Run("missing-reftable-dir-or-tables-list", func(t *testing.T) {
		empty := t.TempDir()
		_, err := openReftableStack(t.Context(), empty, gitobj.SHA1)
		require.ErrorIs(t, err, os.ErrNotExist)

		require.NoError(t, os.Mkdir(filepath.Join(empty, "reftable"), 0700))
		_, err = openReftableStack(t.Context(), empty, gitobj.SHA1)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestReftableFormatsAndValueTypes(t *testing.T) {
	for _, format := range []gitobj.ObjectFormat{gitobj.SHA1, gitobj.SHA256} {
		t.Run(string(format), func(t *testing.T) {
			repo := initReftableRepo(t, format)
			// Disable auto-compaction so we get genuine uncompacted multi-table stacks.
			gitReftable(t, repo, nil, "config", "reftable.geometricFactor", "0")

			c1 := commitReftableFile(t, repo, "a.txt", "first\n", "commit one", nil)
			c2 := commitReftableFile(t, repo, "a.txt", "second\n", "commit two", nil)
			blobID := gitReftable(t, repo, nil, "rev-parse", "HEAD:a.txt")

			// Direct refs (0x1), lightweight tag (0x1), dash ref (0x1), notes (0x1).
			gitReftable(t, repo, nil, "branch", "keep", c1)
			gitReftable(t, repo, nil, "branch", "to-delete", c1)
			gitReftable(t, repo, nil, "branch", "to-update", c1)
			gitReftable(t, repo, nil, "tag", "light-v1", c1)
			gitReftable(t, repo, nil, "update-ref", "refs/heads/-r", c2)
			gitReftable(t, repo, nil, "notes", "add", "-m", "note text", c2)

			// Annotated / peeled tags (0x2): commit tag, nested tag->tag->commit, blob tag.
			gitReftable(t, repo, nil, "tag", "-a", "ann-commit", "-m", "annotated commit tag", c2)
			annCommitOID := gitReftable(t, repo, nil, "rev-parse", "refs/tags/ann-commit")
			require.NotEqual(t, c2, annCommitOID)

			gitReftable(t, repo, nil, "tag", "-a", "ann-nested", "-m", "nested tag", annCommitOID)
			annNestedOID := gitReftable(t, repo, nil, "rev-parse", "refs/tags/ann-nested")
			require.NotEqual(t, annCommitOID, annNestedOID)

			gitReftable(t, repo, nil, "tag", "-a", "ann-blob", "-m", "blob tag", blobID)
			annBlobOID := gitReftable(t, repo, nil, "rev-parse", "refs/tags/ann-blob")
			require.NotEqual(t, blobID, annBlobOID)

			// Custom symbolic ref (0x3).
			gitReftable(t, repo, nil, "symbolic-ref", "refs/heads/alias", "refs/heads/main")

			// Update & delete in newer tables (creating 0x0 tombstones shadowing older tables).
			gitReftable(t, repo, nil, "update-ref", "refs/heads/to-update", c2)
			gitReftable(t, repo, nil, "update-ref", "-d", "refs/heads/to-delete")

			gitDir := filepath.Join(repo, ".git")
			openStackModes(t, gitDir, format, func(t *testing.T, st *reftableStack) {
				require.GreaterOrEqual(t, len(st.tables), 2, "expected uncompacted multi-table stack")

				// Verify expected version per format.
				wantVer := uint8(1)
				if format == gitobj.SHA256 {
					wantVer = 2
				}
				for _, tbl := range st.tables {
					require.Equal(t, wantVer, tbl.version)
				}

				// Symbolic refs (0x3).
				for name, wantTarget := range map[gitobj.ReferenceName]gitobj.ReferenceName{
					gitobj.HEAD:        "refs/heads/main",
					"refs/heads/alias": "refs/heads/main",
				} {
					r, err := st.Lookup(t.Context(), name)
					require.NoError(t, err, name)
					require.Equal(t, gitobj.SymbolicReference, r.Type())
					require.Equal(t, wantTarget, r.Target())
				}

				// Direct hash refs (0x1) + annotated tags (0x2 returning tag OID, NOT peeled OID).
				wantHashes := map[gitobj.ReferenceName]string{
					"refs/heads/main":      c2,
					"refs/heads/keep":      c1,
					"refs/heads/to-update": c2,
					"refs/heads/-r":        c2,
					"refs/tags/light-v1":   c1,
					"refs/tags/ann-commit": annCommitOID,
					"refs/tags/ann-nested": annNestedOID,
					"refs/tags/ann-blob":   annBlobOID,
				}
				for name, wantOID := range wantHashes {
					r, err := st.Lookup(t.Context(), name)
					require.NoError(t, err, name)
					require.Equal(t, gitobj.HashReference, r.Type())
					require.Equal(t, wantOID, r.Hash().String(), "ref %s must return exact OID (tag OID for 0x2)", name)
				}

				// Deletion tombstone (0x0) shadows older table.
				_, err := st.Lookup(t.Context(), "refs/heads/to-delete")
				require.ErrorIs(t, err, gitobj.ErrReferenceNotFound)

				// Unsafe ref names return ErrReferenceNotFound.
				for _, unsafe := range []gitobj.ReferenceName{"config", "../HEAD", "refs/heads/../main", "refs/heads\\main"} {
					_, err := st.Lookup(t.Context(), unsafe)
					require.ErrorIs(t, err, gitobj.ErrReferenceNotFound, unsafe)
				}

				// IterRefs merges newest-over-oldest, honors tombstones, and returns sorted live refs.
				refs, err := st.IterRefs(t.Context())
				require.NoError(t, err)
				byName := make(map[gitobj.ReferenceName]*gitobj.Reference, len(refs))
				for i, r := range refs {
					if i > 0 {
						require.Less(t, refs[i-1].Name().String(), r.Name().String(), "IterRefs must be sorted")
					}
					byName[r.Name()] = r
				}
				require.NotContains(t, byName, gitobj.ReferenceName("refs/heads/to-delete"))
				require.Contains(t, byName, gitobj.ReferenceName("refs/notes/commits"))
				for name, wantOID := range wantHashes {
					require.Contains(t, byName, name)
					require.Equal(t, wantOID, byName[name].Hash().String())
				}

				// Concurrent Lookup under -race.
				var wg sync.WaitGroup
				for range 8 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for name, wantOID := range wantHashes {
							r, lookupErr := st.Lookup(t.Context(), name)
							require.NoError(t, lookupErr)
							require.Equal(t, wantOID, r.Hash().String())
						}
						_, missErr := st.Lookup(t.Context(), "refs/heads/to-delete")
						require.ErrorIs(t, missErr, gitobj.ErrReferenceNotFound)
					}()
				}
				wg.Wait()
			})
		})
	}

	t.Run("v2-sha1-table", func(t *testing.T) {
		id := bytes.Repeat([]byte{0xab}, 20)
		hdr := buildReftableHeader(2, 4096, 1, 1, reftableHashIDSHA1)
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/main")},
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, id)},
		}, 16)
		raw := append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		root := writeSyntheticStack(t, map[string][]byte{"v2sha1.ref": raw}, []string{"v2sha1.ref"})
		st, err := openReftableStack(t.Context(), root, gitobj.SHA1)
		require.NoError(t, err)
		defer st.Close()
		r, err := st.Lookup(t.Context(), "refs/heads/main")
		require.NoError(t, err)
		require.Equal(t, strings.Repeat("ab", 20), r.Hash().String())
	})
}

func TestReftableRefIndexLevels(t *testing.T) {
	// Real Git repos triggering:
	// 1. Multi-block unindexed (2-3 'r' blocks, ref_index_position == 0)
	// 2. 1-level single root 'i' block
	// 3. Multi-sibling top-level 'i' blocks (2-3 sibling 'i' blocks!)
	// 4. 2-level 'i' -> 'i' -> 'r' index
	// Using reftable.blockSize=1024 keeps ref counts modest and tests fast (<0.5s).
	cases := []struct {
		name           string
		blockSize      int
		refCount       int
		expectIndexed  bool
		expectSiblings bool
		expectTwoLevel bool
	}{
		{name: "unindexed-multi-block", blockSize: 1024, refCount: 45, expectIndexed: false},
		{name: "1-level-single-index", blockSize: 1024, refCount: 180, expectIndexed: true},
		{name: "1-level-multi-sibling-index", blockSize: 1024, refCount: 1200, expectIndexed: true, expectSiblings: true},
		{name: "2-level-index", blockSize: 512, refCount: 2500, expectIndexed: true, expectTwoLevel: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initReftableRepo(t, gitobj.SHA1)
			c1 := commitReftableFile(t, repo, "f.txt", "hello\n", "init", nil)
			gitReftable(t, repo, nil, "config", "reftable.blockSize", strconv.Itoa(tc.blockSize))

			var batch strings.Builder
			for i := range tc.refCount {
				// Fixed-width names with long shared prefix exercise restart boundaries.
				name := fmt.Sprintf("refs/heads/group-%02d/branch-name-padding-%05d", i%32, i)
				fmt.Fprintf(&batch, "create %s %s\n", name, c1)
			}
			gitReftableInput(t, repo, batch.String(), nil, "update-ref", "--stdin")
			gitReftable(t, repo, nil, "pack-refs", "--all")

			gitDir := filepath.Join(repo, ".git")
			openStackModes(t, gitDir, gitobj.SHA1, func(t *testing.T, st *reftableStack) {
				require.Len(t, st.tables, 1)
				tbl := st.tables[0]
				if tc.expectIndexed {
					require.Greater(t, tbl.refIndexPos, uint64(0), "expected indexed table")
				} else {
					require.Zero(t, tbl.refIndexPos, "expected unindexed table")
				}

				if tc.expectSiblings {
					// Prove Git produced >=2 top-level sibling 'i' blocks.
					b0, err := tbl.readBlock(t.Context(), int64(tbl.refIndexPos), reftableBlockIndex)
					require.NoError(t, err)
					require.Equal(t, byte(reftableBlockIndex), b0.typ)
					next, err := tbl.nextBlockPos(t.Context(), int64(tbl.refIndexPos), b0.end)
					require.NoError(t, err)
					require.Less(t, next, tbl.ftrOff)
					b1, err := tbl.readBlock(t.Context(), next, reftableBlockIndex)
					require.NoError(t, err)
					require.Equal(t, byte(reftableBlockIndex), b1.typ, "expected >=2 top-level sibling 'i' blocks")
				}
				if tc.expectTwoLevel {
					// Prove root 'i' block descends into another 'i' block.
					rootBlk, err := tbl.readBlock(t.Context(), int64(tbl.refIndexPos), reftableBlockIndex)
					require.NoError(t, err)
					require.Equal(t, byte(reftableBlockIndex), rootBlk.typ)
					childPos, ok, err := rootBlk.searchIndex("refs/heads/group-00/branch-name-padding-00000")
					require.NoError(t, err)
					require.True(t, ok)
					childBlk, err := tbl.readBlock(t.Context(), childPos, reftableBlockIndex)
					require.NoError(t, err)
					require.Equal(t, byte(reftableBlockIndex), childBlk.typ, "expected 2-level 'i' -> 'i' -> 'r' index")
				}

				// IterRefs must return HEAD + refs/heads/main + all created refs.
				allRefs, err := st.IterRefs(t.Context())
				require.NoError(t, err)
				require.Len(t, allRefs, tc.refCount+2)

				// Lookup EVERY ref (or dense sample for large cases) + boundary misses!
				step := 1
				if tc.refCount > 500 {
					step = 7
				}
				for i := 0; i < len(allRefs); i += step {
					want := allRefs[i]
					got, err := st.Lookup(t.Context(), want.Name())
					require.NoError(t, err, want.Name())
					require.Equal(t, want.Type(), got.Type())
					require.Equal(t, want.Hash(), got.Hash())
					require.Equal(t, want.Target(), got.Target())
				}
				// Always check first, middle, last refs explicitly.
				for _, idx := range []int{0, 1, len(allRefs) / 2, len(allRefs) - 2, len(allRefs) - 1} {
					want := allRefs[idx]
					got, err := st.Lookup(t.Context(), want.Name())
					require.NoError(t, err, want.Name())
					require.Equal(t, want.Hash(), got.Hash())
				}
				// Misses: before first, between keys, right past last key.
				for _, miss := range []gitobj.ReferenceName{
					"AAA",
					"refs/heads/group-00/branch-name-padding-00000-miss",
					"refs/heads/group-15/branch-name-padding-99999",
					"refs/heads/zzz-after-all-siblings",
				} {
					_, err := st.Lookup(t.Context(), miss)
					require.ErrorIs(t, err, gitobj.ErrReferenceNotFound, miss)
				}
			})
		})
	}

	t.Run("synthetic-block-size-zero", func(t *testing.T) {
		id1 := bytes.Repeat([]byte{0x11}, 20)
		id2 := bytes.Repeat([]byte{0x22}, 20)
		id3 := bytes.Repeat([]byte{0x33}, 20)
		hdr := buildReftableHeader(1, 0, 1, 1, "")
		blk0 := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/alpha")},
			{key: []byte("refs/heads/alpha"), valType: reftableValHash, payload: encodeHashPayload(0, id1)},
		}, 1)
		pos1 := uint64(len(hdr) + len(blk0))
		blk1 := encodeRefBlock(false, len(hdr), []synthRecord{
			{key: []byte("refs/heads/beta"), valType: reftableValHash, payload: encodeHashPayload(0, id2)},
			{key: []byte("refs/heads/gamma"), valType: reftableValHash, payload: encodeHashPayload(0, id3)},
		}, 1)
		idxPos := pos1 + uint64(len(blk1))
		idxBlk := encodeIndexBlock(false, len(hdr), []synthRecord{
			{key: []byte("refs/heads/alpha"), valType: 0, payload: encodeReftableVarint(0)},
			{key: []byte("refs/heads/gamma"), valType: 0, payload: encodeReftableVarint(pos1)},
		}, 1)

		// Test both unindexed and indexed block_size==0 tables.
		for _, indexed := range []bool{false, true} {
			t.Run(fmt.Sprintf("indexed=%v", indexed), func(t *testing.T) {
				var raw []byte
				raw = append(raw, hdr...)
				raw = append(raw, blk0...)
				raw = append(raw, blk1...)
				var refIdx uint64
				if indexed {
					raw = append(raw, idxBlk...)
					refIdx = idxPos
				}
				raw = append(raw, buildReftableFooter(hdr, refIdx, 0, 0, 0, 0)...)
				root := writeSyntheticStack(t, map[string][]byte{"bs0.ref": raw}, []string{"bs0.ref"})
				st, err := openReftableStack(t.Context(), root, gitobj.SHA1)
				require.NoError(t, err)
				defer st.Close()

				for name, wantHex := range map[gitobj.ReferenceName]string{
					"refs/heads/alpha": strings.Repeat("11", 20),
					"refs/heads/beta":  strings.Repeat("22", 20),
					"refs/heads/gamma": strings.Repeat("33", 20),
				} {
					r, err := st.Lookup(t.Context(), name)
					require.NoError(t, err)
					require.Equal(t, wantHex, r.Hash().String())
				}
				refs, err := st.IterRefs(t.Context())
				require.NoError(t, err)
				require.Len(t, refs, 4)
			})
		}
	})
}

func TestReftableLogs(t *testing.T) {
	for _, format := range []gitobj.ObjectFormat{gitobj.SHA1, gitobj.SHA256} {
		t.Run(string(format), func(t *testing.T) {
			repo := initReftableRepo(t, format)
			gitReftable(t, repo, nil, "config", "reftable.geometricFactor", "0")

			c1 := commitReftableFile(t, repo, "f.txt", "1\n", "msg-plus-0530", []string{"GIT_COMMITTER_DATE=1700000000 +0530"})
			c2 := commitReftableFile(t, repo, "f.txt", "2\n", "msg-minus-0600", []string{"GIT_COMMITTER_DATE=1700001000 -0600"})
			c3 := commitReftableFile(t, repo, "f.txt", "3\n", "msg-minus-0330", []string{"GIT_COMMITTER_DATE=1700002000 -0330"})
			// Empty reflog message (no -m -> Git stores "\n", must trim to "").
			gitReftable(t, repo, []string{"GIT_COMMITTER_DATE=1700003000 +0000"},
				"update-ref", "--create-reflog", "refs/heads/emptymsg", c3)

			// Verify timezones, trailing newline trimming, and empty message.
			gitDir := filepath.Join(repo, ".git")
			openStackModes(t, gitDir, format, func(t *testing.T, st *reftableStack) {
				type logRec struct {
					table string
					ref   string
					ui    uint64
					entry reflogEntry
				}
				var got []logRec
				require.NoError(t, st.WalkLogs(t.Context(), func(table, ref string, ui uint64, e reflogEntry) error {
					got = append(got, logRec{table: table, ref: ref, ui: ui, entry: e})
					return nil
				}))
				require.NotEmpty(t, got)

				var sawPlus0530, sawMinus0600, sawMinus0330, sawEmptyMsg bool
				for _, rec := range got {
					require.NotEmpty(t, rec.table)
					require.False(t, strings.HasSuffix(rec.entry.message, "\n"), "trailing newline must be stripped: %q", rec.entry.message)
					_, offsetSec := rec.entry.when.Zone()
					switch {
					case rec.ref == "HEAD" && rec.entry.message == "commit (initial): msg-plus-0530":
						sawPlus0530 = true
						require.Equal(t, int64(1700000000), rec.entry.when.UTC().Unix())
						require.Equal(t, 5*3600+30*60, offsetSec)
						require.True(t, rec.entry.old.IsZero())
						require.Equal(t, c1, rec.entry.new.String())
						require.Equal(t, "Reftable Committer", rec.entry.name)
						require.Equal(t, "committer@example.test", rec.entry.email)
					case rec.ref == "HEAD" && rec.entry.message == "commit: msg-minus-0600":
						sawMinus0600 = true
						require.Equal(t, int64(1700001000), rec.entry.when.UTC().Unix())
						require.Equal(t, -6*3600, offsetSec)
						require.Equal(t, c1, rec.entry.old.String())
						require.Equal(t, c2, rec.entry.new.String())
					case rec.ref == "HEAD" && rec.entry.message == "commit: msg-minus-0330":
						sawMinus0330 = true
						require.Equal(t, int64(1700002000), rec.entry.when.UTC().Unix())
						require.Equal(t, -(3*3600 + 30*60), offsetSec)
						require.Equal(t, c2, rec.entry.old.String())
						require.Equal(t, c3, rec.entry.new.String())
					case rec.ref == "refs/heads/emptymsg":
						sawEmptyMsg = true
						require.Equal(t, "", rec.entry.message)
						require.Equal(t, 0, offsetSec)
						require.Equal(t, c3, rec.entry.new.String())
					}
				}
				require.True(t, sawPlus0530, "missing +0530 entry")
				require.True(t, sawMinus0600, "missing -0600 entry")
				require.True(t, sawMinus0330, "missing -0330 entry")
				require.True(t, sawEmptyMsg, "missing empty-message entry")

				// Consumer error must propagate unwrapped.
				stopErr := errors.New("consumer stopped")
				err := st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
					return stopErr
				})
				require.ErrorIs(t, err, stopErr)
			})

			// Make the base table large enough (>2x the log-only delta) and pack it
			// so Git's geometric auto-compaction preserves the subsequent
			// `git reflog delete` table as an uncompacted log-only table on top.
			var padRefs strings.Builder
			for i := range 30 {
				fmt.Fprintf(&padRefs, "create refs/heads/pad-%02d %s\n", i, c3)
			}
			gitReftableInput(t, repo, padRefs.String(), nil, "update-ref", "--stdin")
			gitReftable(t, repo, nil, "pack-refs", "--all")

			// Delete one HEAD reflog entry via `git reflog delete` -> creates a
			// log-only table (log_position == 0 && firstBlockType == 'g') with a
			// 0x0 deletion tombstone shadowing the older table!
			gitReftable(t, repo, nil, "reflog", "delete", "HEAD@{1}")
			openStackModes(t, gitDir, format, func(t *testing.T, st *reftableStack) {
				hasLogOnly := false
				for _, tbl := range st.tables {
					if tbl.logPos == 0 && tbl.firstBlockType == reftableBlockLog {
						hasLogOnly = true
					}
				}
				require.True(t, hasLogOnly, "git reflog delete must produce a log-only table (log_position==0 && first=='g')")

				var headMsgs []string
				require.NoError(t, st.WalkLogs(t.Context(), func(_, ref string, _ uint64, e reflogEntry) error {
					if ref == "HEAD" {
						headMsgs = append(headMsgs, e.message)
					}
					return nil
				}))
				require.NotContains(t, headMsgs, "commit: msg-minus-0600", "0x0 tombstone must suppress deleted entry")
				require.Contains(t, headMsgs, "commit (initial): msg-plus-0530")
				require.Contains(t, headMsgs, "commit: msg-minus-0330")
			})

			// Expire all reflogs -> Git writes 0x0 deletions + vtype=1 empty-reflog
			// sentinels; WalkLogs must yield 0 entries matching files reflogs.
			gitReftable(t, repo, nil, "reflog", "expire", "--expire=now", "--all")
			openStackModes(t, gitDir, format, func(t *testing.T, st *reftableStack) {
				var count int
				require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
					count++
					return nil
				}))
				require.Zero(t, count, "expired reflogs (including sentinel) must yield 0 entries")
			})
		})
	}

	t.Run("multiple-consecutive-g-blocks", func(t *testing.T) {
		repo := initReftableRepo(t, gitobj.SHA1)
		gitReftable(t, repo, nil, "config", "reftable.blockSize", "1024")
		c1 := commitReftableFile(t, repo, "f.txt", "base\n", "base", nil)
		// Create enough unique reflog entries so compressed 'g' section spans >=2 'g' blocks.
		const n = 80
		for i := range n {
			msg := fmt.Sprintf("unique-entry-%03d-%x", i, crc32.ChecksumIEEE([]byte(strconv.Itoa(i*7919))))
			gitReftable(t, repo, nil, "update-ref", "--create-reflog", "-m", msg,
				fmt.Sprintf("refs/heads/log-%03d", i), c1)
		}
		gitReftable(t, repo, nil, "pack-refs", "--all")

		gitDir := filepath.Join(repo, ".git")
		openStackModes(t, gitDir, gitobj.SHA1, func(t *testing.T, st *reftableStack) {
			require.Len(t, st.tables, 1)
			tbl := st.tables[0]
			require.Greater(t, tbl.logPos, uint64(0))

			// Verify at least 2 consecutive 'g' blocks exist by walking and checking all n entries arrived.
			var seen int
			require.NoError(t, st.WalkLogs(t.Context(), func(_, ref string, _ uint64, e reflogEntry) error {
				if strings.HasPrefix(ref, "refs/heads/log-") && strings.HasPrefix(e.message, "unique-entry-") {
					seen++
				}
				return nil
			}))
			require.Equal(t, n, seen)

			// Explicitly verify the first 'g' block is followed by another 'g' block.
			var bhdr [4]byte
			require.NoError(t, tbl.readAt(t.Context(), bhdr[:], int64(tbl.logPos)))
			require.Equal(t, byte(reftableBlockLog), bhdr[0])
			wantUncomp := int64(readUint24(bhdr[1:4])) - 4
			_, nextPos, err := tbl.inflateLogBlock(t.Context(), int64(tbl.logPos)+4, wantUncomp)
			require.NoError(t, err)
			require.Less(t, nextPos, tbl.ftrOff)
			var nextType [1]byte
			require.NoError(t, tbl.readAt(t.Context(), nextType[:], nextPos))
			require.Equal(t, byte(reftableBlockLog), nextType[0], "expected >=2 consecutive 'g' blocks")
		})
	})

	t.Run("file-backed-multi-fill-log-block", func(t *testing.T) {
		// Build a compressed 'g' block whose zlib stream exceeds 4 KiB (the
		// reftableByteReader buffer size) followed by a second 'g' block so
		// file-backed mode exercises multiple fill() calls and exact stream end.
		var state uint32 = 0x12345678
		incomp := make([]byte, 12<<10)
		for i := range incomp {
			state ^= state << 13
			state ^= state >> 17
			state ^= state << 5
			incomp[i] = byte('!' + (state % 90))
		}
		bigMsg := string(incomp)
		zero20 := make([]byte, 20)
		one20 := bytes.Repeat([]byte{0x42}, 20)
		hdr := buildReftableHeader(1, 0, 1, 2, "")
		g1 := encodeLogBlock(true, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 2), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "Actor", "a@b", 1700000000, 0, bigMsg+"\n")},
		}, 16)
		require.Greater(t, len(g1), 8<<10, "expected compressed 'g' block > 8 KiB to span multiple 4 KiB buffer fills")
		g2 := encodeLogBlock(false, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "Actor", "a@b", 1700000001, 0, "after-big\n")},
		}, 16)
		raw := append(append(append(append([]byte(nil), hdr...), g1...), g2...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		root := writeSyntheticStack(t, map[string][]byte{"biglog.ref": raw}, []string{"biglog.ref"})

		openStackModes(t, root, gitobj.SHA1, func(t *testing.T, st *reftableStack) {
			var msgs []string
			require.NoError(t, st.WalkLogs(t.Context(), func(_, _ string, _ uint64, e reflogEntry) error {
				msgs = append(msgs, e.message)
				return nil
			}))
			require.Equal(t, []string{bigMsg, "after-big"}, msgs)
		})
	})

	t.Run("worktree-openReftableStackAt", func(t *testing.T) {
		repo := initReftableRepo(t, gitobj.SHA1)
		commitReftableFile(t, repo, "f.txt", "main\n", "main commit", nil)
		wt := filepath.Join(t.TempDir(), "linked")
		gitReftable(t, repo, nil, "worktree", "add", "-qb", "linked-branch", wt)
		wtCommit := commitReftableFile(t, wt, "w.txt", "wt\n", "worktree commit", nil)

		t.Setenv("PATH", t.TempDir())
		commonRoot, err := os.OpenRoot(filepath.Join(repo, ".git"))
		require.NoError(t, err)
		defer commonRoot.Close()

		st, err := openReftableStackAt(t.Context(), commonRoot, filepath.Join("worktrees", "linked", "reftable"), gitobj.SHA1)
		require.NoError(t, err)
		defer st.Close()

		head, err := st.Lookup(t.Context(), gitobj.HEAD)
		require.NoError(t, err)
		require.Equal(t, gitobj.SymbolicReference, head.Type())
		require.Equal(t, gitobj.ReferenceName("refs/heads/linked-branch"), head.Target())

		var sawWTLog bool
		require.NoError(t, st.WalkLogs(t.Context(), func(_, ref string, _ uint64, e reflogEntry) error {
			if ref == "HEAD" && e.new.String() == wtCommit {
				sawWTLog = true
			}
			return nil
		}))
		require.True(t, sawWTLog)
	})

	t.Run("multi-level-log-index", func(t *testing.T) {
		repo := initReftableRepo(t, gitobj.SHA1)
		gitReftable(t, repo, nil, "config", "reftable.blockSize", "256")
		head := commitReftableFile(t, repo, "f.txt", "data\n", "initial", nil)

		const branchCount = 150
		var batch strings.Builder
		for i := range branchCount {
			fmt.Fprintf(&batch, "create refs/heads/log-branch-%04d %s\n", i, head)
		}
		logMsg := "multi-level-log-" + strings.Repeat("x", 80)
		gitReftableInput(t, repo, batch.String(), nil, "update-ref", "--create-reflog", "-m", logMsg, "--stdin")
		gitReftable(t, repo, nil, "pack-refs", "--all")

		gitDir := filepath.Join(repo, ".git")
		// Prove Git actually generated a compacted table with a multi-level log index
		// where the first child 'i' block precedes footer.logIndexPos.
		probe, err := openReftableStack(t.Context(), gitDir, gitobj.SHA1)
		require.NoError(t, err)
		defer probe.Close()
		var sawMultiLevel bool
		for _, tbl := range probe.tables {
			if tbl.logIndexPos == 0 {
				continue
			}
			pos := int64(tbl.logPos)
			if pos == 0 && tbl.firstBlockType == reftableBlockLog {
				pos = 0
			}
			for pos < tbl.ftrOff {
				hdrOff := pos
				hdrOverhead := int64(4)
				if pos == 0 {
					hdrOff = int64(tbl.hdrLen)
					hdrOverhead = int64(tbl.hdrLen) + 4
				}
				var bhdr [4]byte
				require.NoError(t, tbl.readAt(t.Context(), bhdr[:], hdrOff))
				if bhdr[0] == reftableBlockIndex {
					if pos < int64(tbl.logIndexPos) {
						sawMultiLevel = true
					}
					break
				}
				require.Equal(t, byte(reftableBlockLog), bhdr[0])
				wantUncomp := int64(readUint24(bhdr[1:4])) - hdrOverhead
				_, nextPos, err := tbl.inflateLogBlock(t.Context(), hdrOff+4, wantUncomp)
				require.NoError(t, err)
				pos = nextPos
			}
		}
		require.True(t, sawMultiLevel, "expected Git to generate a multi-level log index with child 'i' block before logIndexPos")

		openStackModes(t, gitDir, gitobj.SHA1, func(t *testing.T, st *reftableStack) {
			seenBranches := make(map[string]bool, branchCount)
			var sawHead bool
			require.NoError(t, st.WalkLogs(t.Context(), func(_, ref string, _ uint64, e reflogEntry) error {
				if ref == "HEAD" && e.new.String() == head {
					sawHead = true
				}
				if strings.HasPrefix(ref, "refs/heads/log-branch-") {
					require.Equal(t, logMsg, e.message)
					seenBranches[ref] = true
				}
				return nil
			}))
			require.True(t, sawHead)
			require.Len(t, seenBranches, branchCount)
		})
	})
}

func TestReftableOpenFilePool(t *testing.T) {
	zero20 := make([]byte, 20)
	const (
		tableCount = 32
		maxOpen    = 2
	)

	tables := make(map[string][]byte, tableCount)
	order := make([]string, 0, tableCount)
	for i := range tableCount {
		ui := uint64(i + 1)
		id := bytes.Repeat([]byte{byte(i + 1)}, 20)
		hdr := buildReftableHeader(1, 4096, ui, ui, "")
		refName := fmt.Sprintf("refs/heads/t-%03d", i)
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte(refName), valType: reftableValHash, payload: encodeHashPayload(0, id)},
		}, 16)
		logPos := uint64(len(hdr) + len(rblk))
		gblk := encodeLogBlock(false, len(hdr), []synthRecord{
			{key: encodeLogKey(refName, ui), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, id, "Pool", "pool@test", 1700000000+ui, 0, fmt.Sprintf("msg-%03d\n", i))},
		}, 16)
		raw := append(append(append(append([]byte(nil), hdr...), rblk...), gblk...), buildReftableFooter(hdr, 0, 0, 0, logPos, 0)...)
		name := fmt.Sprintf("0x%012x-0x%012x-00000000.ref", ui, ui)
		tables[name] = raw
		order = append(order, name)
	}
	root := writeSyntheticStack(t, tables, order)

	t.Run("inline-stack-releases-root", func(t *testing.T) {
		st, err := openReftableStack(t.Context(), root, gitobj.SHA1)
		require.NoError(t, err)
		defer st.Close()
		require.Nil(t, st.root)
		require.Empty(t, st.openFiles)
	})

	t.Run("bounded-descriptors-across-reads-and-concurrency", func(t *testing.T) {
		base, err := os.OpenRoot(root)
		require.NoError(t, err)
		defer base.Close()

		st, err := openReftableStackWith(t.Context(), base, "reftable", gitobj.SHA1, 0, maxOpen, nil)
		require.NoError(t, err)
		defer st.Close()
		require.NotNil(t, st.root)
		require.LessOrEqual(t, len(st.openFiles), maxOpen)

		// Lookup across all tables (oldest evicted tables must reopen cleanly).
		for i := range tableCount {
			refName := gitobj.ReferenceName(fmt.Sprintf("refs/heads/t-%03d", i))
			ref, err := st.Lookup(t.Context(), refName)
			require.NoError(t, err)
			require.Equal(t, strings.Repeat(fmt.Sprintf("%02x", i+1), 20), ref.Hash().String())
			st.mu.Lock()
			openCount := len(st.openFiles)
			st.mu.Unlock()
			require.LessOrEqual(t, openCount, maxOpen)
		}

		// IterRefs and WalkLogs across all evicted tables.
		refs, err := st.IterRefs(t.Context())
		require.NoError(t, err)
		require.Len(t, refs, tableCount)
		st.mu.Lock()
		require.LessOrEqual(t, len(st.openFiles), maxOpen)
		st.mu.Unlock()

		logCount := 0
		require.NoError(t, st.WalkLogs(t.Context(), func(_, _ string, _ uint64, _ reflogEntry) error {
			logCount++
			return nil
		}))
		require.Equal(t, tableCount, logCount)
		st.mu.Lock()
		require.LessOrEqual(t, len(st.openFiles), maxOpen)
		st.mu.Unlock()

		// Concurrent Lookup stress under -race with maxOpen = 2.
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for g := range 16 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for step := range tableCount {
					idx := (worker*7 + step) % tableCount
					refName := gitobj.ReferenceName(fmt.Sprintf("refs/heads/t-%03d", idx))
					ref, err := st.Lookup(t.Context(), refName)
					if err != nil {
						errs <- err
						return
					}
					want := strings.Repeat(fmt.Sprintf("%02x", idx+1), 20)
					if ref.Hash().String() != want {
						errs <- fmt.Errorf("got %s, want %s", ref.Hash(), want)
						return
					}
				}
			}(g)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		st.mu.Lock()
		require.LessOrEqual(t, len(st.openFiles), maxOpen)
		st.mu.Unlock()
	})

	t.Run("evicted-table-replaced-or-removed", func(t *testing.T) {
		modRoot := writeSyntheticStack(t, tables, order[:4])
		base, err := os.OpenRoot(modRoot)
		require.NoError(t, err)
		defer base.Close()

		st, err := openReftableStackWith(t.Context(), base, "reftable", gitobj.SHA1, 0, 1, nil)
		require.NoError(t, err)
		defer st.Close()
		// With maxOpen=1, order[0]..order[2] were evicted and only order[3] is open.
		require.Nil(t, st.tables[0].file)
		require.Nil(t, st.tables[1].file)

		// Replace evicted table[0] with a different file (different inode/contents).
		replacedPath := filepath.Join(modRoot, "reftable", order[0])
		tmpPath := replacedPath + ".new"
		require.NoError(t, os.WriteFile(tmpPath, tables[order[0]], 0600))
		require.NoError(t, os.Rename(tmpPath, replacedPath))
		_, err = st.Lookup(t.Context(), "refs/heads/t-000")
		require.ErrorContains(t, err, "changed while scanning")

		// Remove evicted table[1].
		require.NoError(t, os.Remove(filepath.Join(modRoot, "reftable", order[1])))
		_, err = st.Lookup(t.Context(), "refs/heads/t-001")
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestReftableCompactionReloadRetry(t *testing.T) {
	idOld := bytes.Repeat([]byte{0x01}, 20)
	idNew := bytes.Repeat([]byte{0x02}, 20)
	makeTable := func(ui uint64, hash []byte) []byte {
		hdr := buildReftableHeader(1, 4096, ui, ui, "")
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, hash)},
		}, 16)
		return append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
	}

	t.Run("recovers-on-retry", func(t *testing.T) {
		oldBytes := makeTable(1, idOld)
		compactedBytes := makeTable(2, idNew)
		root := writeSyntheticStack(t, map[string][]byte{
			"0x01-old.ref":       oldBytes,
			"0x02-compacted.ref": compactedBytes,
		}, []string{"0x01-old.ref"})

		base, err := os.OpenRoot(root)
		require.NoError(t, err)
		defer base.Close()

		attempts := 0
		st, err := openReftableStackWith(t.Context(), base, "reftable", gitobj.SHA1, reftableInlineMaxBytes, reftableMaxOpenFiles, func(attempt int, name string) {
			attempts = attempt + 1
			if attempt == 0 && name == "0x01-old.ref" {
				// Simulate Git auto-compaction unlinking old table and updating tables.list.
				_ = os.Remove(filepath.Join(root, "reftable", "0x01-old.ref"))
				_ = os.WriteFile(filepath.Join(root, "reftable", "tables.list"), []byte("0x02-compacted.ref\n"), 0600)
			}
		})
		require.NoError(t, err)
		defer st.Close()
		require.Equal(t, 2, attempts)

		r, err := st.Lookup(t.Context(), "refs/heads/main")
		require.NoError(t, err)
		require.Equal(t, strings.Repeat("02", 20), r.Hash().String())
	})

	t.Run("exhausts-retries", func(t *testing.T) {
		root := writeSyntheticStack(t, nil, []string{"0x01-missing.ref"})
		base, err := os.OpenRoot(root)
		require.NoError(t, err)
		defer base.Close()

		attempts := 0
		_, err = openReftableStackWith(t.Context(), base, "reftable", gitobj.SHA1, reftableInlineMaxBytes, reftableMaxOpenFiles, func(attempt int, _ string) {
			attempts = attempt + 1
		})
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Equal(t, reftableMaxOpenAttempts, attempts)
	})
}

func TestReftableAdversarial(t *testing.T) {
	zero20 := make([]byte, 20)
	one20 := bytes.Repeat([]byte{0x11}, 20)

	validV1 := func() []byte {
		hdr := buildReftableHeader(1, 4096, 1, 2, "")
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		return append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
	}

	t.Run("header-footer-validation", func(t *testing.T) {
		// Bad magic.
		badMagic := validV1()
		copy(badMagic[:4], "NOPE")
		_, err := parseReftableBytes(t.Context(), "bad.ref", badMagic, gitobj.SHA1)
		require.ErrorContains(t, err, "magic")

		// Unsupported versions 0 and 3.
		for _, ver := range []uint8{0, 3} {
			raw := validV1()
			raw[4] = ver
			_, err := parseReftableBytes(t.Context(), "ver.ref", raw, gitobj.SHA1)
			require.ErrorContains(t, err, "unsupported version")
		}

		// Truncated v1 and v2.
		_, err = parseReftableBytes(t.Context(), "short.ref", make([]byte, 91), gitobj.SHA1)
		require.ErrorContains(t, err, "truncated")
		v2Short := make([]byte, 99)
		copy(v2Short[:4], reftableMagic)
		v2Short[4] = 2
		_, err = parseReftableBytes(t.Context(), "shortv2.ref", v2Short, gitobj.SHA256)
		require.ErrorContains(t, err, "truncated")

		// Bad CRC-32.
		badCRC := validV1()
		badCRC[len(badCRC)-1] ^= 0xff
		_, err = parseReftableBytes(t.Context(), "crc.ref", badCRC, gitobj.SHA1)
		require.ErrorContains(t, err, "checksum")

		// Header/footer mismatch (recompute valid CRC over mismatched footer).
		hdrMismatch := validV1()
		ftrOff := len(hdrMismatch) - reftableFooterLenV1
		hdrMismatch[ftrOff+23] ^= 0x01 // Flip max_update_index in footer only.
		crc := crc32.ChecksumIEEE(hdrMismatch[ftrOff : len(hdrMismatch)-4])
		binary.BigEndian.PutUint32(hdrMismatch[len(hdrMismatch)-4:], crc)
		_, err = parseReftableBytes(t.Context(), "mismatch.ref", hdrMismatch, gitobj.SHA1)
		require.ErrorContains(t, err, "header and footer mismatch")

		// min_update_index > max_update_index.
		hdrBadUI := buildReftableHeader(1, 4096, 10, 5, "")
		rawBadUI := append(append([]byte(nil), hdrBadUI...), buildReftableFooter(hdrBadUI, 0, 0, 0, 0, 0)...)
		_, err = parseReftableBytes(t.Context(), "badui.ref", rawBadUI, gitobj.SHA1)
		require.ErrorContains(t, err, "update index")

		// Format mismatches: v1 in SHA-256, v2 sha1 in SHA-256, v2 s256 in SHA-1, v2 bogus hash_id.
		_, err = parseReftableBytes(t.Context(), "v1in256.ref", validV1(), gitobj.SHA256)
		require.ErrorContains(t, err, "incompatible with SHA-256")

		for _, tc := range []struct {
			hashID string
			format gitobj.ObjectFormat
		}{
			{hashID: reftableHashIDSHA1, format: gitobj.SHA256},
			{hashID: reftableHashIDSHA256, format: gitobj.SHA1},
			{hashID: "xxxx", format: gitobj.SHA1},
		} {
			hdr := buildReftableHeader(2, 4096, 1, 1, tc.hashID)
			raw := append(append([]byte(nil), hdr...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
			_, err := parseReftableBytes(t.Context(), "hashid.ref", raw, tc.format)
			require.ErrorContains(t, err, "hash_id")
		}

		// Footer offset out of bounds.
		hdr := buildReftableHeader(1, 4096, 1, 1, "")
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		for _, off := range []uint64{10, uint64(len(hdr) + len(rblk))} {
			raw := append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, off, 0, 0, 0, 0)...)
			_, err := parseReftableBytes(t.Context(), "oob.ref", raw, gitobj.SHA1)
			require.ErrorContains(t, err, "out of bounds")
		}

		// Unknown first block type.
		badFirst := validV1()
		badFirst[reftableHeaderLenV1] = 'z'
		_, err = parseReftableBytes(t.Context(), "badfirst.ref", badFirst, gitobj.SHA1)
		require.ErrorContains(t, err, "unknown first block type")

		// ref_index_position > 0 on log-only table.
		gblk := encodeLogBlock(true, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: reftableLogDelete},
		}, 16)
		badLogRefIdx := append(append(append([]byte(nil), hdr...), gblk...), buildReftableFooter(hdr, uint64(len(hdr)+4), 0, 0, 0, 0)...)
		_, err = parseReftableBytes(t.Context(), "logrefidx.ref", badLogRefIdx, gitobj.SHA1)
		require.ErrorContains(t, err, "ref index without ref blocks")
	})

	t.Run("ref-and-index-corruptions", func(t *testing.T) {
		hdr := buildReftableHeader(1, 0, 1, 1, "")

		// Unknown ref val_type (0x4 and 0x7).
		for _, vt := range []uint64{4, 7} {
			rblk := encodeRefBlock(true, len(hdr), []synthRecord{
				{key: []byte("refs/heads/main"), valType: vt, payload: encodeReftableVarint(0)},
			}, 16)
			raw := append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
			tbl, err := parseReftableBytes(t.Context(), "vt.ref", raw, gitobj.SHA1)
			require.NoError(t, err)
			st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
			_, err = st.Lookup(t.Context(), "refs/heads/main")
			require.ErrorContains(t, err, "unsupported ref value type")
			_, err = st.IterRefs(t.Context())
			require.ErrorContains(t, err, "unsupported ref value type")
		}

		// Unsafe ref name in IterRefs, unsafe symref target in Lookup & IterRefs.
		unsafeRefBlk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/../evil"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		rawUnsafeRef := append(append(append([]byte(nil), hdr...), unsafeRefBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err := parseReftableBytes(t.Context(), "unsaferef.ref", rawUnsafeRef, gitobj.SHA1)
		require.NoError(t, err)
		st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.IterRefs(t.Context())
		require.ErrorContains(t, err, "unsafe Git reference name")

		unsafeSymBlk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "../../etc/passwd")},
		}, 16)
		rawUnsafeSym := append(append(append([]byte(nil), hdr...), unsafeSymBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "unsafesym.ref", rawUnsafeSym, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), gitobj.HEAD)
		require.ErrorContains(t, err, "unsafe Git symbolic reference target")

		// Invalid prefix_len > len(prevKey) in 'r' block (crafted body directly).
		var badPrefBody []byte
		// Record 0 at restart 0 has prefix_len=0, key="HEAD"
		badPrefBody = append(badPrefBody, 0x00, byte((4<<3)|reftableValDelete))
		badPrefBody = append(badPrefBody, "HEAD"...)
		badPrefBody = append(badPrefBody, 0x00) // uiDelta
		// Record 1 claims prefix_len=99 > len("HEAD")
		badPrefBody = append(badPrefBody, 99, byte((1<<3)|reftableValDelete), 'x', 0x00)
		badPrefBody = appendUint24(badPrefBody, uint32(len(hdr)+4))
		badPrefBody = binary.BigEndian.AppendUint16(badPrefBody, 1)
		var badPrefBlk []byte
		badPrefBlk = append(badPrefBlk, reftableBlockRef)
		badPrefBlk = appendUint24(badPrefBlk, uint32(len(hdr)+4+len(badPrefBody)))
		badPrefBlk = append(badPrefBlk, badPrefBody...)
		rawBadPref := append(append(append([]byte(nil), hdr...), badPrefBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badpref.ref", rawBadPref, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.IterRefs(t.Context())
		require.ErrorContains(t, err, "invalid prefix length")
		_, err = st.Lookup(t.Context(), "refs/heads/main")
		require.ErrorContains(t, err, "invalid prefix length")

		// Backward / self-referencing index offset (child_pos == parent_pos).
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/a"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		idxOff := uint64(len(hdr) + len(rblk))
		badIdx := encodeIndexBlock(false, len(hdr), []synthRecord{
			{key: []byte("refs/heads/a"), valType: 0, payload: encodeReftableVarint(idxOff)}, // points to itself!
		}, 16)
		rawBadIdx := append(append(append(append([]byte(nil), hdr...), rblk...), badIdx...), buildReftableFooter(hdr, idxOff, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badidx.ref", rawBadIdx, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), "refs/heads/a")
		require.ErrorContains(t, err, "does not precede parent")

		// Non-zero val_type in 'i' block.
		badIdxVT := encodeIndexBlock(false, len(hdr), []synthRecord{
			{key: []byte("refs/heads/a"), valType: 1, payload: encodeReftableVarint(0)},
		}, 16)
		rawBadIdxVT := append(append(append(append([]byte(nil), hdr...), rblk...), badIdxVT...), buildReftableFooter(hdr, idxOff, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badidxvt.ref", rawBadIdxVT, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), "refs/heads/a")
		require.ErrorContains(t, err, "invalid index value type")

		// Index depth > reftableMaxIndexDepth (33 nested 'i' blocks pointing strictly backward).
		var deepRaw []byte
		deepRaw = append(deepRaw, hdr...)
		deepRaw = append(deepRaw, rblk...)
		prevPos := uint64(0)
		for range reftableMaxIndexDepth + 2 {
			curPos := uint64(len(deepRaw))
			ib := encodeIndexBlock(false, len(hdr), []synthRecord{
				{key: []byte("refs/heads/a"), valType: 0, payload: encodeReftableVarint(prevPos)},
			}, 16)
			deepRaw = append(deepRaw, ib...)
			prevPos = curPos
		}
		deepRaw = append(deepRaw, buildReftableFooter(hdr, prevPos, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "deepidx.ref", deepRaw, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), "refs/heads/a")
		require.ErrorContains(t, err, "index depth exceeds")

		// Top-level sibling 'i' blocks > reftableMaxIndexSiblings.
		var sibRaw []byte
		sibRaw = append(sibRaw, hdr...)
		sibRaw = append(sibRaw, rblk...)
		firstSibPos := uint64(len(sibRaw))
		for i := range reftableMaxIndexSiblings + 1 {
			ib := encodeIndexBlock(false, len(hdr), []synthRecord{
				{key: fmt.Appendf(nil, "refs/heads/a-%03d", i), valType: 0, payload: encodeReftableVarint(0)},
			}, 16)
			sibRaw = append(sibRaw, ib...)
		}
		sibRaw = append(sibRaw, buildReftableFooter(hdr, firstSibPos, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "manysib.ref", sibRaw, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), "refs/heads/zzz")
		require.ErrorContains(t, err, "top-level index siblings exceed")

		// Invalid non-zero padding byte between blocks when block_size > 0.
		hdrPad := buildReftableHeader(1, 256, 1, 1, "")
		rblkPad0 := encodeRefBlock(true, len(hdrPad), []synthRecord{
			{key: []byte("refs/heads/a"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		pad := make([]byte, 256-(len(hdrPad)+len(rblkPad0)))
		pad[0] = 0xff // Non-zero, non-'g' corrupt padding byte.
		rblkPad1 := encodeRefBlock(false, len(hdrPad), []synthRecord{
			{key: []byte("refs/heads/b"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		rawBadPad := append(append(append(append(append([]byte(nil), hdrPad...), rblkPad0...), pad...), rblkPad1...), buildReftableFooter(hdrPad, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badpad.ref", rawBadPad, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.IterRefs(t.Context())
		require.ErrorContains(t, err, "invalid padding byte")

		// Zero restarts with non-empty records.
		var zeroRestartBody []byte
		zeroRestartBody = append(zeroRestartBody, 0x00, byte((4<<3)|reftableValDelete))
		zeroRestartBody = append(zeroRestartBody, "HEAD"...)
		zeroRestartBody = append(zeroRestartBody, 0x00)
		zeroRestartBody = binary.BigEndian.AppendUint16(zeroRestartBody, 0) // restart_count == 0!
		var zeroRestartBlk []byte
		zeroRestartBlk = append(zeroRestartBlk, reftableBlockRef)
		zeroRestartBlk = appendUint24(zeroRestartBlk, uint32(len(hdr)+4+len(zeroRestartBody)))
		zeroRestartBlk = append(zeroRestartBlk, zeroRestartBody...)
		rawZeroRst := append(append(append([]byte(nil), hdr...), zeroRestartBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "zerorst.ref", rawZeroRst, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), gitobj.HEAD)
		require.ErrorContains(t, err, "without restarts")

		// Non-increasing restart offsets: R[0] ("HEAD") points past R[1] ("refs/heads/z").
		var nonIncBody []byte
		offZ := uint32(len(hdr) + 4)
		nonIncBody = append(nonIncBody, 0x00, byte((len("refs/heads/z")<<3)|reftableValDelete))
		nonIncBody = append(nonIncBody, "refs/heads/z"...)
		nonIncBody = append(nonIncBody, 0x00)
		offHEAD := uint32(len(hdr) + 4 + len(nonIncBody))
		nonIncBody = append(nonIncBody, 0x00, byte((len("HEAD")<<3)|reftableValDelete))
		nonIncBody = append(nonIncBody, "HEAD"...)
		nonIncBody = append(nonIncBody, 0x00)
		nonIncBody = appendUint24(nonIncBody, offHEAD)
		nonIncBody = appendUint24(nonIncBody, offZ) // Decreases relative to R[0]!
		nonIncBody = binary.BigEndian.AppendUint16(nonIncBody, 2)
		var nonIncBlk []byte
		nonIncBlk = append(nonIncBlk, reftableBlockRef)
		nonIncBlk = appendUint24(nonIncBlk, uint32(len(hdr)+4+len(nonIncBody)))
		nonIncBlk = append(nonIncBlk, nonIncBody...)
		rawNonInc := append(append(append([]byte(nil), hdr...), nonIncBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "noninc.ref", rawNonInc, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		_, err = st.Lookup(t.Context(), "refs/heads/main")
		require.ErrorContains(t, err, "non-increasing restart offsets")
	})

	t.Run("log-corruptions-bombs-and-secret-hygiene", func(t *testing.T) {
		hdr := buildReftableHeader(1, 0, 1, 1, "")
		const secret = "TOP_SECRET_LEAK_12345"

		// 1. Zlib bomb: small declared block_len (64B) but zlib stream expands to 8 MiB!
		var bombBuf bytes.Buffer
		zw := zlib.NewWriter(&bombBuf)
		chunk := make([]byte, 64<<10)
		for range 128 {
			_, err := zw.Write(chunk)
			require.NoError(t, err)
		}
		require.NoError(t, zw.Close())
		var bombBlk []byte
		bombBlk = append(bombBlk, reftableBlockLog)
		bombBlk = appendUint24(bombBlk, uint32(len(hdr)+4+64))
		bombBlk = append(bombBlk, bombBuf.Bytes()...)
		rawBomb := append(append(append([]byte(nil), hdr...), bombBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err := parseReftableBytes(t.Context(), "bomb.ref", rawBomb, gitobj.SHA1)
		require.NoError(t, err)
		st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
		require.ErrorContains(t, err, "uncompressed size mismatch")

		// 2. Zlib bomb: declared block_len exceeds hard cap (reftableMaxLogBlockBytes).
		var hugeDeclBlk []byte
		hugeDeclBlk = append(hugeDeclBlk, reftableBlockLog)
		hugeDeclBlk = appendUint24(hugeDeclBlk, uint32(len(hdr)+4+reftableMaxLogBlockBytes+1024))
		hugeDeclBlk = append(hugeDeclBlk, bombBuf.Bytes()...)
		rawHugeDecl := append(append(append([]byte(nil), hdr...), hugeDeclBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "hugedecl.ref", rawHugeDecl, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
		require.ErrorContains(t, err, "exceeds")

		// Spec/JGit signed-minute tz_offset values (e.g. -0600 -> -360, -0800 -> -480,
		// +0100 -> 60) must also be accepted alongside C Git's HHMM values.
		for _, tc := range []struct {
			name        string
			tz          int16
			wantOffSecs int
		}{
			{name: "minutes-minus-0600", tz: -360, wantOffSecs: -6 * 3600},
			{name: "minutes-minus-0800", tz: -480, wantOffSecs: -8 * 3600},
			{name: "minutes-plus-0100", tz: 60, wantOffSecs: 3600},
			{name: "minutes-plus-0600", tz: 360, wantOffSecs: 6 * 3600},
			{name: "minutes-plus-0800", tz: 480, wantOffSecs: 8 * 3600},
			{name: "minutes-max-1439", tz: 1439, wantOffSecs: 14*3600 + 39*60},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := encodeLogPayload(zero20, one20, "Actor", "a@b", 1700000000, tc.tz, "jgit-log\n")
				gblk := encodeLogBlock(true, len(hdr), []synthRecord{
					{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: payload},
				}, 16)
				raw := append(append(append([]byte(nil), hdr...), gblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
				tbl, err := parseReftableBytes(t.Context(), tc.name+".ref", raw, gitobj.SHA1)
				require.NoError(t, err)
				st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
				var got []reflogEntry
				require.NoError(t, st.WalkLogs(t.Context(), func(_, _ string, _ uint64, e reflogEntry) error {
					got = append(got, e)
					return nil
				}))
				require.Len(t, got, 1)
				require.Equal(t, int64(1700000000), got[0].when.UTC().Unix())
				_, offSec := got[0].when.Zone()
				require.Equal(t, tc.wantOffSecs, offSec)
				require.Equal(t, "jgit-log", got[0].message)
			})
		}

		// 3. Invalid timestamp year (> 9999 and > MaxInt64) + invalid tz_offset + secret not echoed!
		for _, tc := range []struct {
			name string
			secs uint64
			tz   int16
			msg  string
		}{
			{name: "year-10000", secs: 253402300800, tz: 0, msg: secret + "\n"},
			{name: "secs-overflow-int64", secs: math.MaxInt64 + 1, tz: 0, msg: secret + "\n"},
			{name: "tz-plus-2400", secs: 1700000000, tz: 2400, msg: secret + "\n"},
			{name: "tz-minus-2400", secs: 1700000000, tz: -2400, msg: secret + "\n"},
			{name: "tz-bad-mins-pos", secs: 1700000000, tz: 1560, msg: secret + "\n"},
			{name: "tz-bad-mins-neg", secs: 1700000000, tz: -1560, msg: secret + "\n"},
			{name: "tz-min-int16", secs: 1700000000, tz: math.MinInt16, msg: secret + "\n"},
			{name: "oversized-record", secs: 1700000000, tz: 0, msg: secret + strings.Repeat("x", maxReflogRecord)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := encodeLogPayload(zero20, one20, "Actor", "a@b", tc.secs, tc.tz, tc.msg)
				gblk := encodeLogBlock(true, len(hdr), []synthRecord{
					{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: payload},
				}, 16)
				raw := append(append(append([]byte(nil), hdr...), gblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
				tbl, err := parseReftableBytes(t.Context(), "badlog.ref", raw, gitobj.SHA1)
				require.NoError(t, err)
				st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
				err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
				require.Error(t, err)
				require.NotContains(t, err.Error(), secret, "error must never echo secret-bearing message")
			})
		}

		// 4. Unknown log val_type (0x2).
		gblkBadVT := encodeLogBlock(true, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: 2, payload: []byte(secret)},
		}, 16)
		rawBadVT := append(append(append([]byte(nil), hdr...), gblkBadVT...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badlogvt.ref", rawBadVT, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
		require.ErrorContains(t, err, "unsupported log value type")
		require.NotContains(t, err.Error(), secret)

		// 5. Corrupt zlib stream in 'g' block (must fail without echoing payload).
		var corruptZlib []byte
		corruptZlib = append(corruptZlib, reftableBlockLog)
		corruptZlib = appendUint24(corruptZlib, uint32(len(hdr)+4+32))
		corruptZlib = append(corruptZlib, []byte("not-zlib-"+secret)...)
		rawCorruptZ := append(append(append([]byte(nil), hdr...), corruptZlib...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err = parseReftableBytes(t.Context(), "badz.ref", rawCorruptZ, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
		require.ErrorContains(t, err, "zlib")
		require.NotContains(t, err.Error(), secret)

		// 6. Corrupt trailing bytes / unexpected block type / misplaced 'i' after first 'g' block
		// must fail loudly rather than silently truncating remaining log entries.
		validG := encodeLogBlock(true, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, "ok\n")},
		}, 16)
		logIdxBlk := encodeIndexBlock(false, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: 0, payload: encodeReftableVarint(0)},
		}, 16)
		// Valid 'g' followed by 1-level 'i' at logIndexPos succeeds.
		validLogIdxPos := uint64(len(hdr) + len(validG))
		rawValidLogIdx := append(append(append(append([]byte(nil), hdr...), validG...), logIdxBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, validLogIdxPos)...)
		tbl, err = parseReftableBytes(t.Context(), "goodlogidx.ref", rawValidLogIdx, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil }))

		// Valid 'g' followed by 2-level 'i' (child 'i' before root 'i' at logIndexPos) succeeds.
		rootLogIdxPos := validLogIdxPos + uint64(len(logIdxBlk))
		rootLogIdxBlk := encodeIndexBlock(false, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: 0, payload: encodeReftableVarint(validLogIdxPos)},
		}, 16)
		rawTwoLevelLogIdx := append(append(append(append(append([]byte(nil), hdr...), validG...), logIdxBlk...), rootLogIdxBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, rootLogIdxPos)...)
		tbl, err = parseReftableBytes(t.Context(), "goodlogidx2.ref", rawTwoLevelLogIdx, gitobj.SHA1)
		require.NoError(t, err)
		st = &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		require.NoError(t, st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil }))

		for _, tc := range []struct {
			name      string
			trailing  []byte
			logIdxPos uint64
			wantErr   string
		}{
			{name: "truncated-trailing-bytes", trailing: []byte{reftableBlockLog, 0x00}, wantErr: "truncated log block header"},
			{name: "corrupt-zero-block-type", trailing: []byte{0x00, 0x00, 0x00, 0x06, 0x00, 0x00}, wantErr: "expected log block"},
			{name: "unexpected-ref-block-after-log", trailing: encodeRefBlock(false, len(hdr), []synthRecord{{key: []byte("HEAD"), valType: reftableValDelete, payload: encodeReftableVarint(0)}}, 16), wantErr: "expected log block"},
			{name: "index-without-logIndexPos", trailing: logIdxBlk, logIdxPos: 0, wantErr: "expected log block"},
			{name: "index-after-logIndexPos", trailing: logIdxBlk, logIdxPos: uint64(len(hdr) + 4), wantErr: "expected log block"},
			{name: "logIndexPos-not-index-block", trailing: append(append([]byte(nil), logIdxBlk...), encodeRefBlock(false, len(hdr), []synthRecord{{key: []byte("HEAD"), valType: reftableValDelete, payload: encodeReftableVarint(0)}}, 16)...), logIdxPos: rootLogIdxPos, wantErr: "expected log index block"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := append(append(append(append([]byte(nil), hdr...), validG...), tc.trailing...), buildReftableFooter(hdr, 0, 0, 0, 0, tc.logIdxPos)...)
				tbl, err := parseReftableBytes(t.Context(), tc.name+".ref", raw, gitobj.SHA1)
				require.NoError(t, err)
				st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
				err = st.WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error { return nil })
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	})

	t.Run("filesystem-confinement-and-tables-list", func(t *testing.T) {
		// Path traversal and invalid filenames in tables.list.
		for _, badName := range []string{
			"../escape.ref",
			"sub/table.ref",
			`sub\table.ref`,
			"..",
			".",
			"a..b.ref",
			"C:evil.ref",
			"foo\x00.ref",
		} {
			root := writeSyntheticStack(t, nil, []string{badName})
			_, err := openReftableStack(t.Context(), root, gitobj.SHA1)
			require.ErrorContains(t, err, "invalid reftable filename", badName)
		}

		// Duplicate table name in tables.list must be rejected.
		dupRoot := writeSyntheticStack(t, map[string][]byte{"dup.ref": validV1()}, []string{"dup.ref", "dup.ref"})
		_, err := openReftableStack(t.Context(), dupRoot, gitobj.SHA1)
		require.ErrorContains(t, err, "duplicate reftable filename")

		// Oversized tables.list (> reftableMaxTablesListBytes).
		root := t.TempDir()
		rtDir := filepath.Join(root, "reftable")
		require.NoError(t, os.MkdirAll(rtDir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(rtDir, "tables.list"), bytes.Repeat([]byte("a"), reftableMaxTablesListBytes+1), 0600))
		_, err = openReftableStack(t.Context(), root, gitobj.SHA1)
		require.ErrorContains(t, err, "exceeds")

		// Too many tables (> reftableMaxTables).
		var many strings.Builder
		for i := range reftableMaxTables + 1 {
			fmt.Fprintf(&many, "t%04d.ref\n", i)
		}
		require.NoError(t, os.WriteFile(filepath.Join(rtDir, "tables.list"), []byte(many.String()), 0600))
		_, err = openReftableStack(t.Context(), root, gitobj.SHA1)
		require.ErrorContains(t, err, "exceeds")

		// Symlinked reftable/ directory escaping root.
		outsideDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "tables.list"), nil, 0600))
		symRoot := t.TempDir()
		if err := os.Symlink(outsideDir, filepath.Join(symRoot, "reftable")); err == nil {
			_, err := openReftableStack(t.Context(), symRoot, gitobj.SHA1)
			require.ErrorContains(t, err, "not a directory")
		}

		// Symlinked intermediate directory inside openReftableStackAt (worktrees/linked -> outside).
		symMidParent := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(symMidParent, "worktrees"), 0700))
		outsideWT := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(outsideWT, "reftable"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(outsideWT, "reftable", "tables.list"), nil, 0600))
		if err := os.Symlink(outsideWT, filepath.Join(symMidParent, "worktrees", "linked")); err == nil {
			base, err := os.OpenRoot(symMidParent)
			require.NoError(t, err)
			defer base.Close()
			_, err = openReftableStackAt(t.Context(), base, filepath.Join("worktrees", "linked", "reftable"), gitobj.SHA1)
			require.ErrorContains(t, err, "not a directory")
		}

		// Symlinked tables.list inside reftable/.
		symListRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(symListRoot, "reftable"), 0700))
		if err := os.Symlink(filepath.Join(outsideDir, "tables.list"), filepath.Join(symListRoot, "reftable", "tables.list")); err == nil {
			_, err := openReftableStack(t.Context(), symListRoot, gitobj.SHA1)
			require.ErrorContains(t, err, "not a regular file")
		}

		// Symlinked .ref table inside reftable/.
		outsideTable := filepath.Join(outsideDir, "real.ref")
		require.NoError(t, os.WriteFile(outsideTable, validV1(), 0600))
		symTblRoot := writeSyntheticStack(t, nil, []string{"link.ref"})
		if err := os.Symlink(outsideTable, filepath.Join(symTblRoot, "reftable", "link.ref")); err == nil {
			_, err := openReftableStack(t.Context(), symTblRoot, gitobj.SHA1)
			require.ErrorContains(t, err, "not a regular file")
		}

		// FIFOs inside reftable/ must be rejected without blocking.
		if runtime.GOOS != "windows" {
			if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
				// FIFO as reftable/ itself.
				fifoRoot := t.TempDir()
				out, err := exec.Command(mkfifo, filepath.Join(fifoRoot, "reftable")).CombinedOutput()
				require.NoError(t, err, "%s", out)
				_, err = openReftableStack(t.Context(), fifoRoot, gitobj.SHA1)
				require.ErrorContains(t, err, "not a directory")

				// FIFO as reftable/tables.list.
				fifoListRoot := t.TempDir()
				require.NoError(t, os.MkdirAll(filepath.Join(fifoListRoot, "reftable"), 0700))
				out, err = exec.Command(mkfifo, filepath.Join(fifoListRoot, "reftable", "tables.list")).CombinedOutput()
				require.NoError(t, err, "%s", out)
				_, err = openReftableStack(t.Context(), fifoListRoot, gitobj.SHA1)
				require.ErrorContains(t, err, "not a regular file")

				// FIFO as .ref table.
				fifoTblRoot := writeSyntheticStack(t, nil, []string{"fifo.ref"})
				out, err = exec.Command(mkfifo, filepath.Join(fifoTblRoot, "reftable", "fifo.ref")).CombinedOutput()
				require.NoError(t, err, "%s", out)
				_, err = openReftableStack(t.Context(), fifoTblRoot, gitobj.SHA1)
				require.ErrorContains(t, err, "not a regular file")
			}
		}
	})

	t.Run("context-cancellation", func(t *testing.T) {
		hdr := buildReftableHeader(1, 0, 1, 1, "")
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		logPos := uint64(len(hdr) + len(rblk))
		gblk := encodeLogBlock(false, len(hdr), []synthRecord{
			{key: encodeLogKey("HEAD", 2), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, "m2\n")},
			{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, "m1\n")},
		}, 16)
		raw := append(append(append(append([]byte(nil), hdr...), rblk...), gblk...), buildReftableFooter(hdr, 0, 0, 0, logPos, 0)...)
		root := writeSyntheticStack(t, map[string][]byte{"t.ref": raw}, []string{"t.ref"})

		canceled, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := openReftableStack(canceled, root, gitobj.SHA1)
		require.ErrorIs(t, err, context.Canceled)

		st, err := openReftableStack(t.Context(), root, gitobj.SHA1)
		require.NoError(t, err)
		defer st.Close()

		_, err = st.Lookup(canceled, "refs/heads/main")
		require.ErrorIs(t, err, context.Canceled)
		_, err = st.IterRefs(canceled)
		require.ErrorIs(t, err, context.Canceled)
		err = st.WalkLogs(canceled, func(string, string, uint64, reflogEntry) error { return nil })
		require.ErrorIs(t, err, context.Canceled)

		// Mid-WalkLogs cancellation inside callback.
		midCtx, midCancel := context.WithCancel(t.Context())
		defer midCancel()
		err = st.WalkLogs(midCtx, func(string, string, uint64, reflogEntry) error {
			midCancel()
			return midCtx.Err()
		})
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("custom-root-refs-skipped-safely", func(t *testing.T) {
		// Synthetic table: non-refs/ root refs that ReferenceName.IsSafe rejects
		// (e.g. MY-HEAD, MY-HEAD2, FOO_1) must be skipped while preserving prefix
		// compression for subsequent records, whereas unsafe refs/ names still fail.
		hdr := buildReftableHeader(1, 0, 1, 1, "")
		rblk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("FOO_1"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/main")},
			{key: []byte("MY-HEAD"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
			{key: []byte("MY-HEAD-2"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/main")},
			{key: []byte("ORIG_HEAD"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		raw := append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tbl, err := parseReftableBytes(t.Context(), "rootrefs.ref", raw, gitobj.SHA1)
		require.NoError(t, err)
		st := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tbl}}
		refs, err := st.IterRefs(t.Context())
		require.NoError(t, err)
		var names []string
		for _, r := range refs {
			names = append(names, r.Name().String())
		}
		require.Equal(t, []string{"HEAD", "ORIG_HEAD", "refs/heads/main"}, names)

		// Shadowed historical symref in an older table (pointing to a non-IsSafe
		// custom root ref) must not break IterRefs once updated or deleted in a newer table.
		hdrOld := buildReftableHeader(1, 0, 1, 1, "")
		oldBlk := encodeRefBlock(true, len(hdrOld), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "MY-HEAD")},
			{key: []byte("MY-HEAD"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
			{key: []byte("ORIG_HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "MY-HEAD")},
			{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, one20)},
		}, 16)
		tblOld, err := parseReftableBytes(t.Context(), "old.ref", append(append(append([]byte(nil), hdrOld...), oldBlk...), buildReftableFooter(hdrOld, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		hdrNew := buildReftableHeader(1, 0, 2, 2, "")
		newBlk := encodeRefBlock(true, len(hdrNew), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/main")},
			{key: []byte("ORIG_HEAD"), valType: reftableValDelete, payload: encodeReftableVarint(0)},
		}, 16)
		tblNew, err := parseReftableBytes(t.Context(), "new.ref", append(append(append([]byte(nil), hdrNew...), newBlk...), buildReftableFooter(hdrNew, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		shadowedStack := &reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblOld, tblNew}}
		shadowedRefs, err := shadowedStack.IterRefs(t.Context())
		require.NoError(t, err)
		require.Len(t, shadowedRefs, 2)
		require.Equal(t, gitobj.HEAD, shadowedRefs[0].Name())
		require.Equal(t, gitobj.ReferenceName("refs/heads/main"), shadowedRefs[0].Target())
		require.Equal(t, gitobj.ReferenceName("refs/heads/main"), shadowedRefs[1].Name())

		// Live Git repo with custom root refs MY-HEAD, FOO_1, and a non-HEAD root
		// symref (ORIG_HEAD -> MY-HEAD) both live and after deletion must scan cleanly.
		if probeReftableGit() {
			repo := t.TempDir()
			gitFixture(t, repo, "init", "-q", "-b", "main", "--ref-format=reftable")
			gitFixture(t, repo, "config", "reftable.geometricFactor", "0")
			gitFixture(t, repo, "config", "user.name", "Test")
			gitFixture(t, repo, "config", "user.email", "test@example.test")
			commitFile(t, repo, "file", "TOKEN_CUSTOM_ROOT\n", "initial")
			gitFixture(t, repo, "update-ref", "MY-HEAD", "HEAD")
			gitFixture(t, repo, "update-ref", "FOO_1", "HEAD")
			gitFixture(t, repo, "symbolic-ref", "ORIG_HEAD", "MY-HEAD")
			t.Run("live-root-symref", func(t *testing.T) {
				t.Setenv("PATH", t.TempDir())
				require.Equal(t, map[string]string{"TOKEN_CUSTOM_ROOT\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
			})
			gitFixture(t, repo, "update-ref", "-d", "ORIG_HEAD")
			t.Run("deleted-root-symref", func(t *testing.T) {
				t.Setenv("PATH", t.TempDir())
				require.Equal(t, map[string]string{"TOKEN_CUSTOM_ROOT\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
			})
		}
	})

	t.Run("cumulative-bounds", func(t *testing.T) {
		// 1. IterRefs ref count bound prevents OOM from crafted prefix-compressed tables.
		origMaxRefs := reftableMaxRefs
		reftableMaxRefs = 5
		defer func() { reftableMaxRefs = origMaxRefs }()
		hdr := buildReftableHeader(1, 0, 1, 1, "")
		var refRecs []synthRecord
		for i := range 8 {
			refRecs = append(refRecs, synthRecord{
				key:     fmt.Appendf(nil, "refs/heads/b%02d", i),
				valType: reftableValDelete,
				payload: encodeReftableVarint(0),
			})
		}
		rblk := encodeRefBlock(true, len(hdr), refRecs, 16)
		rawRefs := append(append(append([]byte(nil), hdr...), rblk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...)
		tblRefs, err := parseReftableBytes(t.Context(), "manyrefs.ref", rawRefs, gitobj.SHA1)
		require.NoError(t, err)
		_, err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblRefs}}).IterRefs(t.Context())
		require.ErrorContains(t, err, "exceeds 5 references")

		// 1b. IterRefs expanded byte bound stops prefix-compressed name and symref target amplification
		// even well below reftableMaxRefs.
		reftableMaxRefs = origMaxRefs
		origMaxRefBytes := reftableMaxRefBytes
		reftableMaxRefBytes = 1024
		defer func() { reftableMaxRefBytes = origMaxRefBytes }()
		longPrefix := "refs/heads/" + strings.Repeat("a", 500) + "/"
		var wideRefRecs []synthRecord
		for i := range 5 {
			wideRefRecs = append(wideRefRecs, synthRecord{
				key:     fmt.Appendf(nil, "%s%02d", longPrefix, i),
				valType: reftableValDelete,
				payload: encodeReftableVarint(0),
			})
		}
		wideBlk := encodeRefBlock(true, len(hdr), wideRefRecs, 16)
		tblWideRefs, err := parseReftableBytes(t.Context(), "widerefs.ref", append(append(append([]byte(nil), hdr...), wideBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		_, err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblWideRefs}}).IterRefs(t.Context())
		require.ErrorContains(t, err, "references exceed 1024 bytes")

		// Symref targets count toward reftableMaxRefBytes too.
		symTarget := "refs/heads/" + strings.Repeat("t", 600)
		symWideBlk := encodeRefBlock(true, len(hdr), []synthRecord{
			{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, symTarget)},
			{key: []byte("refs/remotes/origin/HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, symTarget)},
		}, 16)
		tblWideSym, err := parseReftableBytes(t.Context(), "widesym.ref", append(append(append([]byte(nil), hdr...), symWideBlk...), buildReftableFooter(hdr, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		_, err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblWideSym}}).IterRefs(t.Context())
		require.ErrorContains(t, err, "references exceed 1024 bytes")
		reftableMaxRefBytes = origMaxRefBytes

		// 2. WalkLogs skips seen allocation when older tables have no logs, and
		// enforces reftableMaxLogSeenEntries and reftableMaxLogSeenBytes when older tables DO have logs.
		origMaxSeen := reftableMaxLogSeenEntries
		reftableMaxLogSeenEntries = 4
		defer func() { reftableMaxLogSeenEntries = origMaxSeen }()

		hdrOld := buildReftableHeader(1, 0, 1, 1, "")
		noLogOld := append(append([]byte(nil), hdrOld...), buildReftableFooter(hdrOld, 0, 0, 0, 0, 0)...)
		tblNoLogOld, err := parseReftableBytes(t.Context(), "nolog.ref", noLogOld, gitobj.SHA1)
		require.NoError(t, err)

		gOld := encodeLogBlock(true, len(hdrOld), []synthRecord{
			{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, "old\n")},
		}, 16)
		withLogOld := append(append(append([]byte(nil), hdrOld...), gOld...), buildReftableFooter(hdrOld, 0, 0, 0, 0, 0)...)
		tblWithLogOld, err := parseReftableBytes(t.Context(), "withlog.ref", withLogOld, gitobj.SHA1)
		require.NoError(t, err)

		hdrNew := buildReftableHeader(1, 0, 2, 10, "")
		var delRecs []synthRecord
		for ui := uint64(10); ui >= 5; ui-- {
			delRecs = append(delRecs, synthRecord{key: encodeLogKey("HEAD", ui), valType: reftableLogDelete})
		}
		gNew := encodeLogBlock(true, len(hdrNew), delRecs, 16)
		rawNew := append(append(append([]byte(nil), hdrNew...), gNew...), buildReftableFooter(hdrNew, 0, 0, 0, 0, 0)...)
		tblNew, err := parseReftableBytes(t.Context(), "tombstones.ref", rawNew, gitobj.SHA1)
		require.NoError(t, err)

		// Older table has no logs -> seen map not populated -> succeeds even with 6 > 4 tombstones.
		err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblNoLogOld, tblNew}}).WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			return nil
		})
		require.NoError(t, err)

		// Older table has logs -> seen map hits bound cleanly.
		err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblWithLogOld, tblNew}}).WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			return nil
		})
		require.ErrorContains(t, err, "log index exceeds 4 entries")

		// 2b. WalkLogs seen byte bound stops prefix-compressed distinct ref names while
		// charging repeated same-ref entries only once.
		reftableMaxLogSeenEntries = origMaxSeen
		origMaxSeenBytes := reftableMaxLogSeenBytes
		reftableMaxLogSeenBytes = 1024
		defer func() { reftableMaxLogSeenBytes = origMaxSeenBytes }()

		sameLongRef := "refs/heads/" + strings.Repeat("r", 600)
		var sameRefDels []synthRecord
		for ui := uint64(5); ui >= 1; ui-- {
			sameRefDels = append(sameRefDels, synthRecord{key: encodeLogKey(sameLongRef, ui), valType: reftableLogDelete})
		}
		tblSameRef, err := parseReftableBytes(t.Context(), "sameref.ref", append(append(append([]byte(nil), hdrNew...), encodeLogBlock(true, len(hdrNew), sameRefDels, 16)...), buildReftableFooter(hdrNew, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		require.NoError(t, (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblWithLogOld, tblSameRef}}).WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			return nil
		}), "repeated log entries for the same interned ref name should only charge once")

		var distinctRefDels []synthRecord
		for i := range 3 {
			distinctRefDels = append(distinctRefDels, synthRecord{key: encodeLogKey(fmt.Sprintf("%s-%02d", sameLongRef, i), 10), valType: reftableLogDelete})
		}
		tblDistinctRefs, err := parseReftableBytes(t.Context(), "distinctrefs.ref", append(append(append([]byte(nil), hdrNew...), encodeLogBlock(true, len(hdrNew), distinctRefDels, 16)...), buildReftableFooter(hdrNew, 0, 0, 0, 0, 0)...), gitobj.SHA1)
		require.NoError(t, err)
		err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblWithLogOld, tblDistinctRefs}}).WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			return nil
		})
		require.ErrorContains(t, err, "log index exceeds 1024 bytes")
		reftableMaxLogSeenBytes = origMaxSeenBytes

		// 3. Cumulative uncompressed log bytes bound stops multi-block zip amplification.
		origMaxTotal := reftableMaxTotalLogBytes
		reftableMaxTotalLogBytes = 128
		defer func() { reftableMaxTotalLogBytes = origMaxTotal }()
		g1 := encodeLogBlock(true, len(hdrNew), []synthRecord{
			{key: encodeLogKey("HEAD", 3), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, strings.Repeat("x", 40)+"\n")},
		}, 16)
		g2 := encodeLogBlock(false, len(hdrNew), []synthRecord{
			{key: encodeLogKey("HEAD", 2), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, one20, "A", "a@b", 1700000000, 0, strings.Repeat("y", 40)+"\n")},
		}, 16)
		rawMultiG := append(append(append(append([]byte(nil), hdrNew...), g1...), g2...), buildReftableFooter(hdrNew, 0, 0, 0, 0, 0)...)
		tblMultiG, err := parseReftableBytes(t.Context(), "multig.ref", rawMultiG, gitobj.SHA1)
		require.NoError(t, err)
		err = (&reftableStack{format: gitobj.SHA1, hashSize: 20, tables: []*reftableTable{tblMultiG}}).WalkLogs(t.Context(), func(string, string, uint64, reflogEntry) error {
			return nil
		})
		require.ErrorContains(t, err, "cumulative log size exceeds 128 bytes")
	})
}

func FuzzParseReftable(f *testing.F) {
	id20 := bytes.Repeat([]byte{0x2a}, 20)
	id32 := bytes.Repeat([]byte{0x5b}, 32)
	zero20 := make([]byte, 20)

	// Seed 1: valid v1 table with ref + log blocks.
	hdr1 := buildReftableHeader(1, 0, 1, 2, "")
	rblk1 := encodeRefBlock(true, len(hdr1), []synthRecord{
		{key: []byte("HEAD"), valType: reftableValSymref, payload: encodeSymrefPayload(0, "refs/heads/main")},
		{key: []byte("refs/heads/main"), valType: reftableValHash, payload: encodeHashPayload(0, id20)},
		{key: []byte("refs/tags/v1"), valType: reftableValTag, payload: encodeHashPayload(1, append(append([]byte(nil), id20...), id20...))},
	}, 2)
	logPos1 := uint64(len(hdr1) + len(rblk1))
	gblk1 := encodeLogBlock(false, len(hdr1), []synthRecord{
		{key: encodeLogKey("HEAD", 2), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, id20, "Fuzz", "fuzz@test", 1700000000, -330, "commit\n")},
		{key: encodeLogKey("HEAD", 1), valType: reftableLogDelete},
	}, 2)
	f.Add(append(append(append(append([]byte(nil), hdr1...), rblk1...), gblk1...), buildReftableFooter(hdr1, 0, 0, 0, logPos1, 0)...))

	// Seed 2: valid v2 SHA-256 indexed table.
	hdr2 := buildReftableHeader(2, 0, 1, 1, reftableHashIDSHA256)
	rblk2 := encodeRefBlock(true, len(hdr2), []synthRecord{
		{key: []byte("refs/heads/a"), valType: reftableValHash, payload: encodeHashPayload(0, id32)},
	}, 1)
	idxPos2 := uint64(len(hdr2) + len(rblk2))
	iblk2 := encodeIndexBlock(false, len(hdr2), []synthRecord{
		{key: []byte("refs/heads/a"), valType: 0, payload: encodeReftableVarint(0)},
	}, 1)
	f.Add(append(append(append(append([]byte(nil), hdr2...), rblk2...), iblk2...), buildReftableFooter(hdr2, idxPos2, 0, 0, 0, 0)...))

	// Seed 3: valid log-only v1 table.
	gblkOnly := encodeLogBlock(true, len(hdr1), []synthRecord{
		{key: encodeLogKey("HEAD", 1), valType: reftableLogUpdate, payload: encodeLogPayload(zero20, id20, "F", "f@t", 1700000000, 530, "log\n")},
	}, 1)
	f.Add(append(append(append([]byte(nil), hdr1...), gblkOnly...), buildReftableFooter(hdr1, 0, 0, 0, 0, 0)...))

	// Seed 4: empty and tiny slices.
	f.Add([]byte{})
	f.Add(append(append([]byte(nil), hdr1...), buildReftableFooter(hdr1, 0, 0, 0, 0, 0)...))

	f.Fuzz(func(t *testing.T, raw []byte) {
		ctx := t.Context()
		for _, format := range []gitobj.ObjectFormat{gitobj.SHA1, gitobj.SHA256} {
			tbl, err := parseReftableBytes(ctx, "fuzz.ref", raw, format)
			if err != nil {
				continue
			}
			hashSize := gitobj.FromObjectFormat(format).Size()
			st := &reftableStack{format: format, hashSize: hashSize, tables: []*reftableTable{tbl}}
			for _, name := range []gitobj.ReferenceName{gitobj.HEAD, "refs/heads/main", "refs/heads/a", "refs/tags/v1", "refs/heads/zzz"} {
				r, err := st.Lookup(ctx, name)
				if err == nil {
					require.True(t, r.Name().IsSafe())
					if r.Type() == gitobj.SymbolicReference {
						require.True(t, r.Target().IsSafe())
					}
				}
			}
			refs, err := st.IterRefs(ctx)
			if err == nil {
				for _, r := range refs {
					require.True(t, r.Name().IsSafe())
					if r.Type() == gitobj.SymbolicReference {
						require.True(t, r.Target().IsSafe())
					}
				}
			}
			_ = st.WalkLogs(ctx, func(_ string, _ string, _ uint64, e reflogEntry) error {
				y := e.when.UTC().Year()
				require.True(t, y >= 0 && y <= 9999)
				return nil
			})
		}
	})
}
