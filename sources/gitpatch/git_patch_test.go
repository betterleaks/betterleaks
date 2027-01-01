package gitpatch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/gitdiff"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func TestGitStreamFiltersBeforeContent(t *testing.T) {
	prefix := "diff --git a/skip.txt b/skip.txt\nnew file mode 100644\n--- /dev/null\n+++ b/skip.txt\n@@ -0,0 +1,3 @@\n"
	gate := &gitContentGate{header: strings.NewReader(prefix), content: strings.NewReader("+one\n+two\n+three\n")}
	err := readGitPatch(t.Context(), gate, func(file *gitdiff.File) (gitHunkFunc, error) {
		require.Equal(t, "skip.txt", file.NewName)
		gate.allowed = true
		return nil, nil
	})
	require.NoError(t, err)
}

func TestGitStreamBackslashPaths(t *testing.T) {
	// GitLab commit e4d07947f108878c8f3e5534f9b12a58c7ea2674 adds a file
	// named backslash. The upstream header parser rejects its closing quote.
	for _, name := range []string{"\\", "dir/\\\\", "quote\"\\", "\\134", "space and \\", "quoted\"\t日本語.txt"} {
		t.Run(name, func(t *testing.T) {
			oldPath, newPath := strconv.Quote("a/"+name), strconv.Quote("b/"+name)
			patch := fmt.Sprintf("diff --git %s %s\nnew file mode 100644\nindex 000000000000..df743ce0a692\n--- /dev/null\n+++ %s\n@@ -0,0 +1 @@\n+example\n", oldPath, newPath, newPath)
			var fragments []string
			err := readGitPatch(t.Context(), strings.NewReader(patch), func(file *gitdiff.File) (gitHunkFunc, error) {
				require.Equal(t, name, file.NewName)
				return func(raw string, start int, _ codec.PatchOrder) error {
					require.Equal(t, 1, start)
					fragments = append(fragments, raw)
					return nil
				}, nil
			})
			require.NoError(t, err)
			require.Equal(t, []string{"example\n"}, fragments)
		})
	}
}

// Fail if the parser reads hunk content before the header callback can skip it.
type gitContentGate struct {
	header, content *strings.Reader
	allowed         bool
}

func (r *gitContentGate) Read(p []byte) (int, error) {
	if r.header.Len() > 0 {
		return r.header.Read(p)
	}
	if !r.allowed {
		return 0, errors.New("content read before filter")
	}
	return r.content.Read(p)
}

func TestGitStreamReadFailures(t *testing.T) {
	for _, body := range []string{"+one\n", "+one\n?two\n", "+one\n-two\n"} {
		t.Run(body, func(t *testing.T) {
			patch := "diff --git a/file b/file\n--- a/file\n+++ b/file\n@@ -0,0 +1,2 @@\n" + body
			err := readGitPatch(t.Context(), strings.NewReader(patch), func(*gitdiff.File) (gitHunkFunc, error) {
				return nil, nil
			})
			require.Error(t, err)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, readGitPatch(ctx, strings.NewReader(""), nil), context.Canceled)
}

func TestGitStreamPreservesMultilineHunk(t *testing.T) {
	content := "begin\n" + strings.Repeat("middle\n", 40000) + "end"
	patch := fmt.Sprintf("diff --git a/file b/file\nnew file mode 100644\n--- /dev/null\n+++ b/file\n@@ -0,0 +1,%d @@\n+%s\n\\ No newline at end of file\n", strings.Count(content, "\n")+1, strings.ReplaceAll(content, "\n", "\n+"))
	var got []string
	require.NoError(t, readGitPatch(t.Context(), strings.NewReader(patch), func(*gitdiff.File) (gitHunkFunc, error) {
		return func(raw string, start int, _ codec.PatchOrder) error {
			require.Equal(t, 1, start)
			got = append(got, raw)
			return nil
		}, nil
	}))
	require.Equal(t, []string{content}, got)
}

func BenchmarkReadGitPatch(b *testing.B) {
	const lines = 32768
	patch := []byte(fmt.Sprintf("diff --git a/file b/file\n--- a/file\n+++ b/file\n@@ -1,%d +1,%d @@\n", lines, lines) + strings.Repeat("-old ordinary line\n", lines) + strings.Repeat("+new ordinary line\n", lines))
	for _, skip := range []bool{false, true} {
		b.Run(fmt.Sprintf("skip=%t", skip), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(patch)))
			for b.Loop() {
				err := readGitPatch(context.Background(), bytes.NewReader(patch), func(*gitdiff.File) (gitHunkFunc, error) {
					if skip {
						return nil, nil
					}
					return func(raw string, _ int, _ codec.PatchOrder) error {
						if len(raw) != lines*len("new ordinary line\n") {
							return io.ErrUnexpectedEOF
						}
						return nil
					}, nil
				})
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParseGitScanHeader(b *testing.B) {
	const header = "diff --git a/dir/file.txt b/dir/file.txt\nindex 1c23fcc..40a1b33 100644\n--- a/dir/file.txt\n+++ b/dir/file.txt\n"
	b.ReportAllocs()
	for b.Loop() {
		file, err := parseGitScanHeader(header)
		if err != nil {
			b.Fatal(err)
		}
		if file.NewName != "dir/file.txt" {
			b.Fatal("incorrect file name")
		}
	}
}

func BenchmarkReadGitPatchManyFiles(b *testing.B) {
	const files = 1000
	var patch strings.Builder
	for i := range files {
		fmt.Fprintf(&patch, "diff --git a/file%d b/file%d\nindex 1c23fcc..40a1b33 100644\n--- a/file%d\n+++ b/file%d\n@@ -1 +1 @@\n-old\n+new\n", i, i, i, i)
	}
	input := patch.String()
	for _, skip := range []bool{false, true} {
		b.Run(fmt.Sprintf("skip=%t", skip), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			for b.Loop() {
				var seen int
				err := readGitPatch(context.Background(), strings.NewReader(input), func(*gitdiff.File) (gitHunkFunc, error) {
					seen++
					if skip {
						return nil, nil
					}
					return func(raw string, _ int, _ codec.PatchOrder) error {
						if raw != "new\n" {
							return errors.New("incorrect hunk content")
						}
						return nil
					}, nil
				})
				if err != nil {
					b.Fatal(err)
				}
				if seen != files {
					b.Fatalf("parsed %d files, want %d", seen, files)
				}
			}
		})
	}
}

//nolint:exhaustruct // Fixtures specify only the options relevant to the scenario.
func TestGitDiffContextCoordinatesAndMetadata(t *testing.T) {
	patch := "commit 0123456789012345678901234567890123456789\nAuthor: Test User <test@example.test>\nDate:   Mon Oct 12 12:00:00 2026 +0000\n\n    message\n\ndiff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -10,4 +10,6 @@\n context\n-old\n+FIRST\n+SECOND\n context\n+THIRD\n context\n"
	var fragments []sources.Fragment
	source := &GitDiff{Content: strings.NewReader(patch)}
	require.NoError(t, source.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		require.NoError(t, err)
		fragments = append(fragments, f)
		return nil
	}))
	require.Len(t, fragments, 2)
	require.Equal(t, "FIRST\nSECOND\n", fragments[0].Raw)
	require.Equal(t, 11, fragments[0].StartLine)
	require.Equal(t, "THIRD\n", fragments[1].Raw)
	require.Equal(t, 14, fragments[1].StartLine)
	require.Equal(t, "a.txt", fragments[0].Attr(sources.AttrPath))
	require.Equal(t, "Test User", fragments[0].Attr(sources.AttrGitAuthorName))
	require.Equal(t, "0123456789012345678901234567890123456789", fragments[0].Attr(sources.AttrGitSHA))
	stop := errors.New("consumer stopped")
	source.Content = strings.NewReader(patch)
	require.ErrorIs(t, source.Fragments(t.Context(), func(sources.Fragment, error) error { return stop }), stop)
	source.Content = strings.NewReader(patch)
	source.Prefilter = func(a map[string]string) bool { return a[sources.AttrPath] == "a.txt" }
	require.NoError(t, source.Fragments(t.Context(), func(sources.Fragment, error) error { t.Fatal("filtered patch yielded"); return nil }))
}

//nolint:exhaustruct // Fixtures specify only relevant fields.
func TestGitDiffUTF16(t *testing.T) {
	encode := func(s string, order binary.AppendByteOrder) string {
		var out []byte
		for _, u := range utf16.Encode([]rune(s)) {
			out = order.AppendUint16(out, u)
		}
		return string(out)
	}
	const (
		header = "commit 0123456789012345678901234567890123456789\nAuthor: Test User <test@example.test>\nDate:   Mon Oct 12 12:00:00 2026 +0000\n\n    message\n\ndiff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n"
		patch  = header + "@@ -10,2 +10,4 @@\n context\n+FIRST_TOKEN\n+SECOND_TOKEN\n context\n"
		added  = "FIRST_TOKEN\nSECOND_TOKEN\n"
	)
	windows := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	// Git splits lines after a newline byte, so a little-endian file ends with
	// the other half of its last newline.
	diffText := func(text string) string {
		body := strings.TrimSuffix(text, "\n")
		out := fmt.Sprintf("%s@@ -10,1 +10,%d @@\n context\n+%s\n", header, strings.Count(body, "\n")+2, strings.ReplaceAll(body, "\n", "\n+"))
		if body == text {
			out += "\\ No newline at end of file\n"
		}
		return out
	}
	// Lines added in the middle start with the other half of the newline before.
	diffMiddle := func(text string, order binary.AppendByteOrder) string {
		_, body, _ := strings.Cut(encode("a\n"+text+"b", order), "\n")
		return diffText(body[:strings.LastIndex(body, "\n")+1])
	}
	const chinese = "密钥FIRST_TOKEN\n密钥SECOND_TOKEN请勿外传\n"
	for name, tc := range map[string]struct{ patch, raw string }{
		"plain":                                     {patch, added},
		"Windows line endings":                      {windows(patch), windows(added)},
		"whole patch":                               {encode("\ufeff"+patch, binary.LittleEndian), added},
		"whole patch, big-endian":                   {encode("\ufeff"+patch, binary.BigEndian), added},
		"whole patch from PowerShell":               {encode("\ufeff"+windows(patch), binary.LittleEndian), windows(added)},
		"whole patch, no byte-order mark":           {encode(patch, binary.LittleEndian), added},
		"whole patch, big-endian without mark":      {encode(patch, binary.BigEndian), added},
		"git diff --text":                           {diffText(encode(added, binary.LittleEndian)), added},
		"git diff --text, big-endian":               {diffText(encode(added, binary.BigEndian)), added},
		"git diff --text, middle":                   {diffMiddle(added, binary.LittleEndian), added},
		"git diff --text, middle, Chinese":          {diffMiddle("# "+chinese, binary.LittleEndian), "# " + chinese},
		"git diff --text, middle, Chinese CJK-only": {diffMiddle("中FIRST_TOKEN\n", binary.LittleEndian), "中FIRST_TOKEN\n"},
		"git diff --text, middle, big-endian":       {diffMiddle(added, binary.BigEndian), added},
		"git diff --text, middle, BE Chinese":       {diffMiddle("# "+chinese, binary.BigEndian), "# " + chinese},
		"git diff --text, middle, BE ASCII+JP":      {diffMiddle("FIRST_TOKENです\n", binary.BigEndian), "FIRST_TOKENです\n"},
		"git diff --text, middle, BE # 設定":          {diffMiddle("# 設定\nFIRST_TOKEN\n", binary.BigEndian), "# 設定\nFIRST_TOKEN\n"},
		"git diff --text, line 1, LE CJK":           {header + "@@ -0,0 +1,1 @@\n+" + strings.TrimSuffix(encode("FIRST_TOKEN設定\n", binary.LittleEndian), "\x00"), "FIRST_TOKEN設定\n"},
		"git diff --text, line 1, BE ASCII+JP":      {header + "@@ -0,0 +1,1 @@\n+" + encode("FIRST_TOKENです\n", binary.BigEndian), "FIRST_TOKENです\n"},
		"git diff --text, real LE context": {
			header + "@@ -1,3 +1,4 @@\n " + strings.TrimSuffix(encode("\ufeff# head\n", binary.LittleEndian), "\x00") +
				" " + strings.TrimSuffix(encode("\n# ctx\n", binary.LittleEndian)[1:], "\x00") +
				"+" + strings.TrimSuffix(encode("\n中FIRST_TOKEN\n", binary.LittleEndian)[1:], "\x00") +
				" " + encode("\nend", binary.LittleEndian)[1:] + "\n\\ No newline at end of file\n",
			"中FIRST_TOKEN\n",
		},
		"git diff --text, real BE context": {
			header + "@@ -1,3 +1,4 @@\n " + encode("\ufeff# head\n", binary.BigEndian) +
				" " + encode("# ctx\n", binary.BigEndian) +
				"+" + encode("FIRST_TOKEN请勿外传\n", binary.BigEndian) +
				" " + encode("end\n", binary.BigEndian),
			"FIRST_TOKEN请勿外传\n",
		},
		"non-UTF-16 leading NUL stays unchanged": {
			header + "@@ -10,1 +10,2 @@\n context\n+\x00plain_non_utf16_line\n",
			"\x00plain_non_utf16_line\n",
		},
		"git diff --text, plain a=1\\n before BE": {
			header + "@@ -10,1 +10,3 @@\n context\n+a=1\n+" + encode("FIRST_TOKEN\n", binary.BigEndian),
			"a=1\nFIRST_TOKEN\n",
		},
		"git diff --text, plain abc\\n before BE": {
			header + "@@ -10,1 +10,3 @@\n context\n+abc\n+" + encode("FIRST_TOKEN\n", binary.BigEndian),
			"abc\nFIRST_TOKEN\n",
		},
		"git diff --text, plain ab\\n before BE with CJK": {
			header + "@@ -10,1 +10,4 @@\n context\n+ab\n+" + strings.ReplaceAll(strings.TrimSuffix(encode("# 設定\nFIRST_TOKEN\n", binary.BigEndian), "\n"), "\n", "\n+") + "\n",
			"ab\n# 設定\nFIRST_TOKEN\n",
		},
		"git diff --text, plain a=1\\n before LE CJK": {
			header + "@@ -10,1 +10,3 @@\n context\n+a=1\n+" + strings.TrimSuffix(encode("FIRST_TOKEN設定\n", binary.LittleEndian), "\x00"),
			"a=1\nFIRST_TOKEN設定\n",
		},
		"git diff --text, plain KEY= before LE": {
			header + "@@ -10,1 +10,2 @@\n context\n+KEY=" + strings.TrimSuffix(encode("FIRST_TOKEN\n", binary.LittleEndian), "\x00"),
			"KEY=FIRST_TOKEN\n",
		},
		"git diff --text, plain a=12 before BE": {
			header + "@@ -10,1 +10,2 @@\n context\n+a=12" + encode("FIRST_TOKEN\n", binary.BigEndian),
			"a=12FIRST_TOKEN\n",
		},
		"git diff --text, LE followed by plain suffix": {
			header + "@@ -10,1 +10,4 @@\n context\n+a=1\n+" + strings.TrimSuffix(encode("FIRST_TOKEN\n", binary.LittleEndian), "\x00") + "+\x00plain_after_text_line\n",
			"a=1\nFIRST_TOKEN\nplain_after_text_line\n",
		},
		"git diff --text, real LE context with plain suffix": {
			header + "@@ -1,2 +1,4 @@\n " + strings.TrimSuffix(encode("\ufeff# head\n", binary.LittleEndian), "\x00") +
				"+" + strings.TrimSuffix(encode("\nFIRST_TOKEN\n", binary.LittleEndian)[1:], "\x00") +
				"+\x00plain_after_text_line\n" +
				" " + encode("end\n", binary.LittleEndian),
			"FIRST_TOKEN\nplain_after_text_line\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got []sources.Fragment
			source := &GitDiff{Content: strings.NewReader(tc.patch)}
			require.NoError(t, source.Fragments(t.Context(), func(f sources.Fragment, err error) error {
				got = append(got, f)
				return err
			}))
			require.Len(t, got, 1)
			require.Equal(t, tc.raw, got[0].Raw)
			if strings.Contains(name, "line 1") {
				require.Equal(t, 1, got[0].StartLine)
			} else if strings.Contains(name, "real LE context with plain") {
				require.Equal(t, 2, got[0].StartLine)
			} else if strings.Contains(name, "real ") {
				require.Equal(t, 3, got[0].StartLine)
			} else {
				require.Equal(t, 11, got[0].StartLine)
			}
			require.Equal(t, "a.txt", got[0].Attr(sources.AttrPath))
			require.Equal(t, "Test User", got[0].Attr(sources.AttrGitAuthorName))
			require.Equal(t, "0123456789012345678901234567890123456789", got[0].Attr(sources.AttrGitSHA))
		})
	}
}

//nolint:exhaustruct // Fixtures specify only relevant fields.
func TestGitDiffRejectsColoredHeaders(t *testing.T) {
	patch := "\x1b[1mdiff --git a/secret b/secret\x1b[m\n\x1b[32m+SECRET\x1b[m\n"
	s := GitDiff{Content: strings.NewReader(patch)}
	err := s.Fragments(t.Context(), func(sources.Fragment, error) error {
		t.Fatal("colored input yielded a fragment")
		return nil
	})
	require.ErrorContains(t, err, "--no-color")
}
