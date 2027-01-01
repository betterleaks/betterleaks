//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/stretchr/testify/require"
)

// Test the edit script rather than mirroring the diff implementation: emitted
// text must refer to the stated destination lines, and everything not emitted
// must be an ordered subsequence of the parent. No possible addition is lost.
func checkLineAdditions(t *testing.T, src, dst string) {
	t.Helper()
	split := func(text string) []string {
		if text == "" {
			return nil
		}
		lines := strings.SplitAfter(text, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		return lines
	}
	current := split(dst)
	added := make([]bool, len(current))
	previousEnd := 0
	var differ lineDiffer
	err := differ.additions(t.Context(), src, dst, func(text string, line int) error {
		start := line - 1
		n := len(split(text))
		require.GreaterOrEqual(t, start, previousEnd)
		require.LessOrEqual(t, start+n, len(current))
		require.Equal(t, strings.Join(current[start:start+n], ""), text)
		for i := start; i < start+n; i++ {
			added[i] = true
		}
		previousEnd = start + n
		return nil
	})
	require.NoError(t, err)
	old := split(src)
	at := 0
	for i, text := range current {
		if added[i] {
			continue
		}
		for at < len(old) && old[at] != text {
			at++
		}
		require.Less(t, at, len(old), "retained line not found in ordered parent")
		at++
	}
}

func TestLineAdditions(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 27))
	words := []string{"one\n", "two\n", "two\n", "\n", "unicode-世界\n", "crlf\r\n"}
	for range 500 {
		var src, dst strings.Builder
		for range rng.IntN(60) {
			src.WriteString(words[rng.IntN(len(words))])
		}
		for range rng.IntN(60) {
			dst.WriteString(words[rng.IntN(len(words))])
		}
		checkLineAdditions(t, src.String(), dst.String())
		checkLineAdditions(t, strings.TrimSuffix(src.String(), "\n"), strings.TrimSuffix(dst.String(), "\n"))
	}
	// Large complete rewrites must not spend quadratic time on unmatched lines.
	var old, current strings.Builder
	for i := range 70000 {
		fmt.Fprintf(&old, "old-%d\n", i)
		fmt.Fprintf(&current, "new-%d\n", i)
	}
	checkLineAdditions(t, old.String(), current.String())
	// The final insertion must retain its original coordinate after matching
	// tens of thousands of shared tokens.
	var additions []string
	require.NoError(t, lineAdditions(t.Context(), old.String(), old.String()+"secret\n", func(raw string, line int) error {
		require.Equal(t, 70001, line)
		additions = append(additions, raw)
		return nil
	}))
	require.Equal(t, []string{"secret\n"}, additions)
	// Changes beyond the token limit are scanned whole rather than diffed.
	require.NoError(t, lineAdditions(t.Context(), strings.Repeat("x\n", 1_000_000), "", func(string, int) error { t.Fatal("an empty file yielded"); return nil }))
	additions = nil
	require.NoError(t, lineAdditions(t.Context(), strings.Repeat("x\n", 1_000_000), "y\nx\nz\n", func(raw string, line int) error {
		require.Equal(t, 1, line)
		additions = append(additions, raw)
		return nil
	}))
	require.Equal(t, []string{"y\nx\nz\n"}, additions)
	// Lines shared at both ends are trimmed first, so one edit to a file over
	// the limit is still diffed, at its original line.
	var big strings.Builder
	for i := range 1_000_000 {
		fmt.Fprintf(&big, "line-%d\n", i)
	}
	edited := strings.Replace(big.String(), "line-500000\n", "secret\n", 1)
	additions = nil
	require.NoError(t, lineAdditions(t.Context(), big.String(), edited, func(raw string, line int) error {
		require.Equal(t, 500001, line)
		additions = append(additions, raw)
		return nil
	}))
	require.Equal(t, []string{"secret\n"}, additions)
	stop := errors.New("stop")
	require.ErrorIs(t, lineAdditions(t.Context(), "old\n", "new\n", func(string, int) error { return stop }), stop)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, lineAdditions(ctx, "old\n", "new\n", func(string, int) error { t.Fatal("emit after cancel"); return nil }), context.Canceled)
}

// A blank line inside new text must not anchor the diff to one of the blank
// lines it replaces: that splits a private key into two fragments, neither of
// which matches a rule. ruby/ruby's c9dc0164 adds such a key.
func TestLineAdditionsKeepNewBlocksWhole(t *testing.T) {
	block := func(i int) string { return fmt.Sprintf("  def test_%d\n    check %d\n  end\n\n", i, i) }
	key := "  def test_encrypted\n    pem = <<~EOF\n    -----BEGIN EC PRIVATE KEY-----\n    Proc-Type: 4,ENCRYPTED\n" +
		"    DEK-Info: AES-128-CBC,85743EB6FAC9EA76\n\n    MHcCAQEEIIq3fN0QJkVfSZpXXbpl8rUn\n    -----END EC PRIVATE KEY-----\n    EOF\n"
	var old, current strings.Builder
	for i := range 40 {
		old.WriteString(block(i))
		switch {
		case i == 20:
			current.WriteString(key + "  end\n\n")
		case i < 20 || i > 23:
			current.WriteString(block(i))
		}
	}
	var additions []string
	require.NoError(t, lineAdditions(t.Context(), old.String(), current.String(), func(raw string, line int) error {
		require.Equal(t, 81, line)
		additions = append(additions, raw)
		return nil
	}))
	require.Equal(t, []string{key}, additions)
}

type diffCancelContext struct {
	context.Context
	onCheck func()
}

func (c diffCancelContext) Err() error {
	c.onCheck()
	return c.Context.Err()
}

func TestLineAdditionsCancelDuringPreprocessing(t *testing.T) {
	const padding = 2048
	const markerLine = padding + 1
	body := strings.Repeat("\n", padding) + "marker\n" + strings.Repeat("\n", padding)
	src, dst := "old-start\n"+body+"old-end\n", "new-start\n"+body+"new-end\n"
	for _, tc := range []struct {
		name       string
		started    func(*lineDiffer) bool
		unfinished func(*lineDiffer) bool
	}{
		{
			name:       "parent tokenization",
			started:    func(d *lineDiffer) bool { return d.lines.find("old-start\n") != 0 },
			unfinished: func(d *lineDiffer) bool { return d.old[markerLine] == 0 },
		},
		{
			name:       "destination tokenization",
			started:    func(d *lineDiffer) bool { return len(d.inNew) > 0 && d.inNew[0] > 0 },
			unfinished: func(d *lineDiffer) bool { return d.current[markerLine] == 0 },
		},
		{
			name: "parent pruning",
			started: func(d *lineDiffer) bool {
				return d.lines.find("\n") != 0 && d.old[0] == d.lines.find("\n")
			},
			unfinished: func(d *lineDiffer) bool { return d.old[markerLine] == d.lines.find("marker\n") },
		},
		{
			name:       "destination pruning",
			started:    func(d *lineDiffer) bool { return len(d.positions) > 0 && d.positions[0] > 0 },
			unfinished: func(d *lineDiffer) bool { return d.positions[markerLine] == 0 },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d lineDiffer
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var canceled, unfinished bool
			// Observe scratch progress only from Err, on the same goroutine as
			// the diff. Cancellation must be checked while the phase is still
			// running, not just after all its work. This avoids timing thresholds
			// and does not depend on the precise polling interval.
			observed := diffCancelContext{Context: ctx, onCheck: func() {
				if !canceled && tc.started(&d) {
					canceled, unfinished = true, tc.unfinished(&d)
					cancel()
				}
			}}
			err := d.additions(observed, src, dst, func(string, int) error {
				t.Fatal("emitted content after cancellation during preprocessing")
				return nil
			})
			require.ErrorIs(t, err, context.Canceled)
			require.True(t, canceled, "must reach the selected phase")
			require.True(t, unfinished, "must check cancellation before finishing the phase")
		})
	}
}

func FuzzLineAdditions(f *testing.F) {
	f.Add("old\ncommon\n", "new\ncommon\n")
	f.Add("", "no final newline")
	f.Add("a\nb\na\n", "b\na\nb\n")
	f.Fuzz(func(t *testing.T, old, current string) {
		if len(old)+len(current) > 8192 {
			t.Skip()
		}
		checkLineAdditions(t, old, current)
	})
}

func TestExpensiveDiffBudget(t *testing.T) {
	var src, dst strings.Builder
	// Every line exists in both versions, defeating unmatched-line pruning.
	// Reverse order also avoids the diff engine's half-match shortcut.
	const lines = 30000
	for i := range lines {
		fmt.Fprintf(&src, "line %d\n", i)
		fmt.Fprintf(&dst, "line %d\n", lines-1-i)
	}
	srcText, dstText := src.String(), dst.String()
	t.Run("budget", func(t *testing.T) {
		// An exhausted search scans the whole file instead of an approximate patch.
		// Use a zero budget rather than a sub-millisecond duration so coarse clocks
		// (e.g., Windows' ~15ms timer tick) cannot complete Patience before expiry.
		defer func(timeout time.Duration) { diffTimeout = timeout }(diffTimeout)
		diffTimeout = 0
		var additions []string
		require.NoError(t, lineAdditions(t.Context(), srcText, dstText, func(raw string, line int) error {
			require.Equal(t, 1, line)
			additions = append(additions, raw)
			return nil
		}))
		require.Len(t, additions, 1)
		require.True(t, additions[0] == dstText, "expected full destination (%d bytes), got %d bytes", len(dstText), len(additions[0]))
	})
	t.Run("budget-mid-search", func(t *testing.T) {
		// Expire the search deadline mid-loop on the same goroutine to exercise
		// partial-state cleanup and full-file fallback without relying on wall clock.
		var d lineDiffer
		var expired bool
		ctx := diffCancelContext{Context: t.Context(), onCheck: func() {
			if !expired && d.search.ctx != nil && len(d.search.posA) > 1 && d.search.posA[1] != 0 {
				expired = true
				d.search.deadline = time.Now().Add(-time.Second)
			}
		}}
		var additions []string
		require.NoError(t, d.additions(ctx, srcText, dstText, func(raw string, line int) error {
			require.Equal(t, 1, line)
			additions = append(additions, raw)
			return nil
		}))
		require.True(t, expired, "must expire deadline during search")
		require.Len(t, additions, 1)
		require.True(t, additions[0] == dstText, "expected full destination (%d bytes), got %d bytes", len(dstText), len(additions[0]))
		// Verify the lineDiffer remains reusable after mid-search cleanup.
		var reused []lineRun
		require.NoError(t, d.additions(t.Context(), "a\nb\n", "a\nc\nb\n", func(raw string, line int) error {
			reused = append(reused, lineRun{raw: raw, line: line})
			return nil
		}))
		require.Equal(t, []lineRun{{raw: "c\n", line: 2}}, reused)
	})
	for _, cancelDuringSearch := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%v", cancelDuringSearch), func(t *testing.T) {
			// An earlier caller deadline shortens the search; cancellation is
			// reported rather than scanning the whole file.
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			var d lineDiffer
			if cancelDuringSearch {
				ctx = diffCancelContext{Context: ctx, onCheck: func() {
					if d.search.ctx != nil {
						cancel()
					}
				}}
			}
			started := time.Now()
			var added int
			var whole bool
			err := d.additions(ctx, src.String(), dst.String(), func(raw string, _ int) error {
				added += strings.Count(raw, "\n")
				whole = raw == dst.String()
				return nil
			})
			switch {
			case cancelDuringSearch:
				require.ErrorIs(t, err, context.Canceled)
			case err != nil:
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case !whole:
				// A completed search preserves exactly one of the distinct
				// reversed lines. An exhausted one emits the whole change.
				require.Equal(t, lines-1, added)
			}
			require.Less(t, time.Since(started), 5*time.Second)
		})
	}
}

func lineAdditions(ctx context.Context, src, dst string, emit func(string, int) error) error {
	var d lineDiffer
	return d.additions(ctx, src, dst, emit)
}

func collectAdditions(t *testing.T, src, dst string) []lineRun {
	t.Helper()
	var got []lineRun
	require.NoError(t, lineAdditions(t.Context(), src, dst, func(raw string, line int) error {
		got = append(got, lineRun{raw: raw, line: line})
		return nil
	}))
	return got
}

func TestLineAdditionsPEMPrivateKeyExpansion(t *testing.T) {
	oldBody := "OLD_KEY_LINE_1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" +
		"OLD_KEY_LINE_2_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n"
	newBody := "NEW_KEY_LINE_1_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\n" +
		"NEW_KEY_LINE_2_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD\n"

	// Case 1: In-place rotation under unchanged BEGIN/END across key types and formats.
	for _, tc := range []struct {
		name   string
		prefix string
		begin  string
		old    string
		new    string
		end    string
		suffix string
		line   int
	}{
		{
			name:   "RSA",
			prefix: "# header\nline2\n",
			begin:  "-----BEGIN RSA PRIVATE KEY-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----END RSA PRIVATE KEY-----\n",
			suffix: "# footer\n",
			line:   3,
		},
		{
			name:   "EC",
			prefix: "a\n",
			begin:  "-----BEGIN EC PRIVATE KEY-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----END EC PRIVATE KEY-----\n",
			suffix: "z\n",
			line:   2,
		},
		{
			name:   "PKCS8",
			prefix: "",
			begin:  "-----BEGIN PRIVATE KEY-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----END PRIVATE KEY-----\n",
			suffix: "",
			line:   1,
		},
		{
			name:   "OpenSSH",
			prefix: "before\n",
			begin:  "-----BEGIN OPENSSH PRIVATE KEY-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----END OPENSSH PRIVATE KEY-----\n",
			suffix: "after\n",
			line:   2,
		},
		{
			name:   "PGP block",
			prefix: "before\n",
			begin:  "-----BEGIN PGP PRIVATE KEY BLOCK-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----END PGP PRIVATE KEY BLOCK-----\n",
			suffix: "after\n",
			line:   2,
		},
		{
			name:   "lowercase header",
			prefix: "before\n",
			begin:  "-----begin rsa private key-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "-----end rsa private key-----\n",
			suffix: "after\n",
			line:   2,
		},
		{
			name:   "placeholder to real",
			prefix: "config:\n",
			begin:  "-----BEGIN PRIVATE KEY-----\n",
			old:    "REPLACE_ME\n",
			new:    newBody,
			end:    "-----END PRIVATE KEY-----\n",
			suffix: "done: true\n",
			line:   2,
		},
		{
			name:   "empty template insertion",
			prefix: "config:\n",
			begin:  "-----BEGIN PRIVATE KEY-----\n",
			old:    "",
			new:    newBody,
			end:    "-----END PRIVATE KEY-----\n",
			suffix: "done: true\n",
			line:   2,
		},
		{
			name:   "single line body replacement",
			prefix: "header\n",
			begin:  "-----BEGIN PRIVATE KEY-----\n",
			old:    "OLD_SINGLE_LINE_BODY_01234567890123456789012345678901234567890123456\n",
			new:    "NEW_SINGLE_LINE_BODY_98765432109876543210987654321098765432109876543\n",
			end:    "-----END PRIVATE KEY-----\n",
			suffix: "footer\n",
			line:   2,
		},
		{
			name:   "indented YAML",
			prefix: "secrets:\n  tls_key: |\n",
			begin:  "    -----BEGIN EC PRIVATE KEY-----\n",
			old:    "    " + strings.ReplaceAll(oldBody, "\n", "\n    ")[:len(oldBody)+4],
			new:    "    NEW_LINE_1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n    NEW_LINE_2_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n",
			end:    "    -----END EC PRIVATE KEY-----\n",
			suffix: "  other: ok\n",
			line:   3,
		},
		{
			name:   "quoted heredoc",
			prefix: "pem = <<~EOF\n",
			begin:  "  \"-----BEGIN RSA PRIVATE KEY-----\n",
			old:    oldBody,
			new:    newBody,
			end:    "  -----END RSA PRIVATE KEY-----\"\n",
			suffix: "EOF\n",
			line:   2,
		},
		{
			name:   "CRLF line endings",
			prefix: "top\r\n",
			begin:  "-----BEGIN RSA PRIVATE KEY-----\r\n",
			old:    "OLD_CRLF_LINE_1\r\nOLD_CRLF_LINE_2\r\n",
			new:    "NEW_CRLF_LINE_1\r\nNEW_CRLF_LINE_2\r\n",
			end:    "-----END RSA PRIVATE KEY-----\r\n",
			suffix: "bottom\r\n",
			line:   2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.prefix + tc.begin + tc.old + tc.end + tc.suffix
			dst := tc.prefix + tc.begin + tc.new + tc.end + tc.suffix
			got := collectAdditions(t, src, dst)
			require.Equal(t, []lineRun{{raw: tc.begin + tc.new + tc.end, line: tc.line}}, got)
			checkLineAdditions(t, src, dst)
		})
	}

	t.Run("touch BEGIN without END expands forward", func(t *testing.T) {
		src := "top\n-----BEGIN PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\nbottom\n"
		dst := "top\n-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\nbottom\n"
		got := collectAdditions(t, src, dst)
		require.Equal(t, []lineRun{{raw: "-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\n", line: 2}}, got)
	})

	t.Run("touch END without BEGIN expands backward", func(t *testing.T) {
		src := "top\n-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END PRIVATE KEY-----\nbottom\n"
		dst := "top\n-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\nbottom\n"
		got := collectAdditions(t, src, dst)
		require.Equal(t, []lineRun{{raw: "-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\n", line: 2}}, got)
	})

	t.Run("multi-hunk inside one key merges into one fragment", func(t *testing.T) {
		src := "a\n-----BEGIN RSA PRIVATE KEY-----\nL1_OLD\nL2_SAME\nL3_SAME\nL4_SAME\nL5_OLD\n-----END RSA PRIVATE KEY-----\nz\n"
		dst := "a\n-----BEGIN RSA PRIVATE KEY-----\nL1_NEW\nL2_SAME\nL3_SAME\nL4_SAME\nL5_NEW\n-----END RSA PRIVATE KEY-----\nz\n"
		got := collectAdditions(t, src, dst)
		want := "-----BEGIN RSA PRIVATE KEY-----\nL1_NEW\nL2_SAME\nL3_SAME\nL4_SAME\nL5_NEW\n-----END RSA PRIVATE KEY-----\n"
		require.Equal(t, []lineRun{{raw: want, line: 2}}, got)
		checkLineAdditions(t, src, dst)
	})

	t.Run("stack-merge when later hunk expands across earlier unexpanded hunk", func(t *testing.T) {
		// Key body slightly exceeds pemExpandWindow (16 KiB): hunk 1 near top
		// cannot see END within 16 KiB, while hunk 2 near middle sees both BEGIN
		// and END within 16 KiB and must swallow hunk 1 from BEGIN..END.
		padLine := strings.Repeat("A", 64) + "\n"
		padMid := strings.Repeat(padLine, 160)  // ~10.4 KiB
		padTail := strings.Repeat(padLine, 100) // ~6.5 KiB (total > 16 KiB)
		begin := "-----BEGIN RSA PRIVATE KEY-----\n"
		end := "-----END RSA PRIVATE KEY-----\n"
		src := "hdr\n" + begin + "HUNK1_OLD\n" + padMid + "HUNK2_OLD\n" + padTail + end + "ftr\n"
		dst := "hdr\n" + begin + "HUNK1_NEW\n" + padMid + "HUNK2_NEW\n" + padTail + end + "ftr\n"
		got := collectAdditions(t, src, dst)
		require.Equal(t, []lineRun{{raw: begin + "HUNK1_NEW\n" + padMid + "HUNK2_NEW\n" + padTail + end, line: 2}}, got)
		checkLineAdditions(t, src, dst)
	})

	// Negative tests: MUST NOT expand (zero false positives on untouched keys or non-private PEMs).
	key1 := "-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END RSA PRIVATE KEY-----\n"
	key2 := "-----BEGIN EC PRIVATE KEY-----\n" + newBody + "-----END EC PRIVATE KEY-----\n"
	for _, tc := range []struct {
		name string
		src  string
		dst  string
		want []lineRun
	}{
		{
			name: "edit right above BEGIN",
			src:  "old_above\n" + key1 + "below\n",
			dst:  "new_above\n" + key1 + "below\n",
			want: []lineRun{{raw: "new_above\n", line: 1}},
		},
		{
			name: "edit right below END",
			src:  "above\n" + key1 + "old_below\n",
			dst:  "above\n" + key1 + "new_below\n",
			want: []lineRun{{raw: "new_below\n", line: 6}},
		},
		{
			name: "edit between two untouched keys",
			src:  key1 + "old_between\n" + key2,
			dst:  key1 + "new_between\n" + key2,
			want: []lineRun{{raw: "new_between\n", line: 5}},
		},
		{
			name: "PUBLIC KEY must not expand",
			src:  "-----BEGIN PUBLIC KEY-----\n" + oldBody + "-----END PUBLIC KEY-----\n",
			dst:  "-----BEGIN PUBLIC KEY-----\n" + newBody + "-----END PUBLIC KEY-----\n",
			want: []lineRun{{raw: newBody, line: 2}},
		},
		{
			name: "RSA PUBLIC KEY must not expand",
			src:  "-----BEGIN RSA PUBLIC KEY-----\n" + oldBody + "-----END RSA PUBLIC KEY-----\n",
			dst:  "-----BEGIN RSA PUBLIC KEY-----\n" + newBody + "-----END RSA PUBLIC KEY-----\n",
			want: []lineRun{{raw: newBody, line: 2}},
		},
		{
			name: "CERTIFICATE must not expand",
			src:  "-----BEGIN CERTIFICATE-----\n" + oldBody + "-----END CERTIFICATE-----\n",
			dst:  "-----BEGIN CERTIFICATE-----\n" + newBody + "-----END CERTIFICATE-----\n",
			want: []lineRun{{raw: newBody, line: 2}},
		},
		{
			name: "unclosed BEGIN prose before normal edit and later key",
			src:  "# mentions -----BEGIN PRIVATE KEY----- in docs\nold_code\n" + key1,
			dst:  "# mentions -----BEGIN PRIVATE KEY----- in docs\nnew_code\n" + key1,
			want: []lineRun{{raw: "new_code\n", line: 2}},
		},
		{
			name: "unclosed BEGIN prose before edit and END PUBLIC KEY must not expand",
			src:  "# mentions -----BEGIN RSA PRIVATE KEY----- in docs\nold_code\n-----END PUBLIC KEY-----\n",
			dst:  "# mentions -----BEGIN RSA PRIVATE KEY----- in docs\nnew_code\n-----END PUBLIC KEY-----\n",
			want: []lineRun{{raw: "new_code\n", line: 2}},
		},
		{
			name: "unclosed BEGIN prose before edit and END PGP PUBLIC KEY BLOCK must not expand",
			src:  "# mentions -----BEGIN PGP PRIVATE KEY BLOCK----- in docs\nold_code\n-----END PGP PUBLIC KEY BLOCK-----\n",
			dst:  "# mentions -----BEGIN PGP PRIVATE KEY BLOCK----- in docs\nnew_code\n-----END PGP PUBLIC KEY BLOCK-----\n",
			want: []lineRun{{raw: "new_code\n", line: 2}},
		},
		{
			name: "dash banners do not confuse scanner",
			src:  strings.Repeat("-", 60) + "\nold1\n" + strings.Repeat("-", 60) + "\nold2\n",
			dst:  strings.Repeat("-", 60) + "\nnew1\n" + strings.Repeat("-", 60) + "\nnew2\n",
			want: []lineRun{{raw: "new1\n", line: 2}, {raw: "new2\n", line: 4}},
		},
		{
			name: "Go code between BEGIN and END string constants must not expand",
			src:  "const begin = \"-----BEGIN PRIVATE KEY-----\"\nfunc helper(x int) int {\n\treturn x + 1\n}\nconst end = \"-----END PRIVATE KEY-----\"\n",
			dst:  "const begin = \"-----BEGIN PRIVATE KEY-----\"\nfunc helper(x int) int {\n\treturn x + 2\n}\nconst end = \"-----END PRIVATE KEY-----\"\n",
			want: []lineRun{{raw: "\treturn x + 2\n", line: 3}},
		},
		{
			name: "Python code between BEGIN and END string constants must not expand",
			src:  "BEGIN = '-----BEGIN PRIVATE KEY-----'\ndef helper(value):\n    return value + 1\nEND = '-----END PRIVATE KEY-----'\n",
			dst:  "BEGIN = '-----BEGIN PRIVATE KEY-----'\ndef helper(value):\n    return value + 2\nEND = '-----END PRIVATE KEY-----'\n",
			want: []lineRun{{raw: "    return value + 2\n", line: 3}},
		},
		{
			name: "Go code with long camelCase identifier between BEGIN and END must not expand",
			src:  "const b = \"-----BEGIN PRIVATE KEY-----\"\nfunc parseCertificatePrivateKeyHeaderBlock(x int) int {\n\treturn x + 1\n}\nconst e = \"-----END PRIVATE KEY-----\"\n",
			dst:  "const b = \"-----BEGIN PRIVATE KEY-----\"\nfunc parseCertificatePrivateKeyHeaderBlock(x int) int {\n\treturn x + 2\n}\nconst e = \"-----END PRIVATE KEY-----\"\n",
			want: []lineRun{{raw: "\treturn x + 2\n", line: 3}},
		},
		{
			name: "mismatched BEGIN and END key types must not expand",
			src:  "-----BEGIN RSA PRIVATE KEY-----\n" + oldBody + "-----END EC PRIVATE KEY-----\n",
			dst:  "-----BEGIN RSA PRIVATE KEY-----\n" + newBody + "-----END EC PRIVATE KEY-----\n",
			want: []lineRun{{raw: newBody, line: 2}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, collectAdditions(t, tc.src, tc.dst))
			checkLineAdditions(t, tc.src, tc.dst)
		})
	}

	t.Run("rotated PEM keys expand across all common wrapper formats", func(t *testing.T) {
		oldLines := []string{
			"MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw0vJ8K1aB2cD3",
			"eF4gH5iJ6kL7mN8oP9qR0sT1uV2wX3yZ4aB5cD6eF7gH8iJ9kL0mN1oP2qR3sT4u",
			"V5wX6yZ7aB8cD9eF0gH1iJ2k==",
		}
		newLines := []string{
			"MIIEpQIBAAKCAQEAn6/O8li+SX4m98LLYt/PKSzEmQ++ZBD7Loh9P13f4yQ92EF3",
			"yxR5MsXFu9PRsrYQA7/4UTPHiC4y2sAVCBg4C2yyBpUEtMQjyCESi6Y9aB1cD2eF",
			"Ks14IReLcYgADhoXk56ZzXI=",
		}
		wrap := func(prefix, suffix string, lines []string) string {
			var b strings.Builder
			b.WriteString(prefix + "-----BEGIN RSA PRIVATE KEY-----" + suffix + "\n")
			for _, l := range lines {
				b.WriteString(prefix + l + suffix + "\n")
			}
			b.WriteString(prefix + "-----END RSA PRIVATE KEY-----" + suffix + "\n")
			return b.String()
		}
		for _, tc := range []struct {
			name   string
			prefix string
			suffix string
		}{
			{"raw", "", ""},
			{"indented YAML", "    ", ""},
			{"C strings", "\"", "\\n\""},
			{"Markdown blockquote", "> ", ""},
			{"YAML quoted list", "- \"", "\""},
			{"Python bytes", "b\"", "\\n\""},
			{"PHP concat", "\"", "\\n\" ."},
			{"semicolon comments", "; ", ""},
			{"SQL double-dash comments", "-- ", ""},
			{"concat assignment", "key += \"", "\\n\""},
			{"Scala stripMargin", "  |", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				src := "header\n" + wrap(tc.prefix, tc.suffix, oldLines) + "footer\n"
				dst := "header\n" + wrap(tc.prefix, tc.suffix, newLines) + "footer\n"
				got := collectAdditions(t, src, dst)
				require.Equal(t, []lineRun{{raw: wrap(tc.prefix, tc.suffix, newLines), line: 2}}, got)
				checkLineAdditions(t, src, dst)
			})
		}

		// Encrypted PEM armor and single-line escaped PEM must also expand.
		encSrc := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n" + strings.Join(oldLines, "\n") + "\n-----END RSA PRIVATE KEY-----\n"
		encDst := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n" + strings.Join(newLines, "\n") + "\n-----END RSA PRIVATE KEY-----\n"
		require.Equal(t, []lineRun{{raw: encDst, line: 1}}, collectAdditions(t, encSrc, encDst))

		require.True(t, looksLikePEMBody("\\n"+strings.Join(newLines, "\\n")+"\\n"))
	})

	t.Run("dash-heavy multi-hunk file stays linear and honors cancellation", func(t *testing.T) {
		// 20,000 separate changed lines interleaved with "-----" lines would
		// rescan 320 MiB in O(hunks * 16 KiB) without a monotonic cursor.
		const n = 20000
		var src, dst strings.Builder
		src.Grow(n * 32)
		dst.Grow(n * 32)
		for i := range n {
			fmt.Fprintf(&src, "----- divider %d -----\nold-%d\n", i, i)
			fmt.Fprintf(&dst, "----- divider %d -----\nnew-%d\n", i, i)
		}
		started := time.Now()
		count := 0
		require.NoError(t, lineAdditions(t.Context(), src.String(), dst.String(), func(string, int) error {
			count++
			return nil
		}))
		require.Equal(t, n, count)
		require.Less(t, time.Since(started), 2*time.Second)

		// Cancellation inside emitPartialRanges must stop before emitting.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		checks := 0
		observed := diffCancelContext{Context: ctx, onCheck: func() {
			checks++
			if checks == 4 {
				cancel()
			}
		}}
		ranges := make([]byteRange, n)
		pos := 0
		whole := dst.String()
		for i := range n {
			divEnd := lineEnd(whole, pos)
			valEnd := lineEnd(whole, divEnd)
			ranges[i] = byteRange{start: divEnd, end: valEnd}
			pos = valEnd
		}
		err := emitPartialRanges(observed, whole, ranges, func(string, int) error {
			t.Fatal("must not emit after cancellation during PEM scan")
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("large diff releases scratch buffers before emit", func(t *testing.T) {
		const n = 13000
		var src, dst strings.Builder
		for i := range n {
			fmt.Fprintf(&src, "same-%d\n", i)
			fmt.Fprintf(&dst, "same-%d\n", i)
		}
		src.WriteString("tail-old\n")
		dst.WriteString("tail-new\n")
		// Force >12,288 lines inside trimmed middle by differing at line 0 and end.
		sStr := "head-old\n" + src.String()
		dStr := "head-new\n" + dst.String()
		var d lineDiffer
		emitted := false
		require.NoError(t, d.additions(t.Context(), sStr, dStr, func(string, int) error {
			emitted = true
			require.Nil(t, d.classes, "large diff scratch buffers must be released before emit")
			require.Nil(t, d.old)
			require.Nil(t, d.starts)
			return nil
		}))
		require.True(t, emitted)
	})
}

func TestLineAdditionsBoundedMyers(t *testing.T) {
	// Zero unique lines and edit distance > 2*maxMyersD: Patience finds no
	// anchors and bounded Myers must finish rapidly while remaining sound.
	var src, dst strings.Builder
	for i := range 2500 {
		fmt.Fprintf(&src, "dup-%d\ndup-%d\n", i%5, i%5)
		fmt.Fprintf(&dst, "dup-%d\ndup-%d\n", (i+2)%5, (i+3)%5)
	}
	started := time.Now()
	checkLineAdditions(t, src.String(), dst.String())
	require.Less(t, time.Since(started), 2*time.Second)
}

// A binary predecessor shares no lines with the new text, so all of it is new.
func TestBinaryToText(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "creds.env", "abc\x00def\n", "binary")
	commitFile(t, repo, "creds.env", "TOKEN_AFTER_BINARY\n", "text")
	fs := collect(t, &Source{RepoPath: repo})
	require.Equal(t, map[string]string{"TOKEN_AFTER_BINARY\n": "creds.env:1"}, textOccurrences(fs))
}

func TestBinaryArchiveMembersAreNotSkipped(t *testing.T) {
	content := "\x00TOKEN_BINARY_MEMBER\x00\n"
	archive := makeZip(t, map[string]string{"secret.bin": content})
	objects := newObjectCache(1 << 20)
	to := &storedObject{id: gitobj.NewHash(strings.Repeat("2", 40)), kind: gitobj.BlobObject, raw: archive}
	objects.Put(to)
	w := worker{source: &Source{MaxArchiveDepth: 1, MaxBlobBytes: 1 << 20}, store: &objectStorage{ctx: t.Context(), objects: objects}}
	change := &gitobj.Change{
		From: gitobj.ChangeEntry{Name: "archive.zip", TreeEntry: gitobj.TreeEntry{Hash: gitobj.NewHash(strings.Repeat("1", 40)), Mode: filemode.Regular}},
		To:   gitobj.ChangeEntry{Name: "archive.zip", TreeEntry: gitobj.TreeEntry{Hash: to.id, Mode: filemode.Regular}},
	}
	for _, commit := range []string{"first-commit", "second-commit"} {
		var got []sources.Fragment
		attrs := map[string]string{sources.AttrGitSHA: commit, sources.AttrPath: "archive.zip"}
		yield := func(f sources.Fragment, err error) error {
			require.NoError(t, err)
			got = append(got, f)
			return nil
		}
		require.NoError(t, w.change(t.Context(), change, attrs, false, yield))
		require.Len(t, got, 1)
		require.Equal(t, content, got[0].Raw)
		require.Equal(t, commit, got[0].Attr(sources.AttrGitSHA))
		require.Equal(t, "archive.zip!secret.bin", got[0].Attr(sources.AttrPath))
	}
}

func TestArchiveIdentifiedByContent(t *testing.T) {
	content := "\x00TOKEN_BINARY_MEMBER\x00\n"
	archive := makeZip(t, map[string]string{"secret.bin": content})
	objects := newObjectCache(1 << 20)
	blob := &storedObject{id: gitobj.NewHash(strings.Repeat("3", 40)), kind: gitobj.BlobObject, raw: archive}
	objects.Put(blob)
	entry := gitobj.ChangeEntry{Name: "bundle.jar", TreeEntry: gitobj.TreeEntry{Hash: blob.id, Mode: filemode.Regular}}
	for _, depth := range []int{0, 1} {
		w := worker{source: &Source{MaxArchiveDepth: depth, MaxBlobBytes: 1 << 20}, store: &objectStorage{ctx: t.Context(), objects: objects}}
		var got []sources.Fragment
		yield := func(f sources.Fragment, err error) error {
			require.NoError(t, err)
			got = append(got, f)
			return nil
		}
		require.NoError(t, w.change(t.Context(), &gitobj.Change{To: entry}, map[string]string{sources.AttrPath: "bundle.jar"}, false, yield))
		if depth == 0 {
			require.Empty(t, got)
			continue
		}
		require.Len(t, got, 1)
		require.Equal(t, content, got[0].Raw)
		require.Equal(t, "bundle.jar!secret.bin", got[0].Attr(sources.AttrPath))
	}
}

func TestRotatedPEMPrivateKeyInGitHistory(t *testing.T) {
	repo := initRepo(t)
	begin := "-----BEGIN RSA PRIVATE KEY-----\n"
	end := "-----END RSA PRIVATE KEY-----\n"
	keyBody := func(tag byte) string {
		return strings.Repeat(string(tag), 64) + "\n" + strings.Repeat(string(tag+1), 64) + "\n"
	}
	header := "# cert config\nenv: prod\n# key below\n"
	footer := "# end of file\n"

	commitFile(t, repo, "certs/key.pem", header+begin+keyBody('A')+end+footer, "add key")
	rotated := begin + keyBody('C') + end
	c2 := commitFile(t, repo, "certs/key.pem", header+rotated+footer, "rotate key")
	c2Blob := gitFixture(t, repo, "rev-parse", c2+":certs/key.pem")
	c3 := commitFile(t, repo, "certs/key.pem", "# cert config\nenv: prod\n# key comment updated\n"+rotated+"# footer updated\n", "edit comments only")
	multiBody := strings.Repeat("E", 64) + "\n" + strings.Repeat("D", 64) + "\n" + strings.Repeat("F", 64) + "\n"
	c4 := commitFile(t, repo, "certs/key.pem", "# cert config\nenv: prod\n# key comment updated\n"+begin+multiBody+end+"# footer updated\n", "multi-hunk body edit")

	byCommit := make(map[string][]sources.Fragment)
	for _, f := range collect(t, &Source{RepoPath: repo}) {
		byCommit[f.Attr(sources.AttrGitSHA)] = append(byCommit[f.Attr(sources.AttrGitSHA)], f)
	}

	require.Len(t, byCommit[c2], 1)
	require.Equal(t, rotated, byCommit[c2][0].Raw)
	require.Equal(t, 4, byCommit[c2][0].StartLine)
	require.Equal(t, c2Blob, byCommit[c2][0].Attr(sources.AttrGitBlobSHA))

	for _, f := range byCommit[c3] {
		require.NotContains(t, f.Raw, "BEGIN RSA PRIVATE KEY")
		require.NotContains(t, f.Raw, strings.Repeat("C", 32))
	}

	require.Len(t, byCommit[c4], 1)
	require.Equal(t, begin+multiBody+end, byCommit[c4][0].Raw)
	require.Equal(t, 4, byCommit[c4][0].StartLine)

	t.Run("merge-edits", func(t *testing.T) {
		mRepo := initRepo(t)
		base := commitFile(t, mRepo, "key.pem", "top\n"+begin+keyBody('A')+end+"side: base\n", "base")
		gitFixture(t, mRepo, "checkout", "-qb", "branch-a", base)
		commitFile(t, mRepo, "key.pem", "top\n"+begin+keyBody('C')+end+"side: ours\n", "rotate a")
		gitFixture(t, mRepo, "checkout", "-qb", "branch-b", base)
		commitFile(t, mRepo, "key.pem", "top\n"+begin+keyBody('E')+end+"side: theirs\n", "rotate b")

		gitFixture(t, mRepo, "checkout", "-qb", "merge-untouched", "branch-a")
		cmd := exec.Command("git", "-C", mRepo, "merge", "--no-commit", "branch-b")
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
		_ = cmd.Run()
		require.NoError(t, os.WriteFile(filepath.Join(mRepo, "key.pem"), []byte("top\n"+begin+keyBody('C')+end+"side: resolved\n"), 0600))
		gitFixture(t, mRepo, "add", "key.pem")
		gitFixture(t, mRepo, "commit", "-qm", "merge keep a")
		mUntouched := gitFixture(t, mRepo, "rev-parse", "HEAD")

		fs := collect(t, &Source{RepoPath: mRepo, Commits: []string{mUntouched}, Include: []string{"merge-edits"}})
		require.Len(t, fs, 1)
		require.Equal(t, "side: resolved\n", fs[0].Raw)
		require.Equal(t, 6, fs[0].StartLine)

		gitFixture(t, mRepo, "checkout", "-qb", "merge-rotated", "branch-a")
		cmd = exec.Command("git", "-C", mRepo, "merge", "--no-commit", "branch-b")
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
		_ = cmd.Run()
		key3 := begin + keyBody('G') + end
		require.NoError(t, os.WriteFile(filepath.Join(mRepo, "key.pem"), []byte("top\n"+key3+"side: ours\n"), 0600))
		gitFixture(t, mRepo, "add", "key.pem")
		gitFixture(t, mRepo, "commit", "-qm", "merge new key")
		mRotated := gitFixture(t, mRepo, "rev-parse", "HEAD")

		fs = collect(t, &Source{RepoPath: mRepo, Commits: []string{mRotated}, Include: []string{"merge-edits"}})
		require.Len(t, fs, 1)
		require.Equal(t, key3, fs[0].Raw)
		require.Equal(t, 2, fs[0].StartLine)
	})
}
