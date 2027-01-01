package gitpatch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/gitdiff"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// GitDiff scans additions from a caller-supplied git log -p or git diff stream.
// It never opens a repository or executes Git. Binary patches contain no
// scannable file content and are skipped. The caller owns and closes Content.
// As with sources.Reader, cancellation cannot interrupt an arbitrary blocked Read.
type GitDiff struct {
	Content    io.Reader
	Attributes map[string]string
	Prefilter  sources.PrefilterFunc
}

func (s *GitDiff) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	if s.Content == nil {
		return errors.New("git diff source requires input")
	}
	return readGitPatch(ctx, s.Content, func(file *gitdiff.File) (gitHunkFunc, error) {
		if file.IsDelete || file.IsBinary {
			return nil, nil
		}
		attrs := map[string]string{sources.AttrPath: file.NewName, sources.AttrResource: sources.ResourceGitPatchContent}
		if p := file.PatchHeader; p != nil {
			attrs[sources.AttrGitSHA], attrs[sources.AttrGitMessage] = p.SHA, p.Message()
			if !p.AuthorDate.IsZero() {
				attrs[sources.AttrGitDate] = p.AuthorDate.UTC().Format(time.RFC3339)
			}
			if p.Author != nil {
				attrs[sources.AttrGitAuthorName], attrs[sources.AttrGitAuthorEmail] = p.Author.Name, p.Author.Email
			}
		}
		maps.Copy(attrs, s.Attributes)
		if s.Prefilter != nil && s.Prefilter(attrs) {
			return nil, nil
		}
		return func(raw string, line int, order codec.PatchOrder) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return yield(sources.Fragment{Raw: codec.DecodeUTF16Patch(raw, line, order), StartLine: line, StartColumnOffset: 0, Attributes: attrs}, nil)
		}, nil
	})
}

// gitHunkFunc accepts the added text of one hunk. Keeping hunk boundaries
// preserves multiline rules, decoding, and component proximity semantics.
type gitHunkFunc func(raw string, startLine int, order codec.PatchOrder) error

// readGitPatch retains only the additions in the current hunk. The header
// callback runs before reading content and can return nil to discard a file.
// Header parsing stays with gitdiff for its quoted paths and metadata support;
// the hot path borrows reader buffers instead of allocating one object per line.
func readGitPatch(ctx context.Context, input io.Reader, header func(*gitdiff.File) (gitHunkFunc, error)) error {
	r := bufio.NewReaderSize(input, 64*1024)
	// PowerShell's > writes the whole patch as UTF-16. It starts with a byte-order
	// mark or, if a program removed that, with ASCII.
	start, err := r.Peek(2)
	if err != nil && err != io.EOF {
		return err
	}
	if bytes.IndexByte(start, 0) >= 0 || len(start) >= 2 && (start[0] == 0xff && start[1] == 0xfe || start[0] == 0xfe && start[1] == 0xff) {
		//nolint:exhaustruct // The other fields are state.
		r = bufio.NewReaderSize(&codec.UTF16Reader{Source: r}, 64*1024)
	}
	var preamble, fileHeader strings.Builder
	var content bytes.Buffer
	patch := &gitdiff.PatchHeader{}
	var consume gitHunkFunc
	var fileOrder codec.PatchOrder
	var pending string
	var binaryPayload bool
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := pending
		pending = ""
		if line == "" {
			var err error
			line, err = r.ReadString('\n')
			if err != nil && err != io.EOF {
				return err
			}
			if line == "" {
				return nil
			}
		}
		if strings.HasPrefix(line, "\x1b[") {
			return errors.New("colored Git patches are unsupported; pass --no-color to the Git producer")
		}
		switch {
		case strings.HasPrefix(line, "diff --cc "), strings.HasPrefix(line, "diff --combined "):
			return errors.New("unsupported Git combined diff; use --diff-merges=first-parent or --diff-merges=separate")
		case strings.HasPrefix(line, "diff --git "):
			if strings.Contains(preamble.String(), "commit") {
				// Match gitdiff's handling of custom pretty formats: unrecognized
				// commit headers leave metadata unset.
				patch, _ = gitdiff.ParsePatchHeader(unixLines(preamble.String()))
			}
			preamble.Reset()
			fileHeader.Reset()
			fileHeader.WriteString(line)
			for {
				next, err := r.ReadString('\n')
				if err != nil && err != io.EOF {
					return err
				}
				if !gitFileHeaderLine(next) {
					pending = next
					break
				}
				fileHeader.WriteString(next)
			}
			file, err := parseGitScanHeader(fileHeader.String())
			if err != nil {
				return err
			}
			file.PatchHeader = patch
			file.IsBinary = strings.HasPrefix(pending, "Binary files ") || strings.HasPrefix(pending, "GIT binary patch")
			binaryPayload = file.IsBinary
			fileOrder = codec.PatchOrderUnknown
			consume, err = header(file)
			if err != nil {
				return err
			}
		case strings.HasPrefix(line, "@@ -"):
			oldStart, oldLines, newStart, newLines, err := gitHunkRange(line)
			if err != nil {
				return err
			}
			content.Reset()
			if err := readGitHunk(ctx, r, oldStart, oldLines, newStart, newLines, consume, &fileOrder, &content); err != nil {
				return err
			}
			// Do not retain an unusually large hunk for the rest of history.
			if content.Cap() > 1024*1024 {
				content = bytes.Buffer{}
			}
		case strings.HasPrefix(line, "commit"):
			binaryPayload = false
			preamble.Reset()
			preamble.WriteString(line)
		case strings.HasPrefix(line, "From "), strings.HasPrefix(line, "From:"):
			binaryPayload = false
			preamble.WriteString(line)
		default:
			// Preserve custom pretty-format preambles, without retaining
			// potentially large binary-patch payloads.
			if !binaryPayload {
				preamble.WriteString(line)
			}
		}
	}
}

func gitFileHeaderLine(line string) bool {
	for _, prefix := range []string{
		"--- ", "+++ ", "old mode ", "new mode ", "deleted file mode ",
		"new file mode ", "copy from ", "copy to ", "rename old ", "rename new ",
		"rename from ", "rename to ", "similarity index ", "dissimilarity index ", "index ",
	} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func parseGitScanHeader(header string) (*gitdiff.File, error) {
	// gitdiff mistakes a closing quote after an escaped backslash for an
	// escaped quote. Git always C-quotes backslashes in these filename fields;
	// the equivalent octal escape avoids that ambiguity without changing the
	// decoded name. This only touches metadata, never the file's contents.
	header = strings.ReplaceAll(unixLines(header), "\\\\", "\\134")
	file, err := gitdiff.ParseFileHeader(header)
	if err != nil {
		return nil, fmt.Errorf("invalid Git file header: %w", err)
	}
	if file == nil {
		return nil, errors.New("invalid Git file header")
	}
	return file, nil
}

// unixLines undoes the line endings of a patch saved on Windows. Git quotes a
// carriage return in a file name, so none is lost.
func unixLines(header string) string { return strings.ReplaceAll(header, "\r\n", "\n") }

func gitHunkRange(header string) (int, int, int, int, error) {
	fields := strings.Fields(header)
	if len(fields) < 4 || fields[0] != "@@" || fields[3] != "@@" || !strings.HasPrefix(fields[1], "-") || !strings.HasPrefix(fields[2], "+") {
		return 0, 0, 0, 0, fmt.Errorf("invalid Git hunk header: %q", header)
	}
	parseRange := func(text string) (int, int, error) {
		startText, countText, hasCount := strings.Cut(text[1:], ",")
		start, err := strconv.Atoi(startText)
		if err != nil || start < 0 {
			return 0, 0, fmt.Errorf("invalid Git hunk range: %q", text)
		}
		count := 1
		if hasCount {
			count, err = strconv.Atoi(countText)
		}
		if err != nil || count < 0 {
			return 0, 0, fmt.Errorf("invalid Git hunk range: %q", text)
		}
		return start, count, nil
	}
	oldStart, oldLines, err := parseRange(fields[1])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	newStart, newLines, err := parseRange(fields[2])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return oldStart, oldLines, newStart, newLines, nil
}

func readGitHunk(ctx context.Context, r *bufio.Reader, oldStart, oldLines, newStart, newLines int, consume gitHunkFunc, fileOrder *codec.PatchOrder, content *bytes.Buffer) error {
	keep := consume != nil
	oldLine, line, runStart := oldStart, newStart, newStart
	flush := func() error {
		if !keep || content.Len() == 0 {
			return nil
		}
		if err := consume(content.String(), runStart, *fileOrder); err != nil {
			return err
		}
		content.Reset()
		return nil
	}
	var lastOp byte
	var lastLoneNUL bool
	noNewline := func() {
		if *fileOrder == codec.PatchOrderUnknown && lastLoneNUL {
			*fileOrder = codec.PatchOrderLE
		}
		if keep && lastOp == '+' && content.Len() > 0 {
			content.Truncate(content.Len() - 1)
		}
	}
	for oldLines > 0 || newLines > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		part, err := r.ReadSlice('\n')
		if len(part) == 0 {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		op := part[0]
		curOld, curNew := oldLine, line
		switch op {
		case '+':
			if content.Len() == 0 {
				runStart = line
			}
			line++
			newLines--
		case '-':
			oldLine++
			oldLines--
		case ' ', '\n':
			if err := flush(); err != nil {
				return err
			}
			oldLine++
			line++
			oldLines--
			newLines--
		case '\\':
			if len(part) < 12 || !bytes.HasPrefix(part, []byte("\\ ")) {
				return errors.New("invalid Git no-newline marker")
			}
			noNewline()
		default:
			return fmt.Errorf("invalid Git hunk line operation: %q", op)
		}
		if oldLines < 0 || newLines < 0 {
			return errors.New("Git hunk line count mismatch")
		}
		part = part[1:]
		lastLoneNUL = (op == '+' || op == '-' || op == ' ') && err != bufio.ErrBufferFull && len(part) == 2 && part[0] == 0 && part[1] == '\n'
		if *fileOrder == codec.PatchOrderUnknown && (op == '+' || op == '-' || op == ' ') {
			isLine1 := (op == '+' && curNew == 1) || (op == '-' && curOld == 1) || (op == ' ' && (curNew == 1 || curOld == 1))
			*fileOrder = sniffGitPatchLineOrder(part, isLine1)
		}
		for {
			if keep && op == '+' {
				content.Write(part)
			}
			if err != bufio.ErrBufferFull {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			part, err = r.ReadSlice('\n')
		}
		if err != nil && err != io.EOF {
			return err
		}
		lastOp = op
	}
	// The marker for the final line is outside the hunk's line counts.
	if marker, _ := r.Peek(2); bytes.Equal(marker, []byte("\\ ")) {
		if _, err := r.ReadString('\n'); err != nil && err != io.EOF {
			return err
		}
		noNewline()
	}
	return flush()
}

// sniffGitPatchLineOrder infers UTF-16 byte order in O(1) from unambiguous
// line markers in a git diff --text hunk without scanning plain lines.
func sniffGitPatchLineOrder(part []byte, isLine1 bool) codec.PatchOrder {
	n := len(part)
	if n < 2 {
		return codec.PatchOrderUnknown
	}
	ascii := func(b byte) bool { return b >= ' ' && b <= '~' }
	if isLine1 {
		switch {
		case part[0] == 0xff && part[1] == 0xfe && (n < 4 || part[2] != 0 || part[3] != 0):
			return codec.PatchOrderLE
		case part[0] == 0xfe && part[1] == 0xff:
			return codec.PatchOrderBE
		case part[1] == 0 && ascii(part[0]) && (n == 3 && part[2] == '\n' || n >= 4 && part[3] == 0 && (ascii(part[2]) || part[2] == '\r')):
			return codec.PatchOrderLE
		case part[0] == 0 && ascii(part[1]) && n >= 4 && part[2] == 0 && (ascii(part[3]) || part[3] == '\r' || part[3] == '\n'):
			return codec.PatchOrderBE
		}
		return codec.PatchOrderUnknown
	}
	// After line 1, LE lines start with the spilled NUL from "\n\x00". A
	// non-NUL-leading line starting with non-ASCII BE and ending in "\x00\n"
	// (even length) must be BE.
	if part[0] != 0 && n >= 4 && n%2 == 0 && part[n-1] == '\n' && part[n-2] == 0 &&
		(part[0] >= 0x80 || part[1] >= 0x80 || part[0] < ' ') &&
		part[n-4] == 0 && (ascii(part[n-3]) || part[n-3] == '\r') {
		return codec.PatchOrderBE
	}
	return codec.PatchOrderUnknown
}
