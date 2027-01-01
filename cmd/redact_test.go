package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRedactCommand(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", `prefilter = 'attributes["path"] endsWith ".skip"'
[[rules]]
id = "multi"
confidence = "high"
regex = 'BEGIN(?s:(.*?))END'

[[rules]]
id = "low-secret"
confidence = "low"
regex = 'LOWSECRET'`)
	// Cross a scanner fragment, blank lines, and individual reader boundaries.
	inside := strings.Repeat("payload\n\n", 14000)
	const utf16Text = "\xff\xfeB\x00E\x00G\x00I\x00N\x00a\x00E\x00N\x00D\x00\r\x00\n\x00BEGINvalueEND\n"
	const utf16CJKLE = "\xff\xfe4l-N\tg}vTQ"
	const utf16CJKBE = "\xfe\xffl4N-g\tv}QT"
	for _, tc := range []struct {
		file, input, want string
		args              []string
	}{
		{"", "before BEGIN" + inside + "END after", "before BEGIN[REDACTED]END after", []string{"--whole"}},
		{"", "before BEGINvalueEND after\r\n", "before BEGIN[REDACTED]END after\r\n", []string{"-j", "2"}},
		{"", "before BEGINvalueEND after\n", "before BEGIN[REDACTED]END after\n", []string{"-"}},
		{"", "BEGINvalueEND LOWSECRET", "BEGIN***END LOWSECRET", []string{"--replacement=***", "--confidence=high"}},
		{"", "BEGINvalueEND LOWSECRET", "BEGINvalueEND [REDACTED]", []string{"-dr", "multi"}},
		{"", "BEGINvalueEND LOWSECRET", "BEGIN[REDACTED]END LOWSECRET", []string{"-ir", "multi"}},
		{"", "BEGINvalueEND", "BEGINvalueEND", []string{"--set-attr", "path=ignored.skip"}},
		{"", "line1 BEGINaEND\nline2 BEGINbEND", "line1 BEGIN[REDACTED]END\nline2 BEGIN[REDACTED]END", []string{"--line-buffered"}},
		{"", "BEGINa\r\nbEND\r\n\r\nBEGINcEND", "BEGINa\r\nbEND\r\n\r\nBEGIN[REDACTED]END", []string{"--line-buffered", "-j", "3"}},
		{"", "", "", []string{"--line-buffered"}},
		{"long.jsonl", "BEGIN" + strings.Repeat("a", 150000) + "END\nshort\n", "BEGIN[REDACTED]END\nshort\n", []string{"--line-buffered"}},
		{"ignored.skip", "BEGINaEND\n", "BEGINaEND\n", []string{"--line-buffered"}},
		{"split.log", "before BEGIN" + inside + "END after", "before BEGIN" + inside + "END after", nil},
		{"allowed.log", "BEGINvalueEND", "BEGIN[REDACTED]END", nil},
		{"ignored.skip", "BEGINvalueEND", "BEGINvalueEND", nil},
		{"override.skip", "BEGINvalueEND", "BEGIN[REDACTED]END", []string{"--set-attr", "path=override.log"}},
		{"utf16.log", utf16Text, "BEGIN[REDACTED]END\r\nBEGIN[REDACTED]END\n", nil},
		{"utf16.log", utf16Text, "BEGIN[REDACTED]END\r\nBEGIN[REDACTED]END\n", []string{"--whole"}},
		{"", utf16Text, "BEGIN[REDACTED]END\r\nBEGIN[REDACTED]END\n", []string{"--line-buffered"}},
		{"cjk-le.txt", utf16CJKLE, "水中有白兔", nil},
		{"cjk-le.txt", utf16CJKLE, "水中有白兔", []string{"--whole"}},
		{"", utf16CJKLE, "水中有白兔", []string{"--line-buffered"}},
		{"cjk-be.txt", utf16CJKBE, "水中有白兔", nil},
		{"cjk-be.txt", utf16CJKBE, "水中有白兔", []string{"--whole"}},
		{"", utf16CJKBE, "水中有白兔", []string{"--line-buffered"}},
	} {
		cli, out := newTestCLI(t)
		var stderr bytes.Buffer
		cli.runtime.stderr = &stderr
		args := append([]string{"redact"}, tc.args...)
		if tc.file != "" {
			path := filepath.Join(t.TempDir(), tc.file)
			require.NoError(t, os.WriteFile(path, []byte(tc.input), 0600))
			args = append(args, path)
		} else {
			cli.SetIn(iotest.OneByteReader(strings.NewReader(tc.input)))
		}
		cli.SetArgs(args)
		require.NoError(t, cli.Execute())
		require.Equal(t, tc.want, out.String())
		require.Empty(t, stderr.String())
	}
}

func TestRedactWorkerDefaults(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"redact"}, 0},
		{[]string{"redact", "--line-buffered"}, 0},
		{[]string{"redact", "--line-buffered", "-j", "1"}, 1},
		{[]string{"redact", "--line-buffered", "--jobs=0"}, 0},
		{[]string{"redact", "-j", "3"}, 3},
	} {
		cli, err := parseCLIForTest(t, tc.args...)
		require.NoError(t, err)
		require.Equal(t, tc.want, cli.Redact.Jobs, "args: %v", tc.args)
	}
}

func TestRedactEncodedGitHubToken(t *testing.T) {
	parallel := os.Getenv("BETTERLEAKS_CONFIG") == "" && os.Getenv("BETTERLEAKS_CONFIG_TOML") == ""
	if parallel {
		t.Parallel()
	} else {
		t.Setenv("BETTERLEAKS_CONFIG", "")
		t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	}
	payload := "token=ghp_" + strings.Repeat("aB3dE5fG7hI9", 3)
	input := "echo " + base64.StdEncoding.EncodeToString([]byte(payload)) + "\n"
	const masked = "echo [REDACTED]\n"
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"default", nil, masked},
		{"whole", []string{"--whole"}, masked},
		{"line-buffered", []string{"--line-buffered"}, masked},
		{"line-buffered-1", []string{"--line-buffered", "-j", "1"}, masked},
		{"no-decode", []string{"--max-decode-depth=0"}, input},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parallel {
				t.Parallel()
			}
			cli, out := newTestCLI(t)
			cli.SetIn(strings.NewReader(input))
			cli.SetArgs(append([]string{"redact"}, tc.flags...))
			require.NoError(t, cli.Execute())
			require.Equal(t, tc.want, out.String(), "flags: %v", tc.flags)
		})
	}
}

func TestRedactNumberedAcrossModes(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", `[[rules]]
id = "second"
regex = 'SLACK=([a-z]+)'
[[rules]]
id = "first"
regex = '(?:GH|AGAIN)=([a-z]+)'`)
	// Put the repeat in a later fragment as well as on a different line.
	padding := strings.Repeat(".", 128000) + "\n\n"
	input := "GH=alpha SLACK=bravo\r\n" + padding + "AGAIN=alpha"
	want := "GH=[REDACTED_1] SLACK=[REDACTED_2]\r\n" + padding + "AGAIN=[REDACTED_1]"
	for _, flags := range [][]string{nil, {"--whole"}, {"--line-buffered", "-j", "1"}, {"--line-buffered", "-j", "4"}} {
		cli, out := newTestCLI(t)
		cli.SetIn(strings.NewReader(input))
		cli.SetArgs(append([]string{"redact", "--replacement=[REDACTED_{n}]"}, flags...))
		require.NoError(t, cli.Execute())
		require.Equal(t, want, out.String(), "flags: %v", flags)
	}
}

func TestRedactLineBufferedDrainsOnReadError(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "[[rules]]\nid = 'token'\nregex = 'TOKEN'")
	cli, output := newTestCLI(t)
	readErr := errors.New("stream interrupted")
	var input strings.Builder
	for i := range 32 {
		fmt.Fprintf(&input, "%d TOKEN\r\n", i)
	}
	input.WriteString("last TOKEN")
	cli.SetIn(io.MultiReader(strings.NewReader(input.String()), iotest.ErrReader(readErr)))
	cli.SetArgs([]string{"redact", "--line-buffered"})
	require.ErrorIs(t, cli.Execute(), readErr)
	require.Equal(t, strings.ReplaceAll(input.String(), "TOKEN", "[REDACTED]"), output.String())
}

func TestRedactLineBufferedFlushesImmediately(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "[[rules]]\nid = 'token'\nregex = 'TOKEN'")

	cli, _ := newTestCLI(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cli.runtime.Context = ctx

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cli.SetIn(inR)
	cli.runtime.stdout = outW
	cli.SetArgs([]string{"redact", "--line-buffered"})

	done := make(chan error, 1)
	go func() {
		err := cli.Execute()
		_ = outW.Close()
		done <- err
	}()

	reader := bufio.NewReader(outR)
	// Write a single line without closing stdin; output must arrive before EOF.
	_, err := io.WriteString(inW, "first TOKEN\n")
	require.NoError(t, err)
	line, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "first [REDACTED]\n", line)

	// The same goes for a finished line of UTF-16.
	_, err = io.WriteString(inW, "k\x00=\x00T\x00O\x00K\x00E\x00N\x00 \x00\x2d\x4e\n\x00")
	require.NoError(t, err)
	line, err = reader.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "k=[REDACTED] 中\n", line)

	_, err = io.WriteString(inW, "second clean")
	require.NoError(t, err)
	require.NoError(t, inW.Close())

	rest, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, "second clean", string(rest))
	require.NoError(t, <-done)
}

func TestRedactErrorOutput(t *testing.T) {
	cli, out := newTestCLI(t)
	var stderr bytes.Buffer
	code := 0
	cli.runtime.stderr = &stderr
	cli.runtime.exit = func(value int) { code = value }
	for _, args := range [][]string{
		{"redact", "--invalid"},
		{"redact", "--whole", "--line-buffered"},
		{"redact", "-j", "-1"},
		{"redact", "--max-decode-depth=-1"},
		{"redact", "--confidence=invalid"},
		{"redact", "--set-attr=missing-equals"},
		{"--config", filepath.Join(t.TempDir(), "missing.toml"), "redact"},
	} {
		require.NoError(t, runCLIWithErrorHandling(args, cli.runtime))
		require.Equal(t, 2, code, "args: %v", args)
		require.Empty(t, out.String(), "args: %v", args)
		require.NotEmpty(t, stderr.String(), "args: %v", args)
		stderr.Reset()
		code = 0
	}
}

func TestRedactWriteErrorInterruptsStdin(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "[[rules]]\nid = 'token'\nregex = 'TOKEN'")
	for _, flags := range [][]string{nil, {"--line-buffered"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			cli, _ := newTestCLI(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cli.runtime.Context = ctx
			input, feed := io.Pipe()
			defer feed.Close()
			cli.SetIn(input)
			output, writer := io.Pipe()
			writeErr := errors.New("destination closed")
			require.NoError(t, output.CloseWithError(writeErr))
			cli.runtime.stdout = writer
			cli.SetArgs(append([]string{"redact"}, flags...))
			go func() { _, _ = io.WriteString(feed, "TOKEN\n\n") }()
			require.ErrorIs(t, cli.Execute(), writeErr)
			require.NoError(t, ctx.Err())
		})
	}
}

type shortWriteDestination struct{}

func (shortWriteDestination) Write([]byte) (int, error) { return 0, nil }

func TestRedactShortWriteFailsAllModes(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "[[rules]]\nid = 'token'\nregex = 'TOKEN'")
	for _, args := range [][]string{
		{"redact"},
		{"redact", "--whole"},
		{"redact", "--line-buffered"},
		{"redact", "--line-buffered", "-j", "1"},
	} {
		cli, _ := newTestCLI(t)
		cli.SetIn(strings.NewReader("TOKEN\n"))
		cli.runtime.stdout = shortWriteDestination{}
		cli.SetArgs(args)
		require.ErrorIs(t, cli.Execute(), io.ErrShortWrite, "args: %v", args)
	}
}

func TestRedactRepeatedSecrets(t *testing.T) {
	parallel := os.Getenv("BETTERLEAKS_CONFIG") == "" && os.Getenv("BETTERLEAKS_CONFIG_TOML") == ""
	if parallel {
		t.Parallel()
	} else {
		t.Setenv("BETTERLEAKS_CONFIG", "")
		t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	}

	basicCred := "admin:" + "Hunter2Secret99"
	bearerTok := "cfcabd11c7ed9a41" + "b1a3e063c32d5114"
	input := "PASS=" + basicCred + " && curl -u " + basicCred + " https://example.com\n" +
		`TOKEN=` + bearerTok + ` && curl -H "Authorization: Bearer ` + bearerTok + `" https://example.com` + "\n"
	want := "PASS=[REDACTED_1] && curl -u [REDACTED_1] https://example.com\n" +
		`TOKEN=[REDACTED_2] && curl -H "Authorization: Bearer [REDACTED_2]" https://example.com` + "\n"
	// Cross-line uncontextualized repeat is masked with --whole, while --line-buffered stays per line.
	multiLine := "PASS=" + basicCred + "\ncurl -u " + basicCred + " https://example.com\n"

	for _, tc := range []struct {
		name  string
		input string
		args  []string
		want  string
	}{
		{"default", input, []string{"redact", "--confidence=high", "--replacement=[REDACTED_{n}]"}, want},
		{"whole", input, []string{"redact", "--confidence=high", "--replacement=[REDACTED_{n}]", "--whole"}, want},
		{"line-buffered", input, []string{"redact", "--confidence=high", "--replacement=[REDACTED_{n}]", "--line-buffered"}, want},
		{"multiline-whole", multiLine, []string{"redact", "--confidence=high", "--whole"}, "PASS=[REDACTED]\ncurl -u [REDACTED] https://example.com\n"},
		{"multiline-line-buffered", multiLine, []string{"redact", "--confidence=high", "--line-buffered"}, "PASS=" + basicCred + "\ncurl -u [REDACTED] https://example.com\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parallel {
				t.Parallel()
			}
			cli, out := newTestCLI(t)
			cli.SetIn(strings.NewReader(tc.input))
			cli.SetArgs(tc.args)
			require.NoError(t, cli.Execute())
			require.Equal(t, tc.want, out.String(), "args: %v", tc.args)
		})
	}
}
