package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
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
		{"split.log", "before BEGIN" + inside + "END after", "before BEGIN" + inside + "END after", nil},
		{"allowed.log", "BEGINvalueEND", "BEGIN[REDACTED]END", nil},
		{"ignored.skip", "BEGINvalueEND", "BEGINvalueEND", nil},
		{"override.skip", "BEGINvalueEND", "BEGIN[REDACTED]END", []string{"--set-attr", "path=override.log"}},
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
	cli.SetArgs([]string{"redact"})
	go func() { _, _ = io.WriteString(feed, "TOKEN\n\n") }()
	require.ErrorIs(t, cli.Execute(), writeErr)
	require.NoError(t, ctx.Err())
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
	} {
		cli, _ := newTestCLI(t)
		cli.SetIn(strings.NewReader("TOKEN\n"))
		cli.runtime.stdout = shortWriteDestination{}
		cli.SetArgs(args)
		require.ErrorIs(t, cli.Execute(), io.ErrShortWrite, "args: %v", args)
	}
}
