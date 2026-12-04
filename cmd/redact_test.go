package cmd

import (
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
regex = 'BEGIN(?s:(.*?))END'`)
	// Cross a scanner fragment, blank lines, and individual reader boundaries.
	inside := strings.Repeat("payload\n\n", 14000)
	for _, tc := range []struct {
		file, input, want string
		args              []string
	}{
		{"", "before BEGIN" + inside + "END after", "before BEGIN[REDACTED]END after", []string{"--whole"}},
		{"", "before BEGINvalueEND after\r\n", "before BEGIN[REDACTED]END after\r\n", []string{"-j", "2"}},
		{"split.log", "before BEGIN" + inside + "END after", "before BEGIN" + inside + "END after", nil},
		{"protected.log", "before BEGIN" + inside + "END after", "before BEGIN[REDACTED]END after", []string{"--pending-bytes=262144"}},
		{"allowed.log", "BEGINvalueEND", "BEGIN[REDACTED]END", nil},
		{"ignored.skip", "BEGINvalueEND", "BEGINvalueEND", nil},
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

func TestRedactErrorOutput(t *testing.T) {
	cli, out := newTestCLI(t)
	var stderr bytes.Buffer
	code := 0
	cli.runtime.stderr = &stderr
	cli.runtime.exit = func(value int) { code = value }
	for _, args := range [][]string{{"redact", "--invalid"}, {"--config", filepath.Join(t.TempDir(), "missing.toml"), "redact"}} {
		require.NoError(t, runCLIWithErrorHandling(args, cli.runtime))
		require.Equal(t, 2, code)
		require.Empty(t, out.String())
		require.NotEmpty(t, stderr.String())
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
