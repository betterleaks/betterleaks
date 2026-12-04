package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type RedactCmd struct {
	PendingBytes int    `name:"pending-bytes" help:"Protect raw regex matches across reads. Maximum pending bytes per input (0 = ordinary fragments)."`
	File         string `arg:"" optional:"" help:"Input file (defaults to stdin)."`
	Whole        bool   `help:"Buffer the whole input to match secrets across scanner fragment boundaries."`
	Jobs         int    `short:"j" help:"Concurrent scanner fragments (default 4 * GOMAXPROCS)."`
}

func (c *RedactCmd) Run(cli *CLI, rt *commandRuntime) error {
	resolved, err := resolveConfig(rt, cli.Config, "")
	if err != nil {
		return err
	}
	if c.Whole && c.PendingBytes != 0 {
		return errors.New("--whole and --pending-bytes cannot be combined")
	}
	boundary, err := scan.NewChunkReader(resolved.cfg, c.PendingBytes)
	if err != nil {
		return err
	}
	r, err := redact.NewWithConfig(resolved.cfg, rt.regexEngine())
	if err != nil {
		return err
	}
	return r.RedactSource(rt.Context, rt.stdout, &redactInput{RedactCmd: c, stdin: rt.stdin, boundary: boundary}, c.Jobs)
}

type redactInput struct {
	*RedactCmd
	stdin    io.Reader
	boundary sources.ReadChunksFunc
}

func (in *redactInput) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	src := sources.Reader{ReadChunks: in.boundary}
	if in.File == "" || in.File == "-" {
		input, closeInput := cancellableStdin(ctx, in.stdin)
		defer closeInput()
		src.Content = input
	} else {
		f, err := os.Open(in.File)
		if err != nil {
			return err
		}
		defer f.Close()
		src.Content = f
		src.Attributes = map[string]string{sources.AttrPath: filepath.ToSlash(in.File)}
	}
	if !in.Whole {
		return src.Fragments(ctx, yield)
	}
	var input strings.Builder
	if _, err := io.Copy(&input, src.Content); err != nil {
		return err
	}
	return yield(sources.Fragment{Raw: input.String(), Attributes: src.Attributes}, nil)
}
