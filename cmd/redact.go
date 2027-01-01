package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type RedactCmd struct {
	File           string   `arg:"" optional:"" help:"Input file (defaults to stdin; use '-' for stdin)."`
	Whole          bool     `help:"Buffer the whole input to match secrets across scanner fragment boundaries."`
	LineBuffered   bool     `name:"line-buffered" help:"Scan each line independently and write completed lines in input order."`
	Jobs           int      `short:"j" help:"Detection concurrency (0 = 4 * GOMAXPROCS)."`
	MaxDecodeDepth int      `name:"max-decode-depth" default:"5" help:"Allow recursive decoding up to this depth (0 disables decoding)."`
	Replacement    string   `default:"[REDACTED]" help:"Replacement text. Use {n} to number distinct secret values in order of appearance."`
	Confidence     string   `help:"Minimum confidence to redact (low, medium, high)."`
	DisableRule    []string `name:"disable-rule" help:"Disable specific rules by id (repeatable; shorthand: -dr)."`
	IsolateRule    []string `name:"isolate-rule" help:"Only enable specific rules by id (repeatable; shorthand: -ir)."`
	SetAttr        []string `name:"set-attr" sep:"none" help:"Set a source attribute as key=value (repeatable)."`
}

func (c *RedactCmd) Validate() error {
	if c.Whole && c.LineBuffered {
		return errors.New("--whole and --line-buffered cannot be combined")
	}
	if c.Jobs < 0 {
		return errors.New("--jobs must be non-negative")
	}
	if c.MaxDecodeDepth < 0 {
		return errors.New("--max-decode-depth must be non-negative")
	}
	if _, err := confidence.Parse(c.Confidence); err != nil {
		return err
	}
	if _, err := parseSetAttrValues(c.SetAttr); err != nil {
		return fmt.Errorf("invalid --set-attr value: %w", err)
	}
	return nil
}

func (c *RedactCmd) Run(cli *CLI, rt *commandRuntime) error {
	resolved, err := resolveConfig(rt, cli.Config, "")
	if err != nil {
		return err
	}
	if err := applyRuleSelection(nil, c.IsolateRule, c.DisableRule, resolved.cfg); err != nil {
		return err
	}
	attrs, err := parseSetAttrValues(c.SetAttr)
	if err != nil {
		return err
	}
	fromFile := c.File != "" && c.File != "-"
	if fromFile {
		if attrs == nil {
			attrs = make(map[string]string, 1)
		}
		if _, exists := attrs[sources.AttrPath]; !exists {
			attrs[sources.AttrPath] = filepath.ToSlash(c.File)
		}
	}
	workers := limits.DetectionWorkers(c.Jobs)
	r, err := redact.New(
		redact.WithConfig(resolved.cfg),
		redact.WithRegexEngine(rt.regexEngine()),
		redact.WithWorkers(workers),
		redact.WithMaxDecodeDepth(c.MaxDecodeDepth),
		redact.WithReplacement(c.Replacement),
		redact.WithMinimumConfidence(c.Confidence),
		redact.WithLogger(rt.Logger()),
	)
	if err != nil {
		return err
	}

	var content io.Reader
	if fromFile {
		f, err := os.Open(c.File)
		if err != nil {
			return err
		}
		defer f.Close()
		content = f
	}
	if c.Whole {
		if !fromFile {
			input, closeInput := cancellableStdin(rt.Context, rt.stdin)
			defer closeInput()
			content = input
		}
		var input strings.Builder
		if _, err := io.Copy(&input, &codec.UTF16Reader{Source: content}); err != nil {
			return err
		}
		out, err := r.Fragment(rt.Context, sources.Fragment{Raw: input.String(), Attributes: attrs})
		if err != nil {
			return err
		}
		n, err := io.WriteString(rt.stdout, out)
		if err == nil && n != len(out) {
			return io.ErrShortWrite
		}
		return err
	}

	var lineErr error
	err = r.RedactSource(rt.Context, rt.stdout, sourceFunc(func(ctx context.Context, yield sources.FragmentsFunc) error {
		input := content
		if !fromFile {
			stdin, closeInput := cancellableStdin(ctx, rt.stdin)
			defer closeInput()
			input = stdin
		}
		if c.LineBuffered {
			// Drain submitted lines before reporting a terminal input error.
			lineErr = readRedactLines(ctx, &codec.UTF16Reader{Source: input}, func(line string) error {
				return yield(sources.Fragment{Raw: line, Attributes: attrs}, nil)
			})
			return nil
		}
		return (&sources.Reader{Content: input, Attributes: attrs}).Fragments(ctx, yield)
	}))
	if err != nil {
		return err
	}
	return lineErr
}

func readRedactLines(ctx context.Context, input io.Reader, emit func(string) error) error {
	reader := bufio.NewReader(input)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			if err := emit(line); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

type sourceFunc func(context.Context, sources.FragmentsFunc) error

func (f sourceFunc) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return f(ctx, yield)
}
