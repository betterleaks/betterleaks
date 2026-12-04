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

	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type RedactCmd struct {
	File         string   `arg:"" optional:"" help:"Input file (defaults to stdin; use '-' for stdin)."`
	Whole        bool     `help:"Buffer the whole input to match secrets across scanner fragment boundaries."`
	LineBuffered bool     `name:"line-buffered" help:"Redact and write one line at a time for low-latency streams."`
	Jobs         int      `short:"j" help:"Concurrent scanner workers (0 = GOMAXPROCS)."`
	Replacement  string   `default:"[REDACTED]" help:"Replacement text for detected secret values."`
	Confidence   string   `help:"Minimum confidence to redact (low, medium, high)."`
	DisableRule  []string `name:"disable-rule" help:"Disable specific rules by id (repeatable; shorthand: -dr)."`
	IsolateRule  []string `name:"isolate-rule" help:"Only enable specific rules by id (repeatable; shorthand: -ir)."`
	SetAttr      []string `name:"set-attr" sep:"none" help:"Set a source attribute as key=value (repeatable)."`
}

func (c *RedactCmd) Validate() error {
	if c.Whole && c.LineBuffered {
		return errors.New("--whole and --line-buffered cannot be combined")
	}
	if c.Jobs < 0 {
		return errors.New("--jobs must be non-negative")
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
	r, err := redact.New(
		redact.WithConfig(resolved.cfg),
		redact.WithRegexEngine(rt.regexEngine()),
		redact.WithWorkers(c.Jobs),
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
	if !c.Whole && !c.LineBuffered {
		if fromFile {
			return r.RedactSource(rt.Context, rt.stdout, &sources.Reader{Content: content, Attributes: attrs})
		}
		return r.RedactSource(rt.Context, rt.stdout, sourceFunc(func(ctx context.Context, yield sources.FragmentsFunc) error {
			input, closeInput := cancellableStdin(ctx, rt.stdin)
			defer closeInput()
			return (&sources.Reader{Content: input, Attributes: attrs}).Fragments(ctx, yield)
		}))
	}
	if !fromFile {
		input, closeInput := cancellableStdin(rt.Context, rt.stdin)
		defer closeInput()
		content = input
	}

	if c.Whole {
		var input strings.Builder
		if _, err := io.Copy(&input, content); err != nil {
			return err
		}
		out, err := r.Fragment(rt.Context, sources.Fragment{Raw: input.String(), Attributes: attrs})
		if err != nil {
			return err
		}
		n, err := io.WriteString(rt.stdout, out)
		if err == nil && n != len(out) {
			err = io.ErrShortWrite
		}
		return err
	}

	br := bufio.NewReader(content)
	for {
		line, readErr := br.ReadString('\n')
		if len(line) > 0 {
			out, err := r.Fragment(rt.Context, sources.Fragment{Raw: line, Attributes: attrs})
			if err != nil {
				return err
			}
			n, err := io.WriteString(rt.stdout, out)
			if err != nil {
				return err
			}
			if n != len(out) {
				return io.ErrShortWrite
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
