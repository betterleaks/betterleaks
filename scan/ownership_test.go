//nolint:exhaustruct // Test fixtures specify only fields relevant to each scenario.
package scan_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/stretchr/testify/require"
)

func TestOwnedSourceDetachesFindingsBeforeBufferReuse(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{
				ID:       "primary-token",
				Regex:    `tok_(?P<val>[a-z0-9]{12})`,
				Keywords: []string{"tok_"},
				Components: []config.Component{
					{RuleID: "companion-id"},
				},
			},
			{
				ID:         "companion-id",
				Regex:      `cid_[a-z0-9]{8}`,
				Keywords:   []string{"cid_"},
				SkipReport: true,
			},
		},
	}
	scanner, err := scan.New(cfg, scan.WithWorkers(4), scan.WithMaxDecodeDepth(2))
	require.NoError(t, err)

	dir1 := t.TempDir()
	pad := strings.Repeat("filler line with ordinary source content\n", 400) // ~16 KB (> smallChunkCopyThreshold)
	plainToken := "tok_plain1234567"
	plainComp := "cid_comp1234"
	b64Plain := "tok_enc987654321 cid_enc56789"
	b64Encoded := base64.StdEncoding.EncodeToString([]byte(b64Plain))

	// File 1: >16 KB plain + companion
	file1 := pad + "secret = " + plainToken + " " + plainComp + "\n" + pad
	require.NoError(t, os.WriteFile(filepath.Join(dir1, "plain.txt"), []byte(file1), 0o600))

	// File 2: >16 KB with base64-encoded secret (exercises pooled decode buffer)
	file2 := pad + "encoded = \"" + b64Encoded + "\"\n" + pad
	require.NoError(t, os.WriteFile(filepath.Join(dir1, "encoded.txt"), []byte(file2), 0o600))

	// File 3: >250 KB multi-chunk file with a secret in a later chunk
	multiToken := "tok_chunk2345678"
	multiComp := "cid_chunk901"
	file3 := strings.Repeat(pad, 14) + "later = " + multiToken + " " + multiComp + "\n" + pad
	require.NoError(t, os.WriteFile(filepath.Join(dir1, "multichunk.txt"), []byte(file3), 0o600))

	var retained []report.Finding
	_, err = scanner.Scan(t.Context(), &filesystem.Files{Path: dir1}, func(f report.Finding) error {
		retained = append(retained, f)
		return nil
	})
	require.NoError(t, err)
	require.Len(t, retained, 3)

	// Force heavy chunkpool reuse and overwrite with unrelated data.
	dir2 := t.TempDir()
	overwrite := strings.Repeat("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\n", 3000)
	for i := range 12 {
		require.NoError(t, os.WriteFile(filepath.Join(dir2, fmt.Sprintf("overwrite-%02d.txt", i)), []byte(overwrite), 0o600))
	}
	_, err = scanner.Scan(t.Context(), &filesystem.Files{Path: dir2}, func(report.Finding) error { return nil })
	require.NoError(t, err)

	byFull := make(map[string]report.Finding, len(retained))
	for _, f := range retained {
		byFull[f.Match.Full] = f
	}
	for _, want := range []struct {
		token, capture, comp string
	}{
		{plainToken, "plain1234567", plainComp},
		{"tok_enc987654321", "enc987654321", "cid_enc56789"},
		{multiToken, "chunk2345678", multiComp},
	} {
		f, ok := byFull[want.token]
		require.True(t, ok, "missing retained finding for %s", want.token)
		require.Equal(t, want.token, f.Match.Full)
		require.Equal(t, want.capture, f.Match.Value)
		require.Equal(t, want.capture, f.Match.Captures["val"])
		require.NotContains(t, f.Match.Line, "ZZZZZZZZ")
		require.Len(t, f.ComponentSets, 1)
		require.Len(t, f.ComponentSets[0].Components, 1)
		require.Equal(t, want.comp, f.ComponentSets[0].Components[0].Match.Value)
	}
}

type recordingDecorator struct {
	inner sources.Source
	mu    sync.Mutex
	raws  []string
}

func (d *recordingDecorator) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return d.inner.Fragments(ctx, func(fragment sources.Fragment, err error) error {
		if err == nil {
			d.mu.Lock()
			d.raws = append(d.raws, fragment.Raw)
			d.mu.Unlock()
		}
		return yield(fragment, err)
	})
}

func TestDecoratorWrappingFilesGetsIndependentStrings(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{ID: "token", Regex: `tok_[a-z0-9]{12}`, Keywords: []string{"tok_"}},
		},
	}
	scanner, err := scan.New(cfg, scan.WithWorkers(4))
	require.NoError(t, err)

	dir := t.TempDir()
	wantContents := make(map[string]bool)
	for i := range 8 {
		body := fmt.Sprintf("header-%02d\n", i) +
			strings.Repeat(fmt.Sprintf("file-%02d-padding-line\n", i), 1000) +
			fmt.Sprintf("tok_file%02dabcdef\n", i)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d.txt", i)), []byte(body), 0o600))
		wantContents[body] = true
	}

	decorator := &recordingDecorator{inner: &filesystem.Files{Path: dir}}
	var decoratedFindings []string
	_, err = scanner.Scan(t.Context(), decorator, func(f report.Finding) error {
		decoratedFindings = append(decoratedFindings, f.Match.Value)
		return nil
	})
	require.NoError(t, err)
	require.Len(t, decoratedFindings, 8)
	require.Len(t, decorator.raws, 8)
	for _, raw := range decorator.raws {
		require.True(t, wantContents[raw], "decorator retained fragment was mutated or corrupted")
	}
}

type embeddedFilesDecorator struct {
	*filesystem.Files
	mu      sync.Mutex
	visited int
	raws    []string
}

func (d *embeddedFilesDecorator) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return d.Files.Fragments(ctx, func(fragment sources.Fragment, err error) error {
		if err == nil {
			d.mu.Lock()
			d.visited++
			d.raws = append(d.raws, fragment.Raw)
			d.mu.Unlock()
			if strings.HasSuffix(fragment.Attributes[sources.AttrPath], "skip.txt") {
				return nil
			}
			attrs := make(map[string]string, len(fragment.Attributes)+1)
			for k, v := range fragment.Attributes {
				attrs[k] = v
			}
			attrs["custom.tag"] = "from-embedded-decorator"
			fragment.Attributes = attrs
		}
		return yield(fragment, err)
	})
}

type embeddedFileDecorator struct {
	*filesystem.File
	visited int
	raws    []string
}

func (d *embeddedFileDecorator) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return d.File.Fragments(ctx, func(fragment sources.Fragment, err error) error {
		if err == nil {
			d.visited++
			d.raws = append(d.raws, fragment.Raw)
			fragment.Raw = strings.ReplaceAll(fragment.Raw, "tok_before123456", "tok_mutated12345")
		}
		return yield(fragment, err)
	})
}

func TestEmbeddedDecoratorsDoNotBypassFragments(t *testing.T) {
	cfg := &config.Config{
		Rules: []config.Rule{
			{ID: "token", Regex: `tok_[a-z0-9]{12}`, Keywords: []string{"tok_"}},
		},
	}
	scanner, err := scan.New(cfg, scan.WithWorkers(4))
	require.NoError(t, err)

	dir := t.TempDir()
	pad := strings.Repeat("filler line with ordinary source content\n", 500)
	keepBody := pad + "keep = tok_keep12345678\n"
	skipBody := pad + "skip = tok_skip12345678\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "keep.txt"), []byte(keepBody), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "skip.txt"), []byte(skipBody), 0o600))

	filesDec := &embeddedFilesDecorator{Files: &filesystem.Files{Path: dir}}
	var filesFindings []report.Finding
	_, err = scanner.Scan(t.Context(), filesDec, func(f report.Finding) error {
		filesFindings = append(filesFindings, f)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, filesDec.visited, "embedded *filesystem.Files decorator's Fragments must be called")
	require.Len(t, filesFindings, 1, "decorator filtering of skip.txt must take effect")
	require.Equal(t, "tok_keep12345678", filesFindings[0].Match.Value)
	require.Equal(t, "from-embedded-decorator", filesFindings[0].Attributes["custom.tag"])

	// Force chunkpool reuse and verify retained decorator strings remain intact.
	overwriteDir := t.TempDir()
	overwrite := strings.Repeat("YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY\n", 3000)
	for i := range 4 {
		require.NoError(t, os.WriteFile(filepath.Join(overwriteDir, fmt.Sprintf("ow-%d.txt", i)), []byte(overwrite), 0o600))
	}
	_, err = scanner.Scan(t.Context(), &filesystem.Files{Path: overwriteDir}, func(report.Finding) error { return nil })
	require.NoError(t, err)
	require.ElementsMatch(t, []string{keepBody, skipBody}, filesDec.raws)

	// Also verify struct-embedding *filesystem.File.
	fileBody := pad + "val = tok_before123456\n"
	fileDec := &embeddedFileDecorator{
		File: &filesystem.File{
			Content: strings.NewReader(fileBody),
			Path:    "single.txt",
		},
	}
	var fileFindings []report.Finding
	_, err = scanner.Scan(t.Context(), fileDec, func(f report.Finding) error {
		fileFindings = append(fileFindings, f)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, fileDec.visited, "embedded *filesystem.File decorator's Fragments must be called")
	require.Len(t, fileFindings, 1)
	require.Equal(t, "tok_mutated12345", fileFindings[0].Match.Value)
	require.Equal(t, []string{fileBody}, fileDec.raws)
}
