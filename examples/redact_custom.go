//go:build ignore

// Run from the repository root:
//
//	go run examples/redact_custom.go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/sources"
)

const customConfig = `
title = "Custom redaction rules"
prefilter = 'attributes["path"] endsWith ".public"'

[[rules]]
id = "example-api-key"
description = "Example API key"
regex = '''example_[0-9a-f]{32}'''
keywords = ["example_"]
`

func main() {
	cfg, err := config.ParseTOMLString(customConfig, "embedded-example.toml")
	if err != nil {
		log.Fatal(err)
	}

	// Opt into RE2 explicitly, customize the replacement string, and precompile
	// regexes once at startup for long-lived services.
	r, err := redact.New(
		redact.WithConfig(cfg),
		redact.WithRegexEngine(re2.RE2{}),
		redact.WithReplacement("<secret>"),
		redact.WithPrecompile(),
	)
	if err != nil {
		log.Fatal(err)
	}

	const line = "API_KEY=example_0123456789abcdef0123456789abcdef" // betterleaks:allow
	for _, path := range []string{"app.log", "docs.public"} {
		out, err := r.Fragment(context.Background(), sources.Fragment{
			Raw:        line,
			Attributes: map[string]string{sources.AttrPath: path},
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s -> %s\n", path, out)
	}
}
