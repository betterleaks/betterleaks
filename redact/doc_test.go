package redact_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
)

func Example() {
	r, err := redact.New()
	if err != nil {
		panic(err)
	}

	const token = "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5" // betterleaks:allow
	safe, err := r.String("GITHUB_TOKEN=" + token)
	if err != nil {
		panic(err)
	}
	fmt.Println(safe)

	// Output:
	// GITHUB_TOKEN=[REDACTED]
}

func ExampleWithReplacement() {
	cfg := &config.Config{
		Rules: []config.Rule{{ID: "token", Regex: `tok_[a-z0-9]{8}`}},
	}
	r, err := redact.New(
		redact.WithConfig(cfg),
		redact.WithReplacement("<secret>"),
	)
	if err != nil {
		panic(err)
	}

	safe, err := r.String("header tok_abcd1234 footer")
	if err != nil {
		panic(err)
	}
	fmt.Println(safe)

	// Output:
	// header <secret> footer
}

func ExampleRedactor_Redact() {
	cfg := &config.Config{
		Rules: []config.Rule{{ID: "token", Regex: `tok_[a-z0-9]{8}`}},
	}
	r, err := redact.New(redact.WithConfig(cfg))
	if err != nil {
		panic(err)
	}

	var out bytes.Buffer
	if err := r.Redact(context.Background(), &out, strings.NewReader("key=tok_abcd1234\n")); err != nil {
		panic(err)
	}
	fmt.Print(out.String())

	// Output:
	// key=[REDACTED]
}
