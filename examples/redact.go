//go:build ignore

// Run from the repository root:
//
//	go run examples/redact.go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/scan"
)

func main() {
	// Redactors default to the embedded rules and Go's stdlib regex engine.
	// Reuse one Redactor concurrently across goroutines.
	r, err := redact.New(
		redact.WithMinimumConfidence(scan.ConfidenceMedium),
	)
	if err != nil {
		log.Fatal(err)
	}

	const token = "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5" // betterleaks:allow

	// Redact a complete string.
	safe, err := r.String("GITHUB_TOKEN=" + token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(safe)

	// Redact a byte slice (unchanged slices are returned without copying).
	safeBytes, err := r.Bytes([]byte("token=" + token))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(safeBytes))

	// Stream an io.Reader into an io.Writer in input order.
	input := strings.NewReader("Authorization: Bearer " + token + "\n")
	if err := r.Redact(context.Background(), os.Stdout, input); err != nil {
		log.Fatal(err)
	}
}
