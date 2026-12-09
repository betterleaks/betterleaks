package ownedsource_test

import (
	"context"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/ownedsource"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type concreteSource struct{}

func (*concreteSource) Fragments(context.Context, sources.FragmentsFunc) error { return nil }

type embeddedSource struct {
	*concreteSource
}

func TestLookupMatchesExactDynamicTypeOnly(t *testing.T) {
	called := false
	ownedsource.Register(func(_ context.Context, _ *concreteSource, _ ownedsource.YieldFunc) error {
		called = true
		return nil
	})

	if ownedsource.Lookup(nil) != nil {
		t.Fatal("expected nil runner for nil source")
	}

	direct := &concreteSource{}
	runner := ownedsource.Lookup(direct)
	if runner == nil {
		t.Fatal("expected runner for registered concrete source")
	}
	if err := runner(t.Context(), direct, nil); err != nil {
		t.Fatalf("unexpected runner error: %v", err)
	}
	if !called {
		t.Fatal("registered runner was not invoked")
	}

	embedded := &embeddedSource{concreteSource: direct}
	if ownedsource.Lookup(embedded) != nil {
		t.Fatal("expected nil runner for struct embedding registered source")
	}
}
