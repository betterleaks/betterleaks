// Package ownedsource registers internal built-in Source implementations that
// transfer pooled chunk buffers directly to scan.Scanner without copying.
//
// Matching is by exact dynamic type (reflect.Type) rather than interface
// assertion so that any decorator struct-embedding a registered source
// (for example, `type Wrapped struct { *filesystem.Files }`) does not match
// and always falls back to Source.Fragments.
package ownedsource

import (
	"context"
	"reflect"
	"sync"

	"github.com/betterleaks/betterleaks/v2/sources"
)

// YieldFunc receives a fragment and an optional pooled backing buffer owned by
// the scanner once YieldFunc is called.
type YieldFunc func(fragment sources.Fragment, ownedBuf *[]byte, err error) error

// Runner streams fragments with optional pooled buffer ownership from a
// concrete source value.
type Runner func(ctx context.Context, source sources.Source, yield YieldFunc) error

var registry sync.Map // map[reflect.Type]Runner

// Register associates the exact concrete source type T with fn.
// Built-in sources call Register from package init.
func Register[T sources.Source](fn func(ctx context.Context, src T, yield YieldFunc) error) {
	typ := reflect.TypeFor[T]()
	registry.Store(typ, Runner(func(ctx context.Context, source sources.Source, yield YieldFunc) error {
		return fn(ctx, source.(T), yield)
	}))
}

// Lookup returns the owned-buffer runner for source's exact dynamic type, or
// nil if source is not a registered concrete type (including any decorator
// embedding a registered type).
func Lookup(source sources.Source) Runner {
	if source == nil {
		return nil
	}
	v, ok := registry.Load(reflect.TypeOf(source))
	if !ok {
		return nil
	}
	return v.(Runner)
}
