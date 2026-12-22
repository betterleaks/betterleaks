package sources

import (
	"context"
	"maps"
	"sync"
)

// maxMetadataKeys caps distinct flat metadata keys per scan so a flat report
// summary stays bounded regardless of organization or repository size.
const maxMetadataKeys = 64

type metadataKey struct{}

type metadataCollector struct {
	mu     sync.Mutex
	values map[string]any
}

// WithMetadata attaches a per-scan metadata collector to ctx and returns a
// snapshot function that yields a copy of collected metadata (or nil if empty).
func WithMetadata(ctx context.Context) (context.Context, func() map[string]any) {
	if ctx == nil {
		ctx = context.Background()
	}
	c := &metadataCollector{} //nolint:exhaustruct // Values map is initialized lazily on first write.
	return context.WithValue(ctx, metadataKey{}, c), c.snapshot
}

// SetMetadataFlag records a boolean true flag for key in the current scan's
// metadata (combining monotonically via OR). Keys should be namespaced by
// source (for example, "git.partial_clone" or "git.shallow"). Writes that
// conflict with an existing non-bool key are ignored.
func SetMetadataFlag(ctx context.Context, key string) {
	if key == "" || ctx == nil {
		return
	}
	c, ok := ctx.Value(metadataKey{}).(*metadataCollector)
	if !ok || c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.values == nil {
		c.values = make(map[string]any)
	}
	if existing, exists := c.values[key]; exists {
		if _, ok := existing.(bool); !ok {
			return
		}
	} else if len(c.values) >= maxMetadataKeys {
		return
	}
	c.values[key] = true
}

// AddMetadataCount adds a positive delta to an integer counter in the scan's
// metadata. Keys should be namespaced by source (for example,
// "git.commits_scanned" or "fs.files_scanned"). Non-positive deltas, calls
// without a collector, and writes conflicting with a non-int64 key are ignored.
func AddMetadataCount(ctx context.Context, key string, delta int64) {
	if delta <= 0 || key == "" || ctx == nil {
		return
	}
	c, ok := ctx.Value(metadataKey{}).(*metadataCollector)
	if !ok || c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.values == nil {
		c.values = make(map[string]any)
	}
	var prev int64
	if existing, exists := c.values[key]; exists {
		var ok bool
		if prev, ok = existing.(int64); !ok {
			return
		}
	} else if len(c.values) >= maxMetadataKeys {
		return
	}
	c.values[key] = prev + delta
}

// MergeMetadata folds src into *dst using the same monoidal rules as the
// per-scan collector: positive int64 counts sum, true bool flags OR, zero/false
// or type-conflicting entries are ignored, and distinct keys are bounded by
// maxMetadataKeys.
func MergeMetadata(dst *map[string]any, src map[string]any) {
	if len(src) == 0 {
		return
	}
	for k, v := range src {
		if k == "" {
			continue
		}
		switch next := v.(type) {
		case int64:
			if next <= 0 {
				continue
			}
			var prev int64
			if existing, exists := (*dst)[k]; exists {
				var ok bool
				if prev, ok = existing.(int64); !ok {
					continue
				}
			} else if len(*dst) >= maxMetadataKeys {
				continue
			}
			if *dst == nil {
				*dst = make(map[string]any, min(len(src), maxMetadataKeys))
			}
			(*dst)[k] = prev + next
		case bool:
			if !next {
				continue
			}
			if existing, exists := (*dst)[k]; exists {
				if _, ok := existing.(bool); !ok {
					continue
				}
			} else if len(*dst) >= maxMetadataKeys {
				continue
			}
			if *dst == nil {
				*dst = make(map[string]any, min(len(src), maxMetadataKeys))
			}
			(*dst)[k] = true
		}
	}
}

func (c *metadataCollector) snapshot() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.values) == 0 {
		return nil
	}
	return maps.Clone(c.values)
}
