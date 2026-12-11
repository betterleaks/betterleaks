//go:build cgo && betterleaks_ffi

package main

import "sync"

// All handle types share an ID space. A stale or wrong-kind ID can never
// acquire another object. A lookup retains the object even after removal.
var handles struct {
	sync.RWMutex
	next uint64
}

type registry[T any] map[uint64]T

func (r registry[T]) add(value T) (uint64, error) {
	handles.Lock()
	defer handles.Unlock()
	if handles.next == ^uint64(0) {
		return 0, failure(statusInternal, "native handle space exhausted")
	}
	handles.next++
	r[handles.next] = value
	return handles.next, nil
}

func (r registry[T]) get(id uint64) (T, error) {
	handles.RLock()
	v, ok := r[id]
	handles.RUnlock()
	if !ok {
		return v, failure(statusInvalid, "invalid native handle")
	}
	return v, nil
}

func (r registry[T]) remove(id uint64) T {
	handles.Lock()
	defer handles.Unlock()
	v := r[id]
	delete(r, id)
	return v
}
