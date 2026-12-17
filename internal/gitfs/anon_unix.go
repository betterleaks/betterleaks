//go:build unix

package gitfs

import "golang.org/x/sys/unix"

// AllocAnon reserves size bytes of anonymous read-write memory outside the Go
// heap so large bounded caches do not trigger Go's GOGC 2x heap amplification.
func AllocAnon(size int) ([]byte, error) {
	if size <= 0 {
		return nil, nil
	}
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
}

// FreeAnon releases a slice returned by AllocAnon.
func FreeAnon(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return unix.Munmap(b)
}
