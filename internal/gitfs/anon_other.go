//go:build !unix

package gitfs

func AllocAnon(size int) ([]byte, error) {
	if size <= 0 {
		return nil, nil
	}
	return make([]byte, size), nil
}

func FreeAnon([]byte) error { return nil }
