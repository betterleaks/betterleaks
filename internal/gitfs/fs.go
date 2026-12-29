// Package gitfs provides confined, read-only Git file access backed by os.Root.
package gitfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
)

// ReadOnlyFile is a confined, immutable file supporting concurrent ReadAt.
type ReadOnlyFile interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// ErrSpecialFile reports a FIFO, device, socket, or other special file
// encountered where Git storage expects a regular file or directory.
var ErrSpecialFile = errors.New("git storage is not a regular file")

// OpenRegular opens name under root without blocking on FIFOs and verifies it
// is a regular file.
func OpenRegular(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|NonBlocking, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, errors.Join(err, errors.New("git storage is not a regular file"))
	}
	if !info.Mode().IsRegular() {
		file.Close()
		if info.IsDir() {
			return nil, nil, errors.New("git storage is not a regular file")
		}
		return nil, nil, ErrSpecialFile
	}
	return file, info, nil
}

// OpenFile opens a confined regular file under root, optionally memory-mapping
// it and closing the underlying OS descriptor.
func OpenFile(root *os.Root, name string, mmap bool) (*File, error) {
	file, info, err := OpenRegular(root, name)
	if err != nil {
		return nil, err
	}
	result := &File{File: file, info: info} //nolint:exhaustruct // Mapping and close bookkeeping start empty.
	if mmap && info.Size() > 0 && info.Size() <= int64(int(^uint(0)>>1)) {
		if data, err := mapFile(file, int(info.Size())); err == nil {
			result.data = data
			result.reader = bytes.NewReader(data)
			file.Close()
		}
	}
	return result, nil
}

// OpenPath opens a confined regular file at name inside dir.
func OpenPath(dir, name string, mmap bool) (*File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return OpenFile(root, name, mmap)
}

// ReadDir lists a confined directory under root without blocking on FIFOs,
// returning entries sorted by name.
func ReadDir(root *os.Root, name string) ([]os.FileInfo, error) {
	dir, err := root.OpenFile(name, os.O_RDONLY|NonBlocking, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	dirInfo, err := dir.Stat()
	if err != nil || !dirInfo.IsDir() {
		return nil, errors.Join(err, errors.New("git storage is not a directory"))
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	info := make([]os.FileInfo, 0, len(entries))
	for _, e := range entries {
		i, err := e.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // Preserve the remaining entries during concurrent ref updates.
		}
		if err != nil {
			return nil, err
		}
		info = append(info, i)
	}
	slices.SortFunc(info, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
	return info, nil
}

// File closes the OS descriptor after mapping. ReadAt is concurrent; Read and
// Seek are for a single caller, like os.File's shared offset. Close must follow
// the completion of all readers.
type File struct {
	*os.File
	info   os.FileInfo
	data   []byte
	reader *bytes.Reader
	once   sync.Once
	err    error
}

func (f *File) Size() int64   { return f.info.Size() }
func (f *File) Bytes() []byte { return f.data }
func (f *File) ReadAt(b []byte, off int64) (int, error) {
	if f.reader != nil {
		return f.reader.ReadAt(b, off)
	}
	return f.File.ReadAt(b, off)
}
func (f *File) Read(b []byte) (int, error) {
	if f.reader != nil {
		return f.reader.Read(b)
	}
	return f.File.Read(b)
}
func (f *File) Seek(off int64, whence int) (int64, error) {
	if f.reader != nil {
		return f.reader.Seek(off, whence)
	}
	return f.File.Seek(off, whence)
}
func (f *File) Close() error {
	f.once.Do(func() {
		if f.reader != nil {
			f.err = unmapFile(f.data)
			f.reader, f.data = nil, nil
		} else {
			f.err = f.File.Close()
		}
	})
	return f.err
}

var _ ReadOnlyFile = (*File)(nil)
