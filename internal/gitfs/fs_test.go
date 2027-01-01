package gitfs

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data"), []byte("0123456789"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty"), nil, 0600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	for _, tc := range []struct {
		name string
		open func(string) (ReadOnlyFile, error)
	}{
		{"direct", func(n string) (ReadOnlyFile, error) { return OpenFile(root, n, false) }},
		{"mmap", func(n string) (ReadOnlyFile, error) { return OpenFile(root, n, true) }},
		{"path-mmap", func(n string) (ReadOnlyFile, error) { return OpenPath(dir, n, true) }},
		{"pool", func(n string) (ReadOnlyFile, error) { return NewFilePool(t.Context(), 1).OpenRoot(root, n, false) }},
		{"pool-mmap", func(n string) (ReadOnlyFile, error) { return NewFilePool(t.Context(), 1).OpenRoot(root, n, true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := tc.open("data")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.Close()) })
			require.Equal(t, int64(10), f.Size())
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for off := range int64(10) {
						var b [1]byte
						n, err := f.ReadAt(b[:], off)
						assert.NoError(t, err)
						assert.Equal(t, 1, n)
						assert.Equal(t, byte('0'+off), b[0])
					}
				})
			}
			wg.Wait()
			if sf, ok := f.(*File); ok {
				_, err = sf.Seek(3, io.SeekStart)
				require.NoError(t, err)
				data, err := io.ReadAll(sf)
				require.NoError(t, err)
				require.Equal(t, "3456789", string(data))
			}
			require.NoError(t, f.Close())
			_, err = f.ReadAt(make([]byte, 1), 0)
			require.Error(t, err, "closed files must not access released descriptors or unmapped memory")

			empty, err := tc.open("empty")
			require.NoError(t, err)
			require.Zero(t, empty.Size())
			_, err = empty.ReadAt(make([]byte, 1), 0)
			require.ErrorIs(t, err, io.EOF)
			require.NoError(t, empty.Close())
		})
	}
}

func TestFilePoolEviction(t *testing.T) {
	pool := NewFilePool(t.Context(), 3)
	type namedFile struct {
		name string
		file ReadOnlyFile
	}
	var files []namedFile
	for directory := range 2 {
		dir := t.TempDir()
		child := filepath.Join(dir, "child")
		require.NoError(t, os.Mkdir(child, 0700))
		root, err := os.OpenRoot(child)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, root.Close()) })
		for n := range 12 {
			name := fmt.Sprintf("%d-%d", directory, n)
			require.NoError(t, os.WriteFile(filepath.Join(child, name), []byte(name), 0600))
			f, err := pool.OpenRoot(root, name, false)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.Close()) })
			files = append(files, namedFile{name: name, file: f})
		}
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for n := range 100 {
				entry := files[(n+worker)%len(files)]
				b := make([]byte, len(entry.name))
				_, err := entry.file.ReadAt(b, 0)
				assert.NoError(t, err)
				assert.Equal(t, entry.name, string(b))
				pool.mu.Lock()
				assert.LessOrEqual(t, len(pool.files), 3, "reads across roots must share the descriptor bound")
				pool.mu.Unlock()
			}
		})
	}
	wg.Wait()
	for _, entry := range files {
		require.NoError(t, entry.file.Close())
		require.NoError(t, entry.file.Close())
		_, err := entry.file.ReadAt(make([]byte, 1), 0)
		require.ErrorIs(t, err, os.ErrClosed)
	}
	require.Empty(t, pool.files, "closing every logical file must release all descriptors")
}

func TestFilePoolBusyCancellation(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data"), []byte("data"), 0600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pool := NewFilePool(ctx, 1)
	f, err := pool.OpenRoot(root, "data", false)
	require.NoError(t, err)
	defer f.Close()
	pinned := f.(*pooledFile)
	handle, err := pinned.acquire()
	require.NoError(t, err)
	defer pinned.release()
	done := make(chan error, 1)
	go func() {
		other, err := pool.OpenRoot(root, "data", false)
		if other != nil {
			other.Close()
		}
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("waiting for a descriptor ignored cancellation")
	}
	b := make([]byte, 4)
	_, err = handle.ReadAt(b, 0)
	require.NoError(t, err, "an active descriptor must not be evicted")
	require.Equal(t, "data", string(b))
}

func TestFilePoolReopenValidation(t *testing.T) {
	for _, change := range []string{"replace", "truncate", "escape"} {
		t.Run(change, func(t *testing.T) {
			if change == "escape" && runtime.GOOS == "windows" {
				t.Skip("symlink creation can require privileges on Windows")
			}
			parent := t.TempDir()
			dir := filepath.Join(parent, "root")
			require.NoError(t, os.Mkdir(dir, 0700))
			name := filepath.Join(dir, "data")
			require.NoError(t, os.WriteFile(name, []byte("old"), 0600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("other"), 0600))
			root, err := os.OpenRoot(dir)
			require.NoError(t, err)
			defer root.Close()
			pool := NewFilePool(t.Context(), 1)
			f, err := pool.OpenRoot(root, "data", false)
			require.NoError(t, err)
			defer f.Close()
			other, err := pool.OpenRoot(root, "other", false) // Evict data before changing its path.
			require.NoError(t, err)
			defer other.Close()
			switch change {
			case "replace":
				require.NoError(t, os.Rename(name, name+".old"))
				require.NoError(t, os.WriteFile(name, []byte("new"), 0600))
			case "truncate":
				require.NoError(t, os.Truncate(name, 1))
			case "escape":
				require.NoError(t, os.Remove(name))
				require.NoError(t, os.WriteFile(filepath.Join(parent, "outside"), []byte("outside"), 0600))
				require.NoError(t, os.Symlink("../outside", name))
			}
			_, err = f.ReadAt(make([]byte, 3), 0)
			require.Error(t, err, "reopening must not read a replaced or unconfined file")
		})
	}
}

func TestConfinementAndReadDir(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "root")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "outside"), []byte("outside"), 0600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	_, err = OpenFile(root, "../outside", true)
	require.Error(t, err)
	_, err = OpenPath(dir, "../outside", true)
	require.Error(t, err)
	_, err = OpenFile(root, ".", true)
	require.Error(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "inside"), []byte("inside"), 0600))
	_, err = ReadDir(root, "inside")
	require.ErrorContains(t, err, "not a directory")

	if runtime.GOOS != "windows" {
		if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
			fifo := filepath.Join(dir, "pipe")
			out, err := exec.Command(mkfifo, fifo).CombinedOutput()
			require.NoError(t, err, "%s", out)
			_, _, err = OpenRegular(root, "pipe")
			require.ErrorContains(t, err, "not a regular file")
			_, err = ReadDir(root, "pipe")
			require.ErrorContains(t, err, "not a directory")
			require.NoError(t, os.Remove(fifo))
		}
		require.NoError(t, os.Symlink("../outside", filepath.Join(dir, "escape")))
		_, err = OpenFile(root, "escape", true)
		require.Error(t, err)
		require.NoError(t, os.Symlink("inside", filepath.Join(dir, "link")))
		f, err := OpenFile(root, "link", true)
		require.NoError(t, err)
		defer f.Close()
		data, err := io.ReadAll(f)
		require.NoError(t, err)
		require.Equal(t, "inside", string(data))
		entries, err := ReadDir(root, ".")
		require.NoError(t, err)
		require.Len(t, entries, 3)
	}
}
