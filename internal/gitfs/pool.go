package gitfs

import (
	"context"
	"errors"
	"os"
	"sync"
)

// FilePool bounds open descriptors for unmapped, immutable pack/index files.
// Reads pin a descriptor until completion; only idle files can be evicted.
// Closing the returned files releases all resources owned by the pool.
type FilePool struct {
	mu    sync.Mutex
	ready *sync.Cond
	ctx   context.Context
	limit int
	clock uint64
	files map[*pooledFile]struct{}
}

func NewFilePool(ctx context.Context, limit int) *FilePool {
	if limit < 1 {
		panic("gitfs: file pool limit must be positive")
	}
	p := &FilePool{ctx: ctx, limit: limit, files: make(map[*pooledFile]struct{}, limit)} //nolint:exhaustruct // Synchronization and clock start empty.
	p.ready = sync.NewCond(&p.mu)
	return p
}

// OpenRoot opens name under a persistent os.Root through the descriptor pool.
// Callers must close the returned file before closing root.
func (p *FilePool) OpenRoot(root *os.Root, name string, mmap bool) (ReadOnlyFile, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.makeRoom(); err != nil {
		return nil, err
	}
	f, err := OpenFile(root, name, mmap)
	if err != nil {
		return nil, err
	}
	if f.reader != nil {
		return f, nil // Mapped reads never acquire the pool lock.
	}
	result := &pooledFile{pool: p, root: root, name: name, info: f.info, file: f.File} //nolint:exhaustruct // Readers and lifecycle start empty.
	p.files[result] = struct{}{}
	p.touch(result)
	return result, nil
}

// makeRoom runs with mu held.
func (p *FilePool) makeRoom() error {
	var stop func() bool
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	for {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if len(p.files) < p.limit {
			return nil
		}
		var oldest *pooledFile
		for f := range p.files {
			if f.readers == 0 && (oldest == nil || f.used < oldest.used) {
				oldest = f
			}
		}
		if oldest != nil {
			err := oldest.file.Close()
			oldest.file = nil
			delete(p.files, oldest)
			return err
		}
		if stop == nil {
			stop = context.AfterFunc(p.ctx, func() {
				p.mu.Lock()
				p.ready.Broadcast()
				p.mu.Unlock()
			})
		}
		p.ready.Wait()
	}
}

func (p *FilePool) touch(f *pooledFile) {
	p.clock++
	f.used = p.clock
}

// pooledFile reopens its descriptor under root on demand while validating that
// the underlying immutable file has not changed. All handle and lifecycle
// fields are protected by pool.mu.
type pooledFile struct {
	pool    *FilePool
	root    *os.Root
	name    string
	info    os.FileInfo
	file    *os.File
	readers int
	used    uint64
	closed  bool
	err     error
}

func (f *pooledFile) acquire() (*os.File, error) {
	p := f.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if f.closed {
		return nil, os.ErrClosed
	}
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	if f.file == nil {
		if err := p.makeRoom(); err != nil {
			return nil, err
		}
		if f.file == nil {
			file, info, err := OpenRegular(f.root, f.name)
			if err != nil {
				return nil, err
			}
			if !os.SameFile(f.info, info) || f.info.Size() != info.Size() || !f.info.ModTime().Equal(info.ModTime()) {
				file.Close()
				return nil, errors.New("git pack or index changed while scanning")
			}
			f.file = file
			p.files[f] = struct{}{}
		}
	}
	f.readers++
	return f.file, nil
}

func (f *pooledFile) release() {
	p := f.pool
	p.mu.Lock()
	f.readers--
	p.touch(f)
	if f.readers == 0 {
		p.ready.Broadcast()
	}
	p.mu.Unlock()
}

func (f *pooledFile) Size() int64 { return f.info.Size() }
func (f *pooledFile) ReadAt(b []byte, off int64) (int, error) {
	file, err := f.acquire()
	if err != nil {
		return 0, err
	}
	defer f.release()
	return file.ReadAt(b, off)
}
func (f *pooledFile) Close() error {
	p := f.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if !f.closed {
		f.closed = true
		if f.file != nil {
			f.err = f.file.Close()
			f.file = nil
			delete(p.files, f)
			p.ready.Broadcast()
		}
	}
	return f.err
}

var _ ReadOnlyFile = (*pooledFile)(nil)
