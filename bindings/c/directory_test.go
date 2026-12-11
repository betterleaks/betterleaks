//go:build cgo && betterleaks_ffi

package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/sources"
	"golang.org/x/sys/unix"
)

func TestDirectoryRejectsReplacedEntries(t *testing.T) {
	for _, kind := range []string{"file", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			root, outside := t.TempDir(), t.TempDir()
			victim := filepath.Join(root, "entry")
			target := filepath.Join(outside, "secret")
			if err := os.WriteFile(target, []byte(testToken), 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "directory" {
				target = outside
				if err := os.Mkdir(victim, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(victim, []byte("safe"), 0600); err != nil {
				t.Fatal(err)
			}
			w := new(warnings)
			src, err := scannerForTest(t, testConfig, nil).openDirectory(root, slog.New(w))
			if err != nil {
				t.Fatal(err)
			}
			defer src.root.Close()
			// Swap precisely between ReadDir and openat without relying on timing.
			src.prefilter = func(attrs map[string]string) bool {
				if attrs[sources.AttrPath] == victim {
					if err := os.Remove(victim); err != nil {
						t.Fatal(err)
					}
					if kind == "fifo" {
						if err := unix.Mkfifo(victim, 0600); err != nil {
							t.Fatal(err)
						}
					} else if err := os.Symlink(target, victim); err != nil {
						t.Fatal(err)
					}
				}
				return false
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			seen := false
			err = src.Fragments(ctx, func(sources.Fragment, error) error { seen = true; return nil })
			if err != nil || seen || w.count.Load() != 1 {
				t.Fatalf("saw content=%t, warnings=%d, err=%v", seen, w.count.Load(), err)
			}
		})
	}
}

func TestDirectoryPinsRoot(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("safe"), 0600); err != nil {
		t.Fatal(err)
	}
	s := scannerForTest(t, testConfig, nil)
	src, err := s.openDirectory(root, slog.New(new(warnings)))
	if err != nil {
		t.Fatal(err)
	}
	defer src.root.Close()
	if err := os.Rename(root, filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), root); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, root + "/", root + "/.", root + "/././/"} {
		if unexpected, err := s.openDirectory(path, slog.New(new(warnings))); err == nil {
			unexpected.root.Close()
			t.Fatalf("accepted symlink root %q", path)
		}
	}
	var got string
	err = src.Fragments(t.Context(), func(f sources.Fragment, err error) error { got += f.Raw; return err })
	if err != nil || got != "safe" {
		t.Fatalf("got %q, err=%v", got, err)
	}
}

func TestDirectoryReadLimitAfterStat(t *testing.T) {
	for _, extra := range []string{"", "!"} {
		w := new(warnings)
		src := directorySource{maxBytes: int64(len(testToken)), logger: slog.New(w)}
		var got string
		err := src.read(t.Context(), "input.env", strings.NewReader(testToken+extra), func(f sources.Fragment, err error) error { got += f.Raw; return err })
		if err != nil || got != testToken || w.count.Load() != uint64(len(extra)) {
			t.Fatalf("got %d bytes, warnings=%d, err=%v", len(got), w.count.Load(), err)
		}
	}
}

func TestDirectoryUsesOpenedEntryType(t *testing.T) {
	root := t.TempDir()
	entry := filepath.Join(root, "entry")
	if err := os.WriteFile(entry, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	w := new(warnings)
	src, err := scannerForTest(t, testConfig, nil).openDirectory(root, slog.New(w))
	if err != nil {
		t.Fatal(err)
	}
	defer src.root.Close()
	// Make the type observed at enumeration stale before openat.
	swapped := false
	src.prefilter = func(attrs map[string]string) bool {
		if !swapped && attrs[sources.AttrPath] == entry {
			swapped = true
			if err := os.Remove(entry); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(entry, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(entry, "child.txt"), []byte("child"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return false
	}
	var got string
	err = src.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		got += f.Raw
		return err
	})
	if err != nil || got != "child" || w.count.Load() != 0 {
		t.Fatalf("got %q, warnings=%d, err=%v", got, w.count.Load(), err)
	}
}
