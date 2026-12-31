//nolint:exhaustruct // Object fields are populated incrementally by the decoders.
package gitobj

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
)

type Commit struct {
	Hash, TreeHash    Hash
	ParentHashes      []Hash
	Author, Committer object.Signature
	Message           string
}
type Tag struct {
	Hash, Target  Hash
	TargetType    ObjectType
	Name, Message string
	Tagger        object.Signature
}
type TreeEntry struct {
	Name string
	Mode filemode.FileMode
	Hash Hash
}
type Tree struct {
	Hash    Hash
	Entries []TreeEntry
	store   ObjectReader
}
type ChangeEntry struct {
	Name      string
	Tree      *Tree
	TreeEntry TreeEntry
}
type Change struct{ From, To ChangeEntry }
type Changes []*Change

// Raw text is already immutable in the scanner's object cache. Avoid copying
// whole objects when decoding trees and metadata.
func objectText(o EncodedObject) (string, error) {
	if o, ok := o.(interface{ Text() string }); ok {
		return o.Text(), nil
	}
	r, err := o.Reader()
	if err != nil {
		return "", err
	}
	defer r.Close()
	var b strings.Builder
	_, err = io.Copy(&b, r)
	return b.String(), err
}

func parseID(s string, size int) (Hash, error) {
	if len(s) != size*2 {
		return Hash{}, errors.New("malformed Git object ID")
	}
	var id Hash
	id.ResetBySize(size)
	if _, err := hex.Decode(id.data[:size], []byte(s)); err != nil {
		return Hash{}, errors.New("malformed Git object ID")
	}
	return id, nil
}

func DecodeCommit(_ ObjectReader, o EncodedObject) (*Commit, error) {
	if o.Type() != CommitObject {
		return nil, ErrObjectNotFound
	}
	raw, err := objectText(o)
	if err != nil {
		return nil, err
	}
	header, message, _ := strings.Cut(raw, "\n\n")
	c, state := &Commit{Hash: o.Hash(), Message: message}, 0
	for line := range strings.SplitSeq(header, "\n") {
		key, value, _ := strings.Cut(line, " ")
		if state == 0 {
			if key != "tree" {
				return nil, errors.New("malformed Git commit: tree header must be first")
			}
			if c.TreeHash, err = parseID(value, c.Hash.Size()); err != nil {
				return nil, err
			}
			state = 1
			continue
		}
		if state == 1 && key == "parent" {
			id, err := parseID(value, c.Hash.Size())
			if err != nil {
				return nil, err
			}
			c.ParentHashes = append(c.ParentHashes, id)
			continue
		}
		if state <= 2 {
			state = 3
			if key == "author" {
				c.Author.Decode([]byte(value))
				continue
			}
		}
		if state == 3 {
			state = 4
			if key == "committer" {
				c.Committer.Decode([]byte(value))
			}
		}
	}
	return c, nil
}

func DecodeTag(_ ObjectReader, o EncodedObject) (*Tag, error) {
	if o.Type() != TagObject {
		return nil, ErrObjectNotFound
	}
	raw, err := objectText(o)
	if err != nil {
		return nil, err
	}
	header, message, _ := strings.Cut(raw, "\n\n")
	t, state := &Tag{Hash: o.Hash(), Message: message}, 0
	for line := range strings.SplitSeq(header, "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch state {
		case 0:
			if key != "object" {
				return nil, errors.New("malformed Git tag: object header must be first")
			}
			t.Target, err = parseID(value, t.Hash.Size())
		case 1:
			if key != "type" {
				return nil, errors.New("malformed Git tag: type header must follow object")
			}
			t.TargetType, err = ParseObjectType(value)
		case 2:
			if key != "tag" {
				return nil, errors.New("malformed Git tag: tag header must follow type")
			}
			t.Name = value
		case 3:
			if key == "tagger" {
				t.Tagger.Decode([]byte(value))
			}
		}
		if err != nil {
			return nil, err
		}
		state++
	}
	if state < 3 {
		return nil, errors.New("malformed Git tag: missing header")
	}
	// Like go-git, a trailing armored signature is metadata, not tag text.
	last := -1
	for pos := 0; pos < len(message); {
		line, _, _ := strings.Cut(message[pos:], "\n")
		for _, marker := range []string{"-----BEGIN PGP SIGNATURE-----", "-----BEGIN PGP MESSAGE-----", "-----BEGIN SIGNED MESSAGE-----", "-----BEGIN SSH SIGNATURE-----"} {
			if strings.HasPrefix(line, marker) {
				last = pos
				break
			}
		}
		pos += len(line) + 1
	}
	if last >= 0 {
		t.Message = message[:last]
	}
	return t, nil
}

// ParseObjectType parses a canonical non-delta Git object type name.
func ParseObjectType(s string) (ObjectType, error) {
	typ, err := plumbing.ParseObjectType(s)
	if err != nil || typ.IsDelta() || typ == AnyObject {
		return AnyObject, fmt.Errorf("invalid Git object type %q", s)
	}
	return typ, nil
}

// OpenTree returns the tree and its encoded entries. Entry names decoded from
// raw share its backing storage.
func OpenTree(store ObjectReader, o EncodedObject) (*Tree, string, error) {
	if o.Type() != TreeObject {
		return nil, "", ErrObjectNotFound
	}
	raw, err := objectText(o)
	if err != nil {
		return nil, "", err
	}
	return &Tree{Hash: o.Hash(), store: store}, raw, nil
}

// ParseEntry decodes the first entry and returns the unconsumed part of raw.
func (t *Tree) ParseEntry(raw string) (TreeEntry, string, error) {
	var entryMode filemode.FileMode
	switch {
	case strings.HasPrefix(raw, "100644 "):
		entryMode, raw = filemode.Regular, raw[len("100644 "):]
	case strings.HasPrefix(raw, "40000 "):
		entryMode, raw = filemode.Dir, raw[len("40000 "):]
	case strings.HasPrefix(raw, "100755 "):
		entryMode, raw = filemode.Executable, raw[len("100755 "):]
	default:
		mode, rest, ok := strings.Cut(raw, " ")
		if !ok {
			return TreeEntry{}, "", errors.New("malformed Git tree mode")
		}
		n, err := strconv.ParseUint(mode, 8, 32)
		if err != nil {
			return TreeEntry{}, "", err
		}
		entryMode, raw = canonicalMode(filemode.FileMode(n)), rest
	}
	name, rest, ok := strings.Cut(raw, "\x00")
	hashSize := t.Hash.Size()
	if !ok || name == "" || len(rest) < hashSize {
		return TreeEntry{}, "", errors.New("malformed Git tree entry")
	}
	id := Hash{sha256: t.Hash.sha256}
	copy(id.data[:hashSize], rest[:hashSize])
	return TreeEntry{Name: name, Mode: entryMode, Hash: id}, rest[hashSize:], nil
}

func DecodeTree(store ObjectReader, o EncodedObject) (*Tree, error) {
	t, raw, err := OpenTree(store, o)
	if err != nil {
		return nil, err
	}
	// Each entry has one NUL after its name. Hashes can contain extra NULs,
	// so also bound the estimate by the shortest possible encoded entry.
	if len(raw) != 0 {
		capacity := min(strings.Count(raw, "\x00"), len(raw)/(t.Hash.Size()+4), 4096)
		t.Entries = make([]TreeEntry, 0, capacity)
	}
	for len(raw) > 0 {
		var entry TreeEntry
		entry, raw, err = t.ParseEntry(raw)
		if err != nil {
			return nil, err
		}
		t.Entries = append(t.Entries, entry)
	}
	return t, nil
}

func (t *Tree) Encode(o *MemoryObject) error {
	o.SetType(TreeObject)
	w, err := o.Writer()
	if err != nil {
		return err
	}
	defer w.Close()
	for _, e := range t.Entries {
		if _, err := fmt.Fprintf(w, "%o %s\x00", e.Mode, e.Name); err != nil {
			return err
		}
		if _, err := w.Write(e.Hash.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

// Git canonicalizes historical mode bits when interpreting a tree.
func canonicalMode(mode filemode.FileMode) filemode.FileMode {
	switch mode & 0o170000 {
	case 0o040000:
		return filemode.Dir
	case 0o100000:
		if mode&0o111 != 0 {
			return filemode.Executable
		}
		return filemode.Regular
	case 0o120000:
		return filemode.Symlink
	default:
		return filemode.Submodule
	}
}
