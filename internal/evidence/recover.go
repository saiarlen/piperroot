package evidence

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Recover only completed, hash-verifiable manifest records. Never rewrite the manifest.
func Recover(ctx context.Context, dir string) (Case, error) {
	var c Case
	if _, e := os.Lstat(filepath.Join(dir, "case.json")); !errors.Is(e, os.ErrNotExist) {
		return c, errors.New("case already sealed or inaccessible")
	}
	if e := Load(dir, "started.json", &c); e != nil {
		return c, e
	}
	if c.ID == "" || c.CollectionID == "" || c.Entries != 0 || c.Files != 0 || c.Issues != 0 || c.Bytes != 0 {
		return c, errors.New("invalid starting metadata")
	}
	prefix, tail, e := completePrefix(ctx, dir)
	if e != nil {
		return c, e
	}
	c.RecoveryBytes = &prefix
	if tail > 0 {
		c.Warnings = append(c.Warnings, "Uncommitted trailing manifest bytes excluded. Original retained.")
	}
	hash, e := walk(ctx, dir, &prefix, func(a Artifact) error {
		c.Entries++
		if a.Issue != "" {
			c.Issues++
		}
		if a.Object != "" {
			f, e := Open(dir, a.Object, false)
			if e != nil {
				return e
			}
			defer f.Close()
			i, e := f.Stat()
			if e != nil {
				return e
			}
			sum, e := Hash(Reader{ctx, f})
			if e != nil {
				return e
			}
			if sum != a.SHA256 || i.Size() != a.Collected {
				return errors.New("damaged object, recovery refused")
			}
			c.Files++
			c.Bytes += a.Collected
		}
		return nil
	})
	if e != nil {
		return c, e
	}
	c.ManifestSHA256 = hash
	c.Partial = true
	c.End = time.Now().UTC()
	c.Warnings = append(c.Warnings, "Recovered from interrupted acquisition. Only completed manifest entries included. End time is recovery time.")
	if e = Save(filepath.Join(dir, "case.json"), c); e != nil {
		return c, e
	}
	return Verify(ctx, dir, "", nil)
}

// An interrupted encoder may leave one unfinished record. All committed lines
// still undergo normal validation and hashing. Never rewrite the original.
func completePrefix(ctx context.Context, dir string) (int64, int64, error) {
	f, e := Open(dir, Manifest, false)
	if e != nil {
		return 0, 0, e
	}
	defer f.Close()
	r := bufio.NewReader(Reader{ctx, f})
	var offset, tail int64
	for {
		part, err := r.ReadSlice('\n')
		tail += int64(len(part))
		if tail > 1<<20 {
			return 0, 0, errors.New("manifest line too large")
		}
		switch err {
		case nil:
			offset += tail
			tail = 0
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			return offset, tail, nil
		default:
			return 0, 0, err
		}
	}
}
