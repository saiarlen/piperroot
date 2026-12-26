package evidence

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"piperroot/configs"
	"strings"
	"syscall"
	"time"
)

var Version = "1.0.0-dev"

const Manifest = "manifests/files.jsonl"

type Case struct {
	StagedStorage bool     `json:",omitempty"`
	Scope         []string `json:",omitempty"`
	Live          bool     `json:",omitempty"`
	ReportOnly    bool     `json:",omitempty"`
	// RecoveryBytes delimits a verified, newline-terminated prefix after an interrupted append.
	RecoveryBytes                                                                     *int64 `json:",omitempty"`
	Pin                                                                               string `json:"-"`
	ID, CollectionID, Host, Operator, Version, ExecutableSHA256, Root, ManifestSHA256 string
	Start, End                                                                        time.Time
	Config                                                                            configs.Config
	Entries, Files, Issues                                                            int
	Bytes                                                                             int64
	Partial                                                                           bool
	Warnings                                                                          []string
}
type Artifact struct {
	SkipReason                      string `json:",omitempty"`
	Deferred                        bool   `json:",omitempty"`
	Path, Kind, Link, SHA256, Issue string
	Object                          string
	Mode                            uint32
	UID, GID                        uint32
	Inode, Device                   uint64
	Size, Collected                 int64
	Mod, Access, Change             time.Time
	Birth                           *time.Time
	Capability                      string
}
type Progress func(stage string, files, records, volume int64)

func Meta(p string, i fs.FileInfo) Artifact {
	s := i.Sys().(*syscall.Stat_t)
	a := Artifact{Path: p, Kind: i.Mode().Type().String(), Mode: uint32(s.Mode), UID: s.Uid, GID: s.Gid, Device: uint64(s.Dev), Inode: s.Ino, Size: i.Size(), Mod: i.ModTime().UTC()}
	if i.Mode().IsRegular() {
		a.Kind = "file"
	} else if i.IsDir() {
		a.Kind = "directory"
	} else if i.Mode()&fs.ModeSymlink != 0 {
		a.Kind = "symlink"
	}
	times(&a, s)
	return a
}

var ErrSpaceReserve = errors.New("free space reserve reached")

func FreeBytes(dir string) (int64, error) {
	var s unix.Statfs_t
	if e := unix.Statfs(dir, &s); e != nil {
		return 0, e
	}
	return int64(s.Bavail) * int64(s.Bsize), nil
}

func Space(dir string, reserve int64) error {
	free, err := FreeBytes(dir)
	if err != nil {
		return err
	}
	if free <= reserve {
		return ErrSpaceReserve
	}
	return nil
}

// Open every component relative to a pinned directory. Never follow a link.
func Open(dir, name string, folder bool) (*os.File, error) {
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	return openFrom(fd, name, folder)
}

// OpenBelow keeps a deliberately selected filesystem root pinned across reads.
func OpenBelow(root *os.File, name string, folder bool) (*os.File, error) {
	fd, e := unix.FcntlInt(root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return openFrom(fd, name, folder)
}

func openFrom(fd int, name string, folder bool) (*os.File, error) {
	if !fs.ValidPath(name) {
		unix.Close(fd)
		return nil, fmt.Errorf("unsafe relative path %q", name)
	}
	if name != "." {
		parts := strings.Split(name, "/")
		for j, p := range parts {
			flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
			if j < len(parts)-1 || folder {
				flags |= unix.O_DIRECTORY
			}
			n, err := openComponent(fd, p, flags)
			unix.Close(fd)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			fd = n
		}
	}
	f := os.NewFile(uintptr(fd), name)
	i, e := f.Stat()
	if e != nil || (!folder && !i.Mode().IsRegular()) || (folder && !i.IsDir()) {
		f.Close()
		return nil, errors.New("unexpected object type")
	}
	return f, nil
}
func New(p string) (*os.File, error) { return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) }
func Save(p string, v any) error {
	// Publish a synced marker without exposing an incomplete seal or replacing a prior file.
	dir := filepath.Dir(p)
	f, e := os.CreateTemp(dir, ".piper-pending-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name()) // only this call's unpublished temporary name
	if e = json.NewEncoder(f).Encode(v); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e != nil || ce != nil {
		return errors.Join(e, ce)
	}
	if e = os.Link(f.Name(), p); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type Reader struct {
	Ctx context.Context
	R   io.Reader
}

func (r Reader) Read(p []byte) (int, error) {
	if err := r.Ctx.Err(); err != nil {
		return 0, err
	}
	return r.R.Read(p)
}
func Hash(r io.Reader) (string, error) {
	h := sha256.New()
	_, e := io.Copy(h, r)
	return fmt.Sprintf("%x", h.Sum(nil)), e
}
func Digest(dir, name string) (string, error) { return DigestContext(context.Background(), dir, name) }
func DigestContext(ctx context.Context, dir, name string) (string, error) {
	f, e := Open(dir, name, false)
	if e != nil {
		return "", e
	}
	defer f.Close()
	return Hash(Reader{ctx, f})
}
func Load(dir, name string, v any) error { return load(dir, name, v, nil) }
func load(dir, name string, v any, digest *string) error {
	f, e := Open(dir, name, false)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4<<20))
	if e != nil {
		return e
	}
	if len(b) >= 4<<20 {
		return errors.New("oversized metadata")
	}
	if digest != nil {
		*digest = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	return json.Unmarshal(b, v)
}
func Walk(ctx context.Context, dir string, fn func(Artifact) error) (string, error) {
	var c Case
	if e := Load(dir, "case.json", &c); e != nil {
		return "", e
	}
	return walk(ctx, dir, c.RecoveryBytes, fn)
}
func walk(ctx context.Context, dir string, prefix *int64, fn func(Artifact) error) (string, error) {
	f, e := Open(dir, Manifest, false)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	var input io.Reader = Reader{ctx, f}
	if prefix != nil {
		st, err := f.Stat()
		if err != nil {
			return "", err
		}
		if *prefix < 0 || *prefix > st.Size() {
			return "", errors.New("invalid recovered manifest size")
		}
		input = io.LimitReader(input, *prefix)
	}
	s := bufio.NewScanner(io.TeeReader(input, h))
	s.Buffer(nil, 1<<20)
	n := 0
	for s.Scan() {
		n++
		var a Artifact
		if e = json.Unmarshal(s.Bytes(), &a); e != nil {
			return "", e
		}
		if !fs.ValidPath(a.Path) || a.Collected < 0 || a.Object != "" && a.Object != fmt.Sprintf("evidence/%09d", n) {
			return "", fmt.Errorf("invalid manifest entry %d", n)
		}
		if a.Deferred {
			if a.Kind != "file" || a.Object != "" || a.SHA256 != "" || a.Collected != 0 || a.Size < 0 || a.Issue != "" {
				return "", fmt.Errorf("invalid deferred file at entry %d", n)
			}
		} else if a.Object == "" {
			if a.SHA256 != "" || a.Collected != 0 || ((a.Kind == "file" || a.Kind == "snapshot") && a.Issue == "") {
				return "", fmt.Errorf("missing object reference at entry %d", n)
			}
		} else if a.Size < 0 || a.Collected > a.Size || a.Collected != a.Size && a.Issue == "" || len(a.SHA256) != 64 || a.Kind != "file" && a.Kind != "snapshot" {
			return "", fmt.Errorf("invalid object metadata at entry %d", n)
		}
		if e = fn(a); e != nil {
			return "", e
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), s.Err()
}
func Verify(ctx context.Context, dir, pin string, progress Progress) (Case, error) {
	var c Case
	var digest string
	if e := load(dir, "case.json", &c, &digest); e != nil {
		return c, e
	}
	c.Pin = digest
	if c.ID == "" || c.CollectionID == "" || c.RecoveryBytes != nil && !c.Partial || c.Issues > 0 && !c.Partial {
		return c, errors.New("invalid case identity or partial status")
	}
	if pin != "" && !strings.EqualFold(pin, digest) {
		return c, errors.New("case digest differs from trusted value")
	}
	var entries, files, issues int
	var size int64
	sum, e := walk(ctx, dir, c.RecoveryBytes, func(a Artifact) error {
		entries++
		if a.Deferred && (!c.Live || !c.ReportOnly) {
			return errors.New("deferred file outside a live report scan")
		}
		if a.Issue != "" {
			issues++
		}
		if a.Object == "" {
			return nil
		}
		f, e := Open(dir, a.Object, false)
		if e != nil {
			return e
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return e
		}
		if st.Size() != a.Collected {
			return fmt.Errorf("size mismatch for %q", a.Path)
		}
		hash, e := Hash(Reader{ctx, io.LimitReader(f, a.Collected+1)})
		if e != nil {
			return e
		}
		if st.Size() != a.Collected || hash != a.SHA256 {
			return fmt.Errorf("integrity mismatch for %q", a.Path)
		}
		files++
		size += a.Collected
		if progress != nil {
			progress("Verify", int64(files), 0, size)
		}
		return nil
	})
	if e != nil {
		return c, e
	}
	if sum != c.ManifestSHA256 || entries != c.Entries || issues != c.Issues || files != c.Files || size != c.Bytes {
		return c, errors.New("manifest integrity mismatch")
	}
	objects, e := Open(dir, "evidence", true)
	if e != nil {
		return c, e
	}
	defer objects.Close()
	count := 0
	for {
		if e := ctx.Err(); e != nil {
			return c, e
		}
		names, err := objects.Readdirnames(256)
		count += len(names)
		if err == io.EOF {
			break
		}
		if err != nil {
			return c, err
		}
	}
	if count != files {
		if c.RecoveryBytes == nil || count < files {
			return c, errors.New("unexpected unmanifested evidence objects")
		}
		c.Warnings = append(c.Warnings, fmt.Sprintf("%d unmanifested objects in partial case excluded", count-files))
	}
	if end, err := DigestContext(ctx, dir, "case.json"); err != nil || end != digest {
		return c, errors.New("case metadata changed during verification")
	}
	return c, nil
}
func Dir(p string) (string, error) {
	p, e := filepath.Abs(p)
	if e != nil {
		return "", e
	}
	return filepath.EvalSymlinks(p)
}
