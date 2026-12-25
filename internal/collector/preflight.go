package collector

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	ev "piperroot/internal/evidence"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type FileCheck struct {
	Path   string
	Status string
	Bytes  int64
}

func singleLink(i fs.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

// Probe reads no evidence bytes. It repeats the same file restrictions as
// collection, without creating a case or contacting services. Recheck on use.
func Probe(ctx context.Context, o Options) ([]FileCheck, error) {
	if err := o.Config.Check(); err != nil {
		return nil, err
	}
	if !o.Config.ExactFiles || o.Live == (o.Root != "") || o.DB.Enabled() || o.Docker != "" || o.StagedStorage {
		return nil, errors.New("file check requires ExactFiles, one source and no service or storage overrides")
	}
	if o.Live {
		if runtime.GOOS != "linux" || o.Config.LiveSeconds == 0 || o.Config.LiveEntriesPerSecond == 0 || o.Config.RateMiB == 0 || o.Config.Reserve == 0 {
			return nil, errors.New("live file checks require Linux and enabled live limits")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(o.Config.LiveSeconds)*time.Second)
		defer cancel()
		o.Root = "/"
	}
	dir, err := ev.Dir(o.Root)
	if err != nil {
		return nil, err
	}
	if !o.Live && dir == "/" {
		return nil, errors.New("use --live for /")
	}
	o.Root = dir
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	a := acquisition{Options: o, root: root, mount: map[string]bool{}, dev: ev.Meta(".", info).Device}
	if runtime.GOOS == "linux" {
		if err = a.mounts(); err != nil {
			return nil, err
		}
	}
	var checks []FileCheck
	remaining := o.Config.MaxTotal
	for n, path := range o.Config.Paths {
		if n >= o.Config.MaxEntries {
			checks = append(checks, FileCheck{Path: strings.TrimPrefix(path, "/"), Status: "entry limit"})
			continue
		}
		if o.Live && n > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second / time.Duration(o.Config.LiveEntriesPerSecond)):
			}
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := a.checkOne(strings.TrimPrefix(path, "/"), remaining)
		if r.Status == "readable" {
			remaining -= r.Bytes
		}
		checks = append(checks, r)
	}
	return checks, nil
}

func unavailable(e error) string {
	switch {
	case errors.Is(e, fs.ErrNotExist):
		return "missing"
	case errors.Is(e, fs.ErrPermission):
		return "permission denied"
	}
	return "unsafe or unavailable"
}

func (a *acquisition) checkOne(p string, remaining int64) FileCheck {
	r := FileCheck{Path: p, Status: "unsafe or unavailable"}
	failed := func(e error) FileCheck {
		r.Status = unavailable(e)
		return r
	}
	if reason := a.restricted(p); reason != "" {
		r.Status = reason
		return r
	}
	if strings.Count(p, "/") > 96 {
		return r
	}
	parent, err := ev.Open(a.Root, filepath.Dir(p), true)
	if err != nil {
		return failed(err)
	}
	defer parent.Close()
	i, err := a.root.Lstat(p)
	if err != nil {
		return failed(err)
	}
	if !i.Mode().IsRegular() || !singleLink(i) || ev.Meta(p, i).Device != a.dev {
		return r
	}
	r.Bytes = i.Size()
	if !a.Config.Metadata && (r.Bytes > a.Config.MaxFile || r.Bytes > remaining) {
		r.Status = "size limit"
		return r
	}
	f, err := ev.Open(a.Root, p, false)
	if err != nil {
		return failed(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err == nil && os.SameFile(i, st) && singleLink(st) && st.Size() == r.Bytes {
		r.Status = "readable"
		if r.Bytes == 0 && !a.Config.Metadata {
			r.Status = "empty"
		}
	}
	return r
}
