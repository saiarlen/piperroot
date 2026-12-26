package collector

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"time"

	"piperroot/configs"
	"piperroot/discovery"
	ev "piperroot/internal/evidence"
)

// SiteReader makes a private, short-lived snapshot of one selected source at
// a time. The guided scan consumes it with a single analysis worker.
type SiteReader struct {
	acquisition
	deadline time.Time
}

func NewSiteReader(dir string, config configs.Config, start time.Time) (*SiteReader, error) {
	reader := &SiteReader{
		acquisition: acquisition{
			Options: Options{Root: "/", Output: dir, Config: config},
			mount:   make(map[string]bool),
		},
		deadline: start.Add(time.Duration(config.LiveSeconds) * time.Second),
	}
	if err := reader.mounts(); err != nil {
		return nil, err
	}
	if reader.mount["/home"] {
		reader.home, _ = openSiteHome()
	}
	return reader, nil
}

func (r *SiteReader) Close() error {
	if r.home != nil {
		return r.home.Close()
	}
	return nil
}

func (r *SiteReader) Open(ctx context.Context, a *ev.Artifact) (_ *os.File, err error) {
	ctx, cancel := context.WithDeadline(ctx, r.deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dbLog := slices.ContainsFunc(siteDatabaseLogs, func(p string) bool { return within(a.Path, p) })
	if !a.Deferred || a.Size < 0 || a.Size > r.Config.MaxFile ||
		(!webRoot(a.Path) && !autoLog(discovery.LogBase(a.Path)) && !dbLog) {
		return nil, errors.New("source outside the live site scan scope")
	}
	if reason := r.restricted(a.Path); reason != "" {
		return nil, errors.New(reason)
	}
	src, err := r.open(a.Path, false)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return nil, err
	}
	if !sameSiteSource(*a, before, autoLog(a.Path)) {
		return nil, errors.New("source changed since discovery")
	}
	if err := ev.Space(r.Output, r.Config.Reserve+a.Size); err != nil {
		return nil, errors.Join(errors.New("source does not fit in the scan workspace"), err)
	}
	work, err := os.CreateTemp(r.Output, ".source-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			work.Close()
		}
	}()
	// Keep the descriptor only, so an interrupted scan leaves no source file.
	if err := os.Remove(work.Name()); err != nil {
		return nil, err
	}
	r.ctx = ctx
	copied := *a
	if err := r.copyContents(&copied, io.LimitReader(src, copied.Size), work); err != nil {
		return nil, err
	}
	if copied.Issue != "" {
		return nil, errors.New(copied.Issue)
	}
	after, err := src.Stat()
	if err != nil {
		return nil, err
	}
	if copied.Size != copied.Collected || !sameSiteSource(ev.Meta(a.Path, before), after, autoLog(a.Path)) {
		return nil, errors.New("source changed while being read")
	}
	if _, err := work.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	*a = copied
	return work, nil
}

func sameSiteSource(want ev.Artifact, info os.FileInfo, appendable bool) bool {
	got := ev.Meta(want.Path, info)
	if got.Kind != "file" || !singleLink(info) || got.Device != want.Device || got.Inode != want.Inode ||
		got.Mode != want.Mode || got.UID != want.UID || got.GID != want.GID {
		return false
	}
	return (appendable && got.Size > want.Size) ||
		(got.Size == want.Size && got.Mod.Equal(want.Mod) && got.Change.Equal(want.Change))
}
