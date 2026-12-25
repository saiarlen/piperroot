package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"piperroot/configs"
	"piperroot/discovery"
	"piperroot/internal/analysis"
	"piperroot/internal/collector"
	ev "piperroot/internal/evidence"
	"piperroot/reports"
)

type Options struct {
	Root, Output, Config, Host, Baseline, Timezone string
	Progress                                       ev.Progress
}

func destination(o Options) (string, error) {
	dir := o.Output
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(filepath.Dir(exe), "evidence")
	}
	parent, err := ev.Dir(filepath.Dir(dir))
	if err != nil {
		return "", err
	}
	base := filepath.Base(dir)
	if base == "." || base == ".." || base == "/" {
		return "", errors.New("choose a dedicated evidence folder")
	}
	dir = filepath.Join(parent, base)
	lower := strings.ToLower(dir) + "/"
	for _, web := range []string{"/htdocs/", "/public_html/", "/var/www/", "/usr/share/nginx/html/", "/wwwroot/"} {
		if strings.Contains(lower, web) {
			return "", errors.New("choose --output outside the web root")
		}
	}
	if o.Root != "" {
		root, err := ev.Dir(o.Root)
		if err != nil {
			return "", err
		}
		if o.Baseline != "" {
			baseline, err := ev.Dir(o.Baseline)
			if err != nil {
				return "", err
			}
			if baseline == root {
				return "", errors.New("baseline and staged evidence must be different")
			}
		}
		if root == "/" || strings.HasPrefix(dir+"/", root+"/") {
			return "", errors.New("choose --output outside staged evidence")
		}
	}
	for p := parent; p != "/"; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		id := st.Sys().(*syscall.Stat_t).Uid
		if !st.IsDir() || id != 0 && int(id) != os.Geteuid() || st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return "", errors.New("unsafe output parent. Use --output in a private directory owned by the scanning user")
		}
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return "", errors.New("evidence directory must be private and owned by the scanning user")
	}
	return dir, nil
}

func Run(ctx context.Context, o Options) (string, analysis.Summary, error) {
	var result analysis.Summary
	c := configs.Default()
	c.Mode = "full"
	if o.Config != "" {
		if err := c.Load(o.Config); err != nil {
			return "", result, err
		}
	}
	if o.Timezone != "" {
		c.Timezone = o.Timezone
	}
	if err := c.Check(); err != nil {
		return "", result, err
	}
	live := o.Root == ""
	if live && runtime.GOOS != "linux" {
		return "", result, errors.New("select a staged --root or run on Linux")
	}
	if live && os.Geteuid() != 0 {
		return "", result, errors.New("full Linux collection requires sudo. Use --root for a staged copy")
	}
	if live {
		if err := liveBudget(&c); err != nil {
			return "", result, err
		}
	}
	parent, err := destination(o)
	if err != nil {
		return "", result, err
	}
	if err = ev.Space(parent, c.Reserve); err != nil {
		return "", result, err
	}
	run, err := os.MkdirTemp(parent, time.Now().UTC().Format("20060102-150405Z-"))
	if err != nil {
		return "", result, err
	}
	previous := runtime.GOMAXPROCS(c.CPU)
	defer runtime.GOMAXPROCS(previous)
	memory := debug.SetMemoryLimit(int64(c.MemoryMiB) << 20)
	defer debug.SetMemoryLimit(memory)
	if o.Progress == nil {
		o.Progress = func(string, int64, int64, int64) {}
	}
	raw := filepath.Join(run, "raw")
	o.Progress("Acquire", 0, 0, 0)
	collected, err := collector.Collect(ctx, collector.Options{Root: o.Root, Live: live, Output: raw, Host: o.Host, Config: c, PrivateOutput: parent, Progress: o.Progress})
	if err != nil {
		if !collected.Partial || ctx.Err() != nil {
			return run, result, err
		}
		if _, seal := os.Stat(filepath.Join(raw, "case.json")); seal != nil {
			return run, result, err
		}
	}
	pin, err := ev.DigestContext(ctx, raw, "case.json")
	if err != nil {
		return run, result, err
	}
	o.Progress("Discover", int64(collected.Files), 0, collected.Bytes)
	inv, err := discovery.Discover(ctx, raw, collected)
	if err != nil {
		return run, result, err
	}
	o.Progress(fmt.Sprintf("Found %d apps, %d service and process records", len(inv.Sites), len(inv.Services)), 0, 0, 0)
	correlating := false
	progress := func(stage string, files, records, size int64) {
		if stage == "Correlate" {
			correlating = true
		}
		if correlating && stage == "Verify" {
			stage = "Correlate"
		}
		o.Progress(stage, files, records, size)
	}
	opts := analysis.Options{Dir: raw, Run: "analysis", Config: c, Pin: pin, Baseline: o.Baseline, Progress: progress}
	if len(c.SourceScopes) == 0 {
		opts.Application = inv.SiteFor
	}
	result, err = analysis.Analyze(ctx, opts)
	if err != nil {
		return run, result, err
	}
	o.Progress("Write reports", result.Files, result.Records, result.Expanded)
	db, _, err := analysis.ReadPinned(ctx, raw, "analysis", pin, result.AnalysisPin)
	if err != nil {
		return run, result, err
	}
	defer db.Close()
	if err = reports.Export(ctx, run, db, result, inv); err != nil {
		return run, result, err
	}
	return run, result, nil
}
