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
	Guided, Dry                                    bool
	Sites                                          func(reports.SiteReport)
}

func startRun(o Options, reserve int64) (string, error) {
	try := func(dir string) (string, error) {
		parent, err := prepareDestination(o, dir)
		if err != nil {
			return "", err
		}
		return newRun(parent, reserve)
	}
	if o.Output != "" {
		return try(o.Output)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	run, defaultErr := try(filepath.Join(filepath.Dir(exe), "evidence"))
	if defaultErr == nil || o.Root != "" {
		return run, defaultErr
	}
	const fallback = "/root/piperroot-evidence"
	run, err = try(fallback)
	if err != nil {
		return "", fmt.Errorf("could not save reports beside the executable (%v) or in %s (%w)", defaultErr, fallback, err)
	}
	return run, nil
}

func newRun(parent string, reserve int64) (string, error) {
	if err := ev.Space(parent, reserve); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, time.Now().UTC().Format("20060102-150405Z-"))
}

func prepareDestination(o Options, dir string) (string, error) {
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

func Run(ctx context.Context, o Options) (reportDir string, result analysis.Summary, runErr error) {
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
	reportOnly := live && o.Guided && !o.Dry
	if o.Dry && (!o.Guided || !live) {
		return "", result, errors.New("dry scan is for automatic live site discovery")
	}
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
	if live && o.Guided {
		c.Reserve = 128 << 20
	}
	if reportOnly {
		// One worker keeps at most one source snapshot in the workspace.
		c.Workers = 1
	}
	var run string
	var err error
	if o.Dry {
		preview, previewErr := os.MkdirTemp("", "piperroot-preview-")
		if previewErr != nil {
			return "", result, previewErr
		}
		defer os.RemoveAll(preview)
		run, err = newRun(preview, c.Reserve)
	} else {
		run, err = startRun(o, c.Reserve)
	}
	if err != nil {
		return "", result, err
	}
	parent := filepath.Dir(run)
	previous := runtime.GOMAXPROCS(c.CPU)
	defer runtime.GOMAXPROCS(previous)
	memory := debug.SetMemoryLimit(int64(c.MemoryMiB) << 20)
	defer debug.SetMemoryLimit(memory)
	if o.Progress == nil {
		o.Progress = func(string, int64, int64, int64) {}
	}
	raw := filepath.Join(run, "raw")
	if reportOnly {
		work, err := os.MkdirTemp(parent, ".scan-")
		if err != nil {
			return "", result, errors.Join(err, os.Remove(run))
		}
		raw = filepath.Join(work, "raw")
		defer func() {
			if err := os.RemoveAll(work); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("could not remove the private scan workspace: %w", err))
			}
			if runErr != nil && os.Remove(run) == nil {
				reportDir = ""
			}
		}()
	}
	o.Progress("Acquire", 0, 0, 0)
	collect := collector.Options{Root: o.Root, Live: live, Output: raw, Host: o.Host, Config: c, PrivateOutput: parent, Progress: o.Progress}
	checks := make(map[string]string)
	if live && o.Guided {
		collect.Sites = &collector.SiteScan{Dry: o.Dry, ReportOnly: reportOnly, Preview: func(sites []*discovery.Site, files []collector.FileCheck) {
			for _, f := range files {
				checks[f.Path] = f.Status
			}
			if o.Sites != nil {
				o.Sites(reports.NewSiteReport(&discovery.Inventory{Host: o.Host, Sites: sites}, o.Dry, checks))
			}
		}}
	}
	collected, err := collector.Collect(ctx, collect)
	if err != nil {
		if !collected.Partial || ctx.Err() != nil {
			if o.Dry {
				return "", result, err
			}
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
		if o.Dry {
			return "", result, err
		}
		return run, result, err
	}
	if collect.Sites != nil && o.Sites != nil {
		report := reports.NewSiteReport(inv, o.Dry, checks)
		report.Partial = collected.Partial
		o.Sites(report)
	}
	if o.Dry {
		return "", result, nil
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
	var journal *reports.BatchJournal
	if reportOnly {
		free, err := ev.FreeBytes(raw)
		if err != nil {
			return run, result, err
		}
		// Leave room for the source in progress, the report and the disk reserve.
		opts.Config.MaxIndex = min(c.MaxIndex, 64<<20, int64(c.MemoryMiB)<<18, (free-c.Reserve)/4)
		if opts.Config.MaxIndex < 1<<20 {
			return run, result, ev.ErrSpaceReserve
		}
		readerConfig := c
		readerConfig.Reserve += 2 * opts.Config.MaxIndex
		reader, err := collector.NewSiteReader(raw, readerConfig, collected.Start)
		if err != nil {
			return run, result, err
		}
		defer reader.Close()
		opts.OpenSource = reader.Open
		if o.Baseline == "" {
			journal, err = reports.NewBatchJournal(run, c.Reserve, inv)
			if err != nil {
				return run, result, err
			}
			defer journal.Close()
			opts.SaveBatch = journal.Save
		}
	}
	if len(c.SourceScopes) == 0 {
		opts.Application = inv.SiteFor
	}
	result, err = analysis.Analyze(ctx, opts)
	if err != nil {
		if journal == nil || !errors.Is(err, reports.ErrReportSpace) || ctx.Err() != nil {
			return run, result, err
		}
		result = journal.PartialSummary(result)
		if info, statErr := os.Stat(filepath.Join(raw, opts.Run, analysis.DB)); statErr == nil {
			result.IndexBytes = info.Size()
		}
	}
	o.Progress("Write reports", result.Files, result.Records, result.Expanded)
	if journal != nil {
		report, err := journal.Finish(ctx, result, inv)
		if err != nil {
			return run, result, err
		}
		if o.Sites != nil {
			o.Sites(report)
		}
		return run, result, nil
	}
	db, _, err := analysis.ReadPinned(ctx, raw, "analysis", pin, result.AnalysisPin)
	if err != nil {
		return run, result, err
	}
	defer db.Close()
	if collect.Sites != nil {
		report, err := reports.BuildSiteReport(ctx, db, result, inv, run)
		if err != nil {
			return run, result, err
		}
		if err := reports.ExportWithSites(ctx, run, db, result, inv, report); err != nil {
			return run, result, err
		}
		if o.Sites != nil {
			o.Sites(report)
		}
		return run, result, nil
	}
	if err = reports.Export(ctx, run, db, result, inv); err != nil {
		return run, result, err
	}
	return run, result, nil
}
