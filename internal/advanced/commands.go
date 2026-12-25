package advanced

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"
	"os"
	"path/filepath"
	"piperroot/configs"
	"piperroot/integrations"
	"piperroot/internal/analysis"
	"piperroot/internal/collector"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/reporting"
	"piperroot/internal/terminal"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

type options struct {
	checkFiles                                                                bool
	analysisPin                                                               string
	sources                                                                   string
	timeout                                                                   time.Duration
	baselinePin                                                               string
	reportPin                                                                 string
	gaps                                                                      bool
	staged                                                                    bool
	confirm                                                                   bool
	db                                                                        database.Local
	docker                                                                    string
	sqlite                                                                    bool
	cfg                                                                       configs.Config
	dir, run, out, source, config, host, operator, pin, rules, baseline, body string
	live, jsonOut, plain, quiet, verbose, nonInteractive                      bool
	filter                                                                    analysis.Filter
}

func Command() *cobra.Command {
	o := &options{cfg: configs.Default()}
	root := &cobra.Command{Use: "piperroot", Short: "Acquire Linux evidence and investigate verified cases offline", Version: ev.Version, SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	f := root.PersistentFlags()
	f.DurationVar(&o.timeout, "timeout", 0, "overall deadline such as 30m (default none)")
	f.StringVar(&o.config, "config", "", "JSON configuration file")
	f.BoolVar(&o.jsonOut, "json", false, "stream JSON output")
	f.BoolVar(&o.plain, "no-color", false, "disable colors")
	f.BoolVarP(&o.quiet, "quiet", "q", false, "hide progress and success messages")
	f.BoolVarP(&o.verbose, "verbose", "v", false, "include record details and progress")
	f.BoolVar(&o.nonInteractive, "non-interactive", false, "disable prompts and terminal controls")
	f.StringVar(&o.dir, "case", "", "explicit case directory")
	f.StringVar(&o.run, "run", "analysis", "analysis name inside the case")
	f.StringVar(&o.pin, "pin", "", "independently retained case.json SHA-256")
	for _, spec := range []string{"correlate Link verified investigations across hosts", "verify-correlation Check a cross-case report against its retained digest", "plan Preview scope and resource limits", "collect Acquire a new case from --root or Linux --live", "recover Seal completed entries from an interrupted case", "verify Verify manifest and collected objects", "analyze Build a verified offline investigation", "compare Analyze against an independent baseline", "review Browse the case and inspect evidence", "findings List findings and supporting evidence", "investigate Search events by entity or source", "timeline List events in UTC order", "report Export private reports to a new directory", "annotate Save an analyst note for a finding", "notes List independent analyst annotations", "coverage Show time ranges and parser gaps by source", "verify-report Verify a report bundle against the case", "doctor Check local capabilities without executing tools"} {
		name, desc, _ := strings.Cut(spec, " ")
		cmd := &cobra.Command{Use: name, Short: desc, Args: cobra.NoArgs, RunE: o.execute}
		root.AddCommand(cmd)
		f := cmd.Flags()
		switch name {
		case "review", "findings", "timeline", "investigate", "report", "annotate", "coverage", "notes":
			f.StringVar(&o.analysisPin, "analysis-pin", "", "independently retained analysis complete.json SHA-256")
		}
		switch name {
		case "collect", "plan", "analyze", "compare":
			c := &o.cfg
			f.StringVar(&c.Mode, "mode", c.Mode, "quick, standard, deep, full, offline, targeted or compare")
			f.StringArrayVar(&c.Paths, "path", nil, "selected relative path, repeatable")
			f.IntVar(&c.CPU, "cpu", c.CPU, "Go scheduler parallelism")
			f.IntVar(&c.Workers, "workers", c.Workers, "analysis worker count")
			f.IntVar(&c.MemoryMiB, "memory-mib", c.MemoryMiB, "Go soft memory target")
			f.Int64Var(&c.MaxFile, "max-file", c.MaxFile, "bytes per source")
			f.Int64Var(&c.MaxTotal, "max-total", c.MaxTotal, "total acquired bytes")
			f.Int64Var(&c.MaxIndex, "max-index", c.MaxIndex, "maximum SQLite main index bytes")
			f.Int64Var(&c.MaxExpanded, "max-expanded", c.MaxExpanded, "expanded bytes per object")
			f.IntVar(&c.MaxLine, "max-line", c.MaxLine, "bytes per record")
			f.IntVar(&c.MaxEntries, "max-entries", c.MaxEntries, "maximum inventory entries")
			f.Int64Var(&c.Reserve, "reserve", c.Reserve, "minimum free bytes")
			f.Int64Var(&c.RateMiB, "rate-mib", c.RateMiB, "collection MiB/s, zero disables pacing")
			f.StringVar(&c.Timezone, "timezone", c.Timezone, "IANA zone for naive records")
			f.IntVar(&c.WindowSeconds, "window", c.WindowSeconds, "correlation seconds")
			if name == "collect" || name == "plan" {
				if name == "plan" {
					f.BoolVar(&o.checkFiles, "check-files", false, "check exact file metadata and readability without reading content")
				}
				f.StringVar(&o.source, "root", "", "local staged evidence tree")
				f.StringVar(&o.db.Engine, "db-engine", "", "authorize local metadata for postgresql, mysql or mariadb")
				f.StringVar(&o.db.User, "db-user", "", "approved local socket account")
				f.StringVar(&o.db.Name, "db-name", "", "approved database name")
				f.StringVar(&o.db.Socket, "db-socket", "", "absolute Unix socket path")
				f.StringVar(&o.docker, "docker-socket", "", "explicitly authorize Docker inventory GET on this Unix socket")
				f.BoolVar(&o.staged, "staged-storage", false, "include offline database storage paths inside a staged import")
				f.BoolVar(&o.live, "live", false, "select live Linux system scope")
				f.StringVar(&o.host, "host", "", "source host label")
				f.StringVar(&o.operator, "operator", "", "operator label")
				f.BoolVar(&c.Metadata, "metadata-only", false, "inventory without copying files")
				f.StringVar(&o.out, "output", "", "new case directory")
			} else {
				f.BoolVar(&o.sqlite, "sqlite-schema", false, "read immutable SQLite schema metadata from verified copies")
				f.StringVar(&o.rules, "rules", "", "local JSON rule array")
				f.StringVar(&o.baselinePin, "baseline-pin", "", "retained baseline case or checksum file SHA-256")
				f.StringVar(&o.baseline, "baseline", "", "trusted tree, case or SHA-256 manifest")
			}
		case "correlate":
			f.StringVar(&o.sources, "sources", "", "JSON array of cases, pins and UTC corrections")
			f.StringVar(&o.out, "output", "", "new cross-case report directory")
			f.IntVar(&o.cfg.WindowSeconds, "window", o.cfg.WindowSeconds, "maximum seconds between observations")
			f.IntVar(&o.cfg.MaxEntries, "max-links", o.cfg.MaxEntries, "maximum cross-case links")
			f.Int64Var(&o.cfg.MaxTotal, "max-total", o.cfg.MaxTotal, "maximum combined JSON Lines bytes")
			f.Int64Var(&o.cfg.MaxIndex, "max-index", o.cfg.MaxIndex, "maximum scratch index bytes")
			f.Int64Var(&o.cfg.Reserve, "reserve", o.cfg.Reserve, "minimum free bytes")
		case "verify-correlation":
			f.StringVar(&o.out, "output", "", "cross-case report directory")
			f.StringVar(&o.reportPin, "report-pin", "", "independently retained cross-case complete.json SHA-256")
		case "review", "findings", "timeline", "investigate":
			q := &o.filter
			f.StringVar(&q.Severity, "severity", "", "severity")
			f.StringVar(&q.Category, "category", "", "finding category")
			f.StringVar(&q.User, "user", "", "account")
			f.StringVar(&q.IP, "ip", "", "address")
			f.StringVar(&q.File, "file", "", "file path fragment")
			f.StringVar(&q.Host, "host", "", "host label")
			f.StringVar(&q.App, "app", "", "application")
			f.StringVar(&q.From, "from", "", "RFC3339 inclusive start")
			f.StringVar(&q.To, "to", "", "RFC3339 inclusive end")
			f.StringVar(&q.Module, "module", "", "event module")
			f.StringVar(&q.Rule, "rule", "", "rule ID")
			f.StringVar(&q.Search, "search", "", "search indexed fields")
			f.Int64Var(&q.ID, "id", 0, "finding number")
			f.Int64Var(&q.Event, "event", 0, "event number")
			f.IntVar(&q.Limit, "limit", 0, "row limit, zero streams all")
			f.IntVar(&q.Offset, "offset", 0, "rows to skip with limit")
		case "coverage":
			f.StringVar(&o.filter.Module, "module", "", "source module")
			f.StringVar(&o.filter.File, "file", "", "relative path fragment")
			f.BoolVar(&o.gaps, "gaps", false, "show only incomplete or uncertain sources")
			f.IntVar(&o.filter.Limit, "limit", 0, "row limit")
			f.IntVar(&o.filter.Offset, "offset", 0, "rows to skip with limit")
		case "verify-report":
			f.StringVar(&o.out, "output", "", "existing report directory")
			f.StringVar(&o.reportPin, "report-pin", "", "independently retained report complete.json SHA-256")
		case "report":
			f.StringVar(&o.out, "output", "", "new report directory")
		case "annotate":
			f.BoolVar(&o.confirm, "confirm", false, "explicit analyst confirmation with operator and supporting evidence")
			f.Int64Var(&o.filter.ID, "id", 0, "finding number")
			f.StringVar(&o.body, "note", "", "supporting evidence or analyst interpretation")
			f.StringVar(&o.operator, "operator", "", "analyst label")
		}
	}
	return root
}
func (o *options) execute(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	if o.timeout < 0 {
		return errors.New("timeout must be positive")
	}
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	name := cmd.Name()
	if o.config != "" {
		values := map[string]string{}
		paths := append([]string{}, o.cfg.Paths...)
		cmd.Flags().Visit(func(f *pflag.Flag) { values[f.Name] = f.Value.String() })
		if e := o.cfg.Load(o.config); e != nil {
			return e
		}
		for name, val := range values {
			if name == "path" {
				o.cfg.Paths = paths
				continue
			}
			if e := cmd.Flags().Set(name, val); e != nil {
				return e
			}
		}
	}
	if e := o.cfg.Check(); e != nil {
		return e
	}
	runtime.GOMAXPROCS(o.cfg.CPU)
	debug.SetMemoryLimit(int64(o.cfg.MemoryMiB) << 20)
	t := terminal.Display{Plain: o.plain || os.Getenv("NO_COLOR") != "" || !term.IsTerminal(1) || o.nonInteractive, Quiet: o.quiet || o.jsonOut || o.nonInteractive, Verbose: o.verbose}
	defer t.Done()
	show := func(v any, text string) error {
		t.Done()
		if o.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(v)
		}
		if !o.quiet {
			if text != "" {
				fmt.Println(text)
			} else {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(v)
			}
		}
		return nil
	}
	switch name {
	case "correlate", "verify-correlation":
		if o.dir != "" || o.pin != "" || cmd.Flags().Changed("run") {
			return errors.New("use per-source case, pin and run fields for correlation")
		}
		if o.out == "" {
			return errors.New("--output is required")
		}
		if name == "verify-correlation" {
			m, err := reporting.VerifyCorrelation(ctx, o.out, o.reportPin)
			if err != nil {
				return err
			}
			return show(m, fmt.Sprintf("Verified timeline and links for %d hosts against the report digest", len(m.Hosts)))
		}
		if o.sources == "" {
			return errors.New("--sources is required")
		}
		src, err := analysis.LoadSources(o.sources)
		if err != nil {
			return err
		}
		m, err := analysis.Correlate(ctx, src, o.out, o.cfg)
		if err != nil {
			return err
		}
		return show(m, t.CrossCase(m))
	case "doctor":
		return show(integrations.Doctor(), "")
	case "plan":
		if o.live && o.source != "" {
			return errors.New("select only one source")
		}
		if len(o.cfg.LogSources) > 0 && !o.cfg.ExactFiles {
			return errors.New("collect with mapped logs requires ExactFiles")
		}
		if o.cfg.ExactFiles && (o.db.Enabled() || o.docker != "" || o.staged) {
			return errors.New("ExactFiles forbids service and storage overrides")
		}
		if o.checkFiles {
			checks, err := collector.Probe(ctx, collector.Options{Config: o.cfg, Root: o.source, Live: o.live})
			if err != nil {
				return err
			}
			if err = show(checks, ""); err != nil {
				return err
			}
			for _, check := range checks {
				if check.Status != "readable" {
					return errors.New("file check incomplete")
				}
			}
			return nil
		}
		return show(map[string]any{"settings": o.cfg, "paths": collector.Plan(o.cfg, o.live || o.source == ""), "live": o.live, "staged_storage": o.staged, "network": false, "database": o.db, "docker_socket": o.docker, "impact": "File reads may alter access times. Cases contain sensitive material."}, "")
	case "collect":
		c, e := collector.Collect(ctx, collector.Options{StagedStorage: o.staged, DB: o.db, Docker: o.docker, Root: o.source, Output: o.out, Live: o.live, Operator: o.operator, Host: o.host, Config: o.cfg, Progress: t.Progress})
		if e != nil {
			return e
		}
		hash, e := ev.Digest(o.out, "case.json")
		if e != nil {
			return e
		}
		return show(map[string]any{"Case": c, "Pin": hash}, fmt.Sprintf("Acquired %d objects   %d bytes   %d issues   partial=%t\nRetain case SHA-256 independently  %s", c.Files, c.Bytes, c.Issues, c.Partial, hash))
	}
	if o.dir == "" {
		return errors.New("--case is required")
	}
	dir, e := ev.Dir(o.dir)
	if e != nil {
		return e
	}
	o.dir = dir
	switch name {
	case "verify-report":
		if o.out == "" {
			return errors.New("use --output to select a report")
		}
		c, er := ev.Verify(ctx, dir, o.pin, t.Progress)
		if er != nil {
			return er
		}
		seal, er := reporting.Verify(ctx, o.out, c.Pin, o.reportPin)
		if er != nil {
			return er
		}
		return show(seal, fmt.Sprintf("Verified %d exported files against the report manifest", len(seal.Files)))
	case "recover":
		c, e := ev.Recover(ctx, dir)
		if e != nil {
			return e
		}
		return show(map[string]any{"Case": c, "Pin": c.Pin}, "Recovered partial case. Retain the new SHA-256 independently  "+c.Pin)
	case "verify":
		c, e := ev.Verify(ctx, dir, o.pin, t.Progress)
		if e != nil {
			return e
		}
		return show(c, fmt.Sprintf("Verified %d objects   %d bytes   partial=%t   %d issues\n%s", c.Files, c.Bytes, c.Partial, c.Issues, d.Clean(strings.Join(c.Warnings, " "))))
	case "compare", "analyze":
		if name == "compare" && o.baseline == "" {
			return errors.New("--baseline is required")
		}
		s, e := analysis.Analyze(ctx, analysis.Options{BaselinePin: o.baselinePin, SQLite: o.sqlite, Dir: dir, Run: o.run, Config: o.cfg, Pin: o.pin, Rules: o.rules, Baseline: o.baseline, Progress: t.Progress})
		if e != nil {
			return e
		}
		return show(reporting.PublicSummary(s), reporting.Summary(s)+"\nRetain analysis SHA-256 independently  "+s.AnalysisPin)
	}
	db, s, e := analysis.ReadPinned(ctx, dir, o.run, o.pin, o.analysisPin)
	if e != nil {
		return e
	}
	defer db.Close()
	note := func(id int64, body string) error { return o.note(db, id, body) }
	switch name {
	case "coverage":
		return terminal.Coverage(ctx, os.Stdout, t, db, o.filter, o.gaps, o.jsonOut)
	case "notes":
		return analysis.Notes(dir, o.run, func(n analysis.Note) error {
			if o.jsonOut {
				return json.NewEncoder(os.Stdout).Encode(n)
			}
			fmt.Printf("F%d  %s  %s  %s  %s\n", n.Finding, n.Time.Format(time.RFC3339), n.Operator, n.Status, n.Note)
			return nil
		})
	case "annotate":
		if e = note(o.filter.ID, o.body); e != nil {
			return e
		}
		return show(true, "Annotation saved separately from evidence.")
	case "review":
		if !o.nonInteractive && !o.jsonOut && term.IsTerminal(0) && term.IsTerminal(1) {
			return t.Review(ctx, db, s, o.filter, note)
		}
	case "report":
		if _, e = ev.Verify(ctx, dir, s.Digest, t.Progress); e != nil {
			return e
		}
		if o.out == "" {
			return errors.New("select a new --output directory")
		}
		parent, e := ev.Dir(filepath.Dir(o.out))
		if e != nil {
			return e
		}
		if strings.HasPrefix(parent+"/", dir+"/") && parent != dir {
			return errors.New("output cannot be inside evidence or analysis directories")
		}
		if e = reporting.Export(ctx, db, s, o.out, dir, o.run); e != nil {
			return e
		}
		hash, err := ev.DigestContext(ctx, o.out, "complete.json")
		if err != nil {
			return err
		}
		return show(map[string]string{"Output": o.out, "ReportPin": hash}, "Reports saved in "+d.Clean(o.out)+"\nRetain report SHA-256 independently  "+hash)
	}
	return terminal.WriteRows(ctx, os.Stdout, t, db, o.filter, name == "timeline" || name == "investigate", o.jsonOut)
}
func (o *options) note(db *sql.DB, id int64, body string) error {
	if id < 1 || strings.TrimSpace(body) == "" || len(body) > 8192 {
		return errors.New("provide a valid finding and note of 1–8192 bytes")
	}
	var ok int
	if e := db.QueryRow("SELECT id FROM findings WHERE id=?", id).Scan(&ok); e != nil {
		return e
	}
	if o.confirm && strings.TrimSpace(o.operator) == "" {
		return errors.New("confirmation requires an explicit --operator and supporting evidence in --note")
	}
	if o.operator == "" {
		o.operator = fmt.Sprintf("uid=%d", os.Getuid())
	}
	now := time.Now().UTC()
	status := "Analyst note"
	if o.confirm {
		status = "Analyst-confirmed unauthorized activity"
	}
	return ev.Save(filepath.Join(o.dir, o.run, "note-"+now.Format("20060102T150405.000000000")+".json"), analysis.Note{Finding: id, Time: now, Operator: o.operator, Note: d.Clean(body), Status: status})
}
