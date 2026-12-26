package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"piperroot/configs"
	af "piperroot/internal/antiforensics"
	"piperroot/internal/correlation"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	tl "piperroot/internal/timeline"
	"strings"
	"sync"
	"time"
)

const DB = "investigation.sqlite"

type Options struct {
	Application                    func(tl.Event) string
	OpenSource                     func(context.Context, *ev.Artifact) (*os.File, error)
	SaveBatch                      func(context.Context, *sql.DB, ReportBatch) error
	BaselinePin                    string
	formats                        nginx.Discovery
	SQLite                         bool
	Dir, Run, Baseline, Rules, Pin string
	Config                         configs.Config
	Progress                       ev.Progress
}
type Summary struct {
	LocalLinks                                                                *correlation.LinkStats   `json:",omitempty"`
	MySQLDiagnostics                                                          *MySQLDiagnosticCoverage `json:",omitempty"`
	MongoDiagnostics                                                          *MongoCoverage           `json:",omitempty"`
	Nginx                                                                     *NginxCoverage           `json:",omitempty"`
	SQL                                                                       SQLCoverage
	SQLRecordsByEngine                                                        map[string]int `json:",omitempty"`
	RequestedSources, AbsentSources, WithoutContent, Headers, Discontinuities int            `json:",omitempty"`
	AnalysisPin                                                               string         `json:",omitempty"`
	Review                                                                    []ModuleStatus
	BaselineSHA256                                                            string `json:",omitempty"`
	AnalyzerVersion                                                           string
	IndexBytes                                                                int64
	IndexLimited                                                              bool  `json:",omitempty"`
	ReportLimited                                                             bool  `json:",omitempty"`
	IndexBatches                                                              int   `json:",omitempty"`
	SourceFiles                                                               int64 `json:",omitempty"`
	ArchiveMembers                                                            int
	Engines                                                                   map[string]int
	AuditMarkers                                                              map[string]int
	SQLite                                                                    bool
	Case                                                                      ev.Case
	Digest, IndexSHA256, RulesSHA256                                          string
	Settings                                                                  configs.Config
	Started, Finished                                                         time.Time
	Files, Records, Unknown, Undated, Issues, Expanded, Findings              int64
	Modules, Levels                                                           map[string]int
	Warnings                                                                  []string
	Baseline                                                                  string
}

type ReportBatch struct {
	AfterEvent, KeepAfter                      int64
	Records, Files, Findings, Unknown, Undated int64
	Levels                                     map[string]int
	SourceFiles                                int64
}

const schema = `
PRAGMA trusted_schema=OFF;
PRAGMA temp_store=FILE;
PRAGMA cache_size=-16384;
CREATE TABLE inventory(path TEXT PRIMARY KEY,body TEXT);
CREATE TABLE coverage(path TEXT,module TEXT,issue TEXT,body TEXT);
CREATE TABLE events(id INTEGER PRIMARY KEY,ts TEXT,sec INTEGER,module TEXT,source TEXT,line INTEGER,action TEXT,ip TEXT,username TEXT,app TEXT,pid TEXT,ppid TEXT,status TEXT,endpoint TEXT,destination TEXT,body TEXT,scope TEXT,record_hash TEXT);
CREATE TABLE links(kind TEXT,value TEXT,event INTEGER,sec INTEGER,nano INTEGER,module TEXT,source TEXT,hit INTEGER,origin TEXT,scope TEXT,record_hash TEXT,context_key TEXT);
CREATE TABLE findings(id INTEGER PRIMARY KEY,event INTEGER,severity TEXT,category TEXT,rule TEXT,body TEXT,related TEXT);
CREATE TABLE rotations(family TEXT,generation INTEGER,event INTEGER);
CREATE TABLE baseline(path TEXT PRIMARY KEY,body TEXT);
`

func connect(p string, ro bool) (*sql.DB, error) {
	abs, e := filepath.Abs(p)
	if e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: abs}
	u.RawQuery = "_pragma=trusted_schema(0)&_pragma=temp_store(FILE)"
	if ro {
		u.RawQuery += "&mode=ro&immutable=1&_pragma=query_only(1)"
	}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
func RunName(s string) error {
	if s == "" || filepath.Base(s) != s || s == "." || s == ".." || s == "evidence" || s == "manifests" || s == "reports" {
		return errors.New("invalid analysis directory name")
	}
	return nil
}
func Read(ctx context.Context, dir, run, pin string) (*sql.DB, Summary, error) {
	return ReadPinned(ctx, dir, run, pin, "")
}

func ReadPinned(ctx context.Context, dir, run, pin, analysisPin string) (*sql.DB, Summary, error) {
	var s Summary
	if e := RunName(run); e != nil {
		return nil, s, e
	}
	if analysisPin != "" {
		digest, err := ev.DigestContext(ctx, dir, run+"/complete.json")
		if err != nil || !strings.EqualFold(digest, analysisPin) {
			return nil, s, errors.New("analysis completion digest mismatch")
		}
	}
	if e := ev.Load(dir, run+"/complete.json", &s); e != nil {
		return nil, s, e
	}
	digest, e := ev.Digest(dir, "case.json")
	if e != nil || digest != s.Digest || pin != "" && !strings.EqualFold(pin, digest) {
		return nil, s, errors.New("case metadata differs from analysis or pin")
	}
	hash, e := ev.DigestContext(ctx, dir, run+"/"+DB)
	if e != nil || hash != s.IndexSHA256 {
		return nil, s, errors.New("analysis index integrity mismatch")
	}
	if analysisPin != "" {
		end, err := ev.DigestContext(ctx, dir, run+"/complete.json")
		if err != nil || !strings.EqualFold(end, analysisPin) {
			return nil, s, errors.New("analysis seal changed during verification")
		}
		s.AnalysisPin = end
	}
	db, e := connect(filepath.Join(dir, run, DB), true)
	if e == nil && s.Case.ReportOnly {
		if _, e = db.ExecContext(ctx, "PRAGMA temp_store=MEMORY"); e != nil {
			db.Close()
			return nil, s, e
		}
	}
	return db, s, e
}

func indexStorageLimit(err error) bool {
	return errors.Is(err, ev.ErrSpaceReserve) || indexFull(err)
}

func indexFull(err error) bool {
	var sqliteErr *sqlite.Error
	return errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqlite3.SQLITE_FULL
}

// The prefix is outside the raw request ID alphabet.
func requestKey(m map[string]string) string {
	if token := m["request_token"]; len(token) == 24 && traceKey.MatchString(token) {
		return "@" + token
	}
	if id := m["request_id"]; traceKey.MatchString(id) && !placeholder(id) {
		return id
	}
	return ""
}

// For request matches compare session tokens, and for session matches
// compare request tokens. Never export the companion value in a link.
func traceContext(kind string, m map[string]string) string {
	switch kind {
	case "request_id":
		return m["session"]
	case "session":
		if id := requestKey(m); id != "" {
			return tl.Session("request:" + id)
		}
	}
	return ""
}

func Analyze(ctx context.Context, o Options) (Summary, error) {
	s := Summary{AnalyzerVersion: ev.Version, Engines: map[string]int{}, AuditMarkers: map[string]int{}, SQLite: o.SQLite, Settings: o.Config, Started: time.Now().UTC(), Levels: map[string]int{}, Modules: map[string]int{}, Baseline: o.Baseline}
	if err := o.Config.Check(); err != nil {
		return s, err
	}
	if err := RunName(o.Run); err != nil {
		return s, err
	}
	if o.Config.Mode == "compare" && o.Baseline == "" {
		return s, errors.New("comparison requires --baseline")
	}
	if o.Baseline == "" && o.BaselinePin != "" {
		return s, errors.New("baseline pin requires a baseline")
	}
	eng, e := d.BuildWithHash(o.Rules, &s.RulesSHA256)
	if e != nil {
		return s, e
	}

	c, e := ev.Verify(ctx, o.Dir, o.Pin, o.Progress)
	if e != nil {
		return s, e
	}
	s.Case = c
	if c.ReportOnly != (o.OpenSource != nil) || (c.ReportOnly && (!c.Live || o.Config.Workers != 1)) {
		return s, errors.New("live report sources require a single active scan worker")
	}
	rolling := o.SaveBatch != nil
	if rolling && (!c.ReportOnly || o.Baseline != "") {
		return s, errors.New("rolling batches require a guided scan without a baseline")
	}
	if len(c.Config.SourceScopes) > 0 && !maps.Equal(c.Config.SourceScopes, o.Config.SourceScopes) {
		return s, errors.New("analysis must retain the recorded source correlation scopes")
	}
	if len(o.Config.SourceScopes) > 0 {
		if !c.Config.ExactFiles || len(c.Config.Paths) != len(o.Config.SourceScopes) {
			return s, errors.New("source correlation scopes require an exact-file acquisition")
		}
		for _, p := range c.Config.Paths {
			if o.Config.SourceScopes[strings.TrimPrefix(p, "/")] == "" {
				return s, errors.New("source correlation scopes must cover all acquisition paths")
			}
		}
	}
	for p := range c.Config.LogSources {
		if _, ok := o.Config.LogSources[p]; !ok {
			return s, errors.New("mapped acquisition requires an explicit analysis mapping for every recorded log source")
		}
	}
	if c.Config.Timezone != "" && o.Config.Timezone != c.Config.Timezone {
		s.Warnings = append(s.Warnings, "Analysis timezone differs from acquisition settings. Validate naive timestamps before drawing conclusions.")
	}
	formats, warnings, e := nginx.Discover(ctx, o.Dir, o.Config)
	if e != nil {
		return s, e
	}
	o.formats = formats
	s.Warnings = append(s.Warnings, warnings...)
	s.Digest = c.Pin
	loc, e := time.LoadLocation(o.Config.Timezone)
	if e != nil {
		return s, e
	}
	dir := filepath.Join(o.Dir, o.Run)
	if e = ev.Space(o.Dir, o.Config.Reserve); e != nil {
		return s, e
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return s, fmt.Errorf("new analysis required, select another --run: %w", e)
	}
	db, e := connect(filepath.Join(dir, DB), false)
	if e != nil {
		return s, e
	}
	defer db.Close()
	var page, capPages int64
	if e = db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&page); e != nil {
		return s, e
	}
	maxPages := o.Config.MaxIndex / page
	if e = db.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count=%d", maxPages)).Scan(&capPages); e != nil {
		return s, e
	}
	if capPages > maxPages {
		return s, errors.New("SQLite could not enforce index byte limit")
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	if !c.ReportOnly {
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := ev.Space(dir, o.Config.Reserve); err != nil {
						stop(err)
						return
					}
				}
			}
		}()
	}
	if _, e = db.ExecContext(ctx, schema); e != nil {
		return s, e
	}
	if c.ReportOnly {
		// The database is disposable, but rollback still needs to work for a batch.
		if _, e = db.ExecContext(ctx, "PRAGMA journal_mode=MEMORY; PRAGMA temp_store=MEMORY;"); e != nil {
			return s, e
		}
	}
	var tx *sql.Tx
	var insert, link, hit *sql.Stmt
	begin := func() (err error) {
		tx, err = db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if insert, err = tx.PrepareContext(ctx, "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"); err != nil {
			return err
		}
		if link, err = tx.PrepareContext(ctx, "INSERT INTO links VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"); err != nil {
			return err
		}
		hit, err = tx.PrepareContext(ctx, "INSERT INTO findings VALUES(?,?,?,?,?,?,?)")
		return err
	}
	defer func() {
		if tx != nil {
			tx.Rollback()
		}
	}()
	if !rolling {
		if e = begin(); e != nil {
			return s, e
		}
	}
	add := func(id int64, r d.Rule, related ...int64) error {
		s.Findings++
		s.Levels[r.Severity]++
		raw, _ := json.Marshal(r)
		refs, _ := json.Marshal(related)
		if s.Findings%1000 == 0 {
			if er := ev.Space(dir, o.Config.Reserve); er != nil {
				return er
			}
		}
		_, er := hit.ExecContext(ctx, s.Findings, id, r.Severity, r.Category, r.ID, string(raw), string(refs))
		return er
	}
	s.LocalLinks = &correlation.LinkStats{}
	var next int64
	event := func(v tl.Event) error {
		next++
		v.ID = next
		v.Host = c.Host
		if o.Application != nil && v.ScopeID == "" {
			if app := o.Application(v); app != "" {
				v.ScopeID = tl.Session("discovered-site:" + app)
				if v.Fields == nil {
					v.Fields = make(map[string]string)
				}
				// The inferred owner limits correlation. It cannot independently
				// support a relationship between two observations.
				v.Fields["site"] = d.Safe(app)
			}
		}
		var sec int64
		var nano int
		if v.Time != "" {
			t, err := time.Parse(tl.Layout, v.Time)
			if err == nil {
				sec = t.Unix()
				nano = t.Nanosecond()
			}
		}
		m := v.Fields
		if m["trace_warning"] != "" {
			s.LocalLinks.ExcludedTraceRecords++
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err = insert.ExecContext(ctx, next, v.Time, sec, v.Module, v.Source, v.Line, v.Action, m["ip"], m["user"], m["app"], m["pid"], m["ppid"], m["status"], m["endpoint"], m["destination"], string(raw), v.ScopeID, v.RecordSHA256); err != nil {
			return err
		}
		if v.Line == 0 && v.Action == "inventory" && m["copy_status"] == "complete" {
			if family, gen, ok := af.Rotation(v.Source); ok {
				if _, err = tx.ExecContext(ctx, "INSERT INTO rotations VALUES(?,?,?)", family, gen, next); err != nil {
					return err
				}
			}
		}
		priority := 0
		for _, r := range v.Hits {
			priority = max(priority, 1)
			if r.Status != d.Insufficient && m["outcome"] != "failure" && m["time_basis"] == "" && (r.Severity == "HIGH" || r.Severity == "CRITICAL") {
				priority = 2
			}
			if err = add(next, r); err != nil {
				return err
			}
		}
		if !v.Header && v.Parsed && sec > 0 && m["parse_warning"] == "" && v.Action != "packet.observed" {
			keys := []string{"request_id", "session", "ip", "user", "file", "sha256", "container", "app", "database", "pid", "ppid", "destination"}
			for _, k := range keys {
				val := m[k]
				if k == "request_id" {
					val = requestKey(m)
				}
				if (k == "request_id" || k == "session") && (m["outcome"] == "failure" || m["time_basis"] != "" || (v.Module != "application" && v.Module != "database" && v.Module != "web")) {
					continue
				}
				if k == "sha256" && v.Line == 0 {
					val = v.SHA256
				}
				if val == "" || val == "-" || val == "0" || val == "1" || val == "unknown" || strings.Contains(val, "[") || strings.Contains(val, "…") {
					continue
				}
				if k == "ppid" {
					k = "pid"
				}
				if k == "pid" && v.Source == "@live/proc.jsonl" && v.Module == "network" {
					continue
				}
				if k == "destination" {
					if ap, er := netip.ParseAddrPort(val); er == nil {
						val = ap.Addr().Unmap().String()
					}
				}
				if k == "destination" {
					k = "ip"
				}
				if _, err = link.ExecContext(ctx, k, val, next, sec, nano, v.Module, v.Source, priority, v.SHA256, v.ScopeID, v.RecordSHA256, traceContext(k, m)); err != nil {
					return err
				}
			}
		}
		if next%1000 == 0 {
			if err = ev.Space(dir, o.Config.Reserve); err != nil {
				return err
			}
		}
		return nil
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan ev.Artifact, o.Config.Workers)
	out := make(chan result, 128)
	done := make(chan error, 1)
	go func() {
		defer close(jobs)
		hash, err := ev.Walk(work, o.Dir, func(a ev.Artifact) error {
			select {
			case jobs <- a:
				return nil
			case <-work.Done():
				return work.Err()
			}
		})
		if err == nil && hash != c.ManifestSHA256 {
			err = errors.New("manifest changed")
		}
		done <- err
	}()
	var wg sync.WaitGroup
	for range o.Config.Workers {
		wg.Go(func() {
			for a := range jobs {
				if work.Err() != nil {
					return
				}
				o.stream(work, a, out, eng, loc, c.Start)
			}
		})
	}
	go func() { wg.Wait(); close(out) }()
	pending := selections(c.Config, o.Config)
	unknown := map[string]int{}
	issues := map[string]int{}
	nginxSources := nginxInventory(o.formats.Formats)
	coverage := func(cv *Coverage) error {
		if cv.Member == 0 && pending[cv.Path] {
			cv.Requested = true
			if cv.Collected == 0 && cv.Issue == "" {
				cv.warn("no source content available")
			}
		}
		raw, err := json.Marshal(cv)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO coverage VALUES(?,?,?,?)", cv.Path, cv.Module, cv.Issue, string(raw))
		return err
	}
	countCoverage := func(cv *Coverage) {
		if cv.ScannedSource {
			s.SourceFiles++
			s.Modules["source"]++
		}
		if cv.Member == 0 && cv.Collected > 0 {
			nginxSources.observe(cv.Path, o.Config.SourceScopes[cv.Path])
		}
		if cv.Member == 0 && pending[cv.Path] {
			s.selected(cv)
			delete(pending, cv.Path)
		}
		s.Headers += cv.Headers
		s.Discontinuities += cv.Discontinuities
		s.Unknown += int64(cv.Unknown)
		s.Undated += int64(cv.Undated)
		if cv.Issue != "" {
			issues[cv.Module]++
			s.Issues++
		}
	}
	s.SQLRecordsByEngine = map[string]int{}
	historical := false
	write := func(v result) error {
		switch {
		case v.artifact != nil:
			raw, _ := json.Marshal(v.artifact)
			_, err := tx.ExecContext(ctx, "INSERT INTO inventory VALUES(?,?)", v.artifact.Path, string(raw))
			return err
		case v.cov != nil:
			return coverage(v.cov)
		case v.event != nil:
			return event(*v.event)
		}
		return nil
	}
	count := func(v result) {
		switch {
		case v.artifact != nil:
			if v.artifact.Deferred && v.artifact.Issue != "" {
				s.Case.Partial = true
			}
		case v.cov != nil:
			cv := v.cov
			if cv.Member != 0 {
				s.ArchiveMembers++
			} else {
				s.Files++
				s.Expanded += cv.Expanded
			}
			countCoverage(cv)
		case v.event != nil:
			x := v.event
			logRecord := x.Line > 0 && x.Module != "source"
			if logRecord {
				s.Records++
			}
			if logRecord && !x.Header {
				s.Modules[x.Module]++
				observeMongo(&s.MongoDiagnostics, *x)
				observeMySQLError(&s.MySQLDiagnostics, *x)
				if !x.Parsed {
					unknown[x.Module]++
				}
				statement := x.Parsed && x.Module == "database" && x.Fields["statement_count"] != "" && x.Fields["parse_warning"] == ""
				if statement || x.Parsed && x.Module == "database" && x.Fields["pg_phase"] != "" && x.Fields["parse_warning"] == "" {
					s.SQL.observe(x.Fields)
				}
				if engine := x.Fields["engine"]; engine != "" {
					if statement {
						s.SQLRecordsByEngine[engine]++
					}
					s.Engines[engine]++
					if x.Parsed && x.Fields["audit"] != "" {
						s.AuditMarkers[engine]++
					}
				}

				if x.Module == "process" && x.Time != "" && !strings.HasPrefix(x.Source, "@live/") && (x.Fields["pid"] != "" || x.Fields["forks_per_sec"] != "") {
					historical = true
				}
			}
			if o.Progress != nil {
				o.Progress("Index / "+x.Module, s.Files, s.Records, s.Expanded)
			}
		}
	}
	// Only finding counts and link stats change before a batch is committed.
	committedFindings := s.Findings
	committedLevels := maps.Clone(s.Levels)
	committedLinks := *s.LocalLinks
	committedEvent := next
	checkpoint := func() {
		committedFindings, committedLevels, committedLinks = s.Findings, maps.Clone(s.Levels), *s.LocalLinks
		committedEvent = next
	}
	rollback := func() {
		if tx != nil {
			tx.Rollback()
			tx = nil
		}
		next, s.Findings, s.Levels, *s.LocalLinks = committedEvent, committedFindings, maps.Clone(committedLevels), committedLinks
	}
	storageCutoff := func(err error, phase string) bool {
		if !c.ReportOnly || !indexStorageLimit(err) {
			return false
		}
		rollback()
		s.Case.Partial, s.IndexLimited = true, true
		s.Warnings = append(s.Warnings, fmt.Sprintf(
			"Temporary index storage limit reached during %s after %d records. Findings and metadata from completed batches were saved.",
			phase, s.Records))
		return true
	}
	var batch []result
	commitBatch := func(items []result) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		tx = nil
		for _, v := range items {
			count(v)
		}
		checkpoint()
		return nil
	}
	var exportedEvent, exportedCoverage int64
	var batchOutputErr error
	correlationLimited := false
	hasUnexported := func() bool {
		return next > exportedEvent || s.Files+int64(s.ArchiveMembers) > exportedCoverage
	}
	saveIndex := func(reuse bool) error {
		if !s.IndexLimited && next > exportedEvent {
			if err := begin(); err != nil {
				return err
			}
			err := correlateIndex(ctx, tx, o.Config, &s, add, exportedEvent, true)
			if err == nil {
				err = tx.Commit()
				tx = nil
			}
			if err != nil {
				if !indexStorageLimit(err) {
					return err
				}
				rollback()
				s.Case.Partial = true
				if !correlationLimited {
					s.Warnings = append(s.Warnings, "Some batch correlation reached the temporary index limit. Direct findings were kept.")
					correlationLimited = true
				}
			} else {
				checkpoint()
			}
		}
		keepAfter := max(int64(0), next-reportLookback)
		meta := ReportBatch{
			AfterEvent: exportedEvent, KeepAfter: keepAfter, Records: s.Records, Files: s.Files,
			Findings: s.Findings, Unknown: s.Unknown, Undated: s.Undated, Levels: maps.Clone(s.Levels), SourceFiles: s.SourceFiles,
		}
		if err := o.SaveBatch(ctx, db, meta); err != nil {
			batchOutputErr = err
			return err
		}
		s.IndexBatches++
		exportedEvent, exportedCoverage = next, s.Files+int64(s.ArchiveMembers)
		if !reuse {
			return nil
		}
		if err := reuseIndex(ctx, db, keepAfter); err != nil {
			return err
		}
		pages, err := indexPages(ctx, db)
		if err != nil {
			return err
		}
		if pages > capPages/4 {
			// An unusually large lookback must leave room for the next batch.
			return reuseIndex(ctx, db, next)
		}
		return nil
	}
	tryBatch := func(items []result) error {
		if err := begin(); err != nil {
			return err
		}
		for _, v := range items {
			if err := write(v); err != nil {
				return err
			}
		}
		return commitBatch(items)
	}
	var indexBatch func([]result) error
	indexBatch = func(items []result) error {
		err := tryBatch(items)
		if err != nil && indexFull(err) {
			rollback()
			if hasUnexported() {
				if err := saveIndex(true); err != nil {
					return err
				}
				err = tryBatch(items)
			}
			if err != nil && indexFull(err) && len(items) > 1 {
				rollback()
				mid := len(items) / 2
				if err := indexBatch(items[:mid]); err != nil {
					return err
				}
				return indexBatch(items[mid:])
			}
		}
		if err != nil {
			return err
		}
		if err := ev.Space(dir, o.Config.Reserve); err != nil {
			return err
		}
		pages, err := indexPages(ctx, db)
		if err == nil && pages >= capPages/2 {
			err = saveIndex(true)
		}
		return err
	}
	for v := range out {
		if e != nil || s.IndexLimited {
			continue
		}
		if rolling {
			batch = append(batch, v)
			if len(batch) == 128 {
				e = indexBatch(batch)
				clear(batch)
				batch = batch[:0]
			}
		} else {
			e = write(v)
			if e == nil && !c.ReportOnly {
				count(v)
			} else if e == nil {
				batch = append(batch, v)
				if len(batch) == 128 {
					e = commitBatch(batch)
					clear(batch)
					batch = batch[:0]
					if e == nil {
						e = ev.Space(dir, o.Config.Reserve)
					}
					if e == nil {
						e = begin()
					}
				}
			}
		}
		if e != nil {
			if batchOutputErr == nil && storageCutoff(e, "analysis") {
				e = nil
			}
			cancel()
		}
	}
	if e != nil {
		return s, e
	}
	if e = <-done; e != nil && !(s.IndexLimited && errors.Is(e, context.Canceled)) {
		return s, e
	}
	if rolling {
		if !s.IndexLimited && len(batch) > 0 {
			if e = indexBatch(batch); e != nil && (batchOutputErr != nil || !storageCutoff(e, "analysis")) {
				return s, e
			}
		}
		if hasUnexported() || s.IndexBatches == 0 {
			if e = saveIndex(false); e != nil {
				return s, e
			}
		}
		if s.IndexBatches > 1 {
			s.Warnings = append(s.Warnings, "Correlation uses the current batch and up to 256 recent events from the previous batch. Relationships farther apart may be missed.")
		}
	} else if !s.IndexLimited {
		for p := range pending {
			cv := o.source(p)
			cv.Collection = "absent from manifest"
			cv.Issue = "requested source absent from verified manifest"
			if e = write(result{cov: &cv}); e != nil {
				break
			}
			if c.ReportOnly {
				batch = append(batch, result{cov: &cv})
			} else {
				countCoverage(&cv)
			}
		}
		if e == nil && c.ReportOnly {
			e = commitBatch(batch)
		}
		if e != nil && !storageCutoff(e, "analysis") {
			return s, e
		}
	}
	s.warnSelections()
	nginxSources.summarize(&s)
	s.Warnings = append(s.Warnings, "OS kernel integrity, hidden processes, fileless activity and exfiltration cannot be established by these checks alone.", "Database visibility is per source. Native logs, roles, reads, transactions and binary formats may be missing even when some audit markers exist.")
	for _, a := range database.Adapters {
		if s.Engines[a.Name] > 0 && s.SQLRecordsByEngine[a.Name] == 0 {
			s.Warnings = append(s.Warnings, a.Name+" records present without parsed SQL statements. Operations may require other telemetry.")
		}
	}
	if !historical {
		s.Warnings = append(s.Warnings, "Historical process data unavailable or unrecognized. A past fork bomb cannot be confirmed or ruled out.")
	}
	if v := s.MySQLDiagnostics; v != nil {
		s.Warnings = append(s.Warnings, fmt.Sprintf("MySQL and MariaDB diagnostics contain %d login rejections, %d database access denials and %d unsupported records. Counts are observations. Audit or general logs can repeat the same incident. Audit stop messages can accompany normal shutdown.", v.LoginDenied, v.SchemaDenied, v.Unsupported))
	}
	if m := s.MongoDiagnostics; m != nil {
		s.Warnings = append(s.Warnings, fmt.Sprintf("MongoDB diagnostics show %d client operations, %d command summaries, %d client metadata records and %d unsupported records. Thresholds, sampling and rotation limit coverage. Counts cannot prove authorization, commitment or data transfer.", m.Clients, m.Commands, m.Metadata, m.Unsupported))
	}
	if s.SQL.UnmeasuredUpdatesDeletes > 0 {
		s.Warnings = append(s.Warnings, fmt.Sprintf("%d UPDATE or DELETE records lack a reported failure or a usable comparison of affected rows to table size. SQL predicates alone cannot establish the fraction changed.", s.SQL.UnmeasuredUpdatesDeletes))
	}
	if p := s.SQL.WriterPolicy; p != nil && p.InsufficientIdentity+p.Unassessed > 0 && len(o.Config.DatabasePolicies) > 0 {
		s.Warnings = append(s.Warnings, fmt.Sprintf("Writer policy coverage is incomplete. %d successful write records lack reliable actor identity and %d were otherwise unassessed. Check object names, statement forms and policy scope.", p.InsufficientIdentity, p.Unassessed))
	}
	if s.SQL.Records == 0 {
		s.Warnings = append(s.Warnings, "Database statement audit coverage unknown. Reads, modifications and exports may be invisible.")
	}
	for _, k := range strings.Fields("authentication web database process network system source application persistence container history") {
		if s.Modules[k] == 0 {
			s.Warnings = append(s.Warnings, "No classified records for "+k)
		}
	}
	s.Warnings = append(s.Warnings, "Analysis used no live service queries, memory analysis or external scanner execution. Native binary logs need trusted exports.", "HTTP responses, forwarded addresses and temporal proximity cannot establish exploitation or data transfer. POST bodies may be absent.", "Missing records may reflect rotation or retention. Snapshot PIDs and inferred time zones require independent verification.")
	if o.Baseline == "" {
		s.Warnings = append(s.Warnings, "No independent baseline supplied. Deployment and package integrity unknown.")
	}
	finish := func() error {
		if c.ReportOnly {
			// A limit during correlation must leave the indexed findings intact.
			if err := begin(); err != nil {
				return err
			}
		}
		if o.Baseline != "" {
			if err := compare(ctx, tx, o, event, &s); err != nil {
				return err
			}
		}
		if o.Progress != nil {
			o.Progress("Correlate", s.Files, s.Records, s.Expanded)
		}
		if err := ev.Space(dir, o.Config.Reserve); err != nil {
			return err
		}
		if err := correlateIndex(ctx, tx, o.Config, &s, add, 0, false); err != nil {
			return err
		}
		return tx.Commit()
	}
	if !rolling && !s.IndexLimited {
		if e = finish(); e != nil && !storageCutoff(e, "correlation") {
			return s, e
		}
	}
	s.finishModules(unknown, issues)
	if e = db.Close(); e != nil {
		return s, e
	}
	info, err := os.Stat(filepath.Join(dir, DB))
	if err != nil {
		return s, err
	}
	s.IndexBytes = info.Size()
	if _, e = ev.Verify(ctx, o.Dir, s.Digest, o.Progress); e != nil {
		return s, e
	}
	s.IndexSHA256, e = ev.DigestContext(ctx, dir, DB)
	if e != nil {
		return s, e
	}
	if cause := context.Cause(ctx); cause != nil {
		return s, cause
	}
	s.Finished = time.Now().UTC()
	if e = ev.Save(filepath.Join(dir, "complete.json"), s); e != nil {
		return s, e
	}
	s.AnalysisPin, e = ev.DigestContext(ctx, dir, "complete.json")
	return s, e
}
