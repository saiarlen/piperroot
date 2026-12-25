package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/jsoncheck"
	tl "piperroot/internal/timeline"
)

// ClockCorrectionSeconds is added to the observed UTC time. Originals never change.
type Source struct {
	ClockPeriods      []ClockPeriod `json:",omitempty"`
	ClockReferenceUTC string        `json:",omitempty"`
	ClockDriftPPM     int           `json:",omitempty"`

	Case, Run, Pin, AnalysisPin                     string
	ClockCorrectionSeconds, ClockUncertaintySeconds int
}
type Input struct {
	RequestedSources, AbsentSources, WithoutContent, Headers, Discontinuities int           `json:",omitempty"`
	ClockPeriods                                                              []ClockPeriod `json:",omitempty"`
	RecordCopyCheck                                                           bool          `json:",omitempty"`
	ClockReferenceUTC                                                         string        `json:",omitempty"`
	ClockDriftPPM                                                             int           `json:",omitempty"`

	Host, CaseID, Run, Pin, AnalysisPin, IndexSHA256, RulesSHA256, AnalyzerVersion string
	ClockCorrectionSeconds, ClockUncertaintySeconds                                int
	ClockGaps                                                                      int64 `json:",omitempty"`
	Partial                                                                        bool
	Issues, Unknown, Undated                                                       int64
}
type Multi struct {
	ClockGaps, SkippedRecordCopies                                         int64 `json:",omitempty"`
	Version                                                                string
	Hosts                                                                  []Input
	WindowSeconds                                                          int
	SkippedTiedCandidates                                                  int64 `json:",omitempty"`
	Events, Undated, Links, SkippedDuplicates                              int64
	SkippedConflicts, SkippedAmbiguous, SkippedClockBounds, UncertainOrder int64
	ByKey                                                                  map[string]int64
	Files                                                                  map[string]string
	Limitations                                                            []string
	ReportPin                                                              string `json:",omitempty"`
}
type Locator struct {
	ScopeID                                                                            string `json:",omitempty"`
	ClockPeriod                                                                        int    `json:",omitempty"`
	ClockGap                                                                           bool   `json:",omitempty"`
	ClockErrorSeconds                                                                  int    `json:",omitempty"`
	Host, Source, SHA256, Module, Action, ObservedUTC, AdjustedUTC, TimeBasis, Outcome string
	Event                                                                              int64
	Line                                                                               int
	Elevated                                                                           bool
}
type Association struct {
	RepeatedSession, DifferentRequests                   bool `json:",omitempty"`
	Kind, KeySHA256, Confidence, Reason, Check           string
	Separation                                           string
	RepeatedRequest, SessionCorroborated, OrderUncertain bool `json:",omitempty"`
	CombinedUncertaintySeconds                           int  `json:",omitempty"`
	First, Second                                        Locator
}

var validPin = regexp.MustCompile("^[a-fA-F0-9]{64}$")
var hostLabel = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}$")
var traceKey = regexp.MustCompile("^[A-Za-z0-9_.:/-]{6,256}$")

func LoadSources(path string) ([]Source, error) {
	f, err := ev.Open(filepath.Dir(path), filepath.Base(path), false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("expected regular sources file under 1 MiB")
	}
	var src []Source
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || jsoncheck.Check(data) != nil {
		return nil, errors.New("invalid or ambiguous sources JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&src); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing sources data")
	}
	return src, nil
}

// Bound oscillator drift from the calibration instant without inferring a
// direction. Round fractional seconds outward, including before calibration.
func (s Source) clockError(t, reference time.Time) int {
	if s.ClockDriftPPM == 0 {
		return s.ClockUncertaintySeconds
	}
	if t.Before(reference) {
		t, reference = reference, t
	}
	elapsed := t.Unix() - reference.Unix()
	if t.Nanosecond() > reference.Nanosecond() {
		elapsed++
	}
	return s.ClockUncertaintySeconds + int((elapsed*int64(s.ClockDriftPPM)+999999)/1000000)
}

func (s Source) validate(ctx context.Context) (ev.Case, error) {
	var c ev.Case
	if _, err := s.periods(); err != nil {
		return c, err
	}
	if s.ClockDriftPPM != 0 || s.ClockReferenceUTC != "" {
		ref, e := time.Parse(time.RFC3339Nano, s.ClockReferenceUTC)
		if s.ClockDriftPPM < 1 || s.ClockDriftPPM > 10000 || e != nil || ref.Format(time.RFC3339Nano) != s.ClockReferenceUTC || !strings.HasSuffix(s.ClockReferenceUTC, "Z") {
			return c, errors.New("drift requires 1 to 10000 ppm and canonical UTC reference time")
		}
	}
	if !validPin.MatchString(s.Pin) || !validPin.MatchString(s.AnalysisPin) || RunName(s.Run) != nil || s.ClockCorrectionSeconds < -86400 || s.ClockCorrectionSeconds > 86400 || s.ClockUncertaintySeconds < 0 || s.ClockUncertaintySeconds > 86400 {
		return c, errors.New("each source requires case and analysis SHA-256 pins, a valid run and correction within one day and uncertainty of 0 to 86400 seconds")
	}
	c, err := ev.Verify(ctx, s.Case, s.Pin, nil)
	if err != nil {
		return c, err
	}
	digest, err := ev.DigestContext(ctx, s.Case, s.Run+"/complete.json")
	if err != nil || !strings.EqualFold(digest, s.AnalysisPin) {
		return c, errors.New("analysis completion digest mismatch")
	}
	return c, nil
}

// Keep source databases independent. No ATTACH of externally supplied indexes.
func Correlate(ctx context.Context, sources []Source, out string, cfg configs.Config) (Multi, error) {
	report := Multi{Version: ev.Version, WindowSeconds: cfg.WindowSeconds, ByKey: map[string]int64{}, Files: map[string]string{}, Limitations: []string{
		"Links are investigative leads. Verify clock corrections, identifier provenance, shared accounts and copied logs independently.",
		"Only the latest prior matching event per other host and key is considered. Requests with session evidence also use the latest observation for that session. Failures, parse warnings, inferred times, missing dates and clock gaps cannot match.",
		"Correlation scopes must agree. Identical logical request, session and SSH records are suppressed when both indexes support record checks. Different bytes do not establish independence.",
		"Repeated request IDs, including alternatives that could enter the window under clock uncertainty, need matching session evidence. Conflicting sessions and matches outside the configured clock bounds are excluded. Repeated sessions and sessions with different request IDs stay at Low confidence. Order within overlapping clock intervals is unknown.",
		"Equal corrected times use normalized host names for display. Each host contributes its highest event ID per request or session key, pass and instant. SkippedTiedCandidates counts additional candidates, not missing timeline events.",
		"Accepted public-key reports with matching SHA-256 fingerprint tokens can link different accounts or addresses. Multiple keys for one event pair are not independent incidents.",
		"The timeline includes inventory timestamps. Undated events are listed last. Partial inputs and missing logs limit conclusions.",
	}}
	if err := cfg.Check(); err != nil {
		return report, err
	}
	if len(sources) < 2 || len(sources) > 32 || out == "" {
		return report, errors.New("supply 2 to 32 distinct host cases and a new output directory")
	}
	parent, err := ev.Dir(filepath.Dir(out))
	if err != nil {
		return report, err
	}
	out = filepath.Join(parent, filepath.Base(out))
	src := append([]Source(nil), sources...)
	seen := map[string]bool{}
	for i := range src {
		s := &src[i]
		if s.Case == "" {
			return report, errors.New("empty case path")
		}
		if s.Run == "" {
			s.Run = "analysis"
		}
		s.Case, err = ev.Dir(s.Case)
		if err != nil {
			return report, err
		}
		if out == s.Case || strings.HasPrefix(out, s.Case+string(filepath.Separator)) {
			return report, errors.New("use a separate destination outside all input cases")
		}
		c, e := s.validate(ctx)
		if e != nil {
			return report, fmt.Errorf("source %d: %w", i+1, e)
		}
		host := strings.ToLower(strings.TrimSuffix(c.Host, "."))
		if !hostLabel.MatchString(host) || host == "unknown" || host == "localhost" || seen["host:"+host] || seen["id:"+c.CollectionID] {
			return report, errors.New("distinct, explicit host names and collection identities required")
		}
		seen["host:"+host] = true
		seen["id:"+c.CollectionID] = true
		report.Hosts = append(report.Hosts, Input{ClockPeriods: s.ClockPeriods, ClockDriftPPM: s.ClockDriftPPM, ClockReferenceUTC: s.ClockReferenceUTC, Host: c.Host, CaseID: d.Safe(c.ID), Run: s.Run, Pin: c.Pin, AnalysisPin: s.AnalysisPin, ClockCorrectionSeconds: s.ClockCorrectionSeconds, ClockUncertaintySeconds: s.ClockUncertaintySeconds, Partial: c.Partial})
	}
	if err = ev.Space(parent, cfg.Reserve); err != nil {
		return report, err
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return report, err
	}
	if err = report.build(ctx, src, out, cfg); err != nil {
		return report, err
	}
	for i, s := range src {
		if _, err = s.validate(ctx); err != nil {
			return report, err
		}
		digest, e := ev.DigestContext(ctx, s.Case, s.Run+"/"+DB)
		if e != nil || digest != report.Hosts[i].IndexSHA256 {
			return report, errors.New("index changed during correlation")
		}
	}
	if err = ev.Space(out, cfg.Reserve); err != nil {
		return report, err
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = ev.Save(filepath.Join(out, "complete.json"), report); err != nil {
		return report, err
	}
	report.ReportPin, err = ev.DigestContext(ctx, out, "complete.json")
	return report, err
}

func (m *Multi) build(ctx context.Context, src []Source, out string, cfg configs.Config) (err error) {
	scratch := filepath.Join(out, "working.sqlite")
	db, err := connect(scratch, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close(), os.Remove(scratch)) }()
	var page, capPages int64
	if err = db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&page); err != nil {
		return err
	}
	if err = db.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count=%d", cfg.MaxIndex/page)).Scan(&capPages); err != nil || capPages*page > cfg.MaxIndex {
		return errors.New("unable to enforce cross-case index cap")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `
 CREATE TABLE observations(t TEXT,host INTEGER,id INTEGER,ref TEXT,PRIMARY KEY(t,host,id)) WITHOUT ROWID;
 CREATE TABLE matches(k TEXT,digest TEXT,t TEXT,host INTEGER,id INTEGER,ref TEXT,context_key TEXT,record_hash TEXT,earliest TEXT,latest TEXT,PRIMARY KEY(k,digest,t,host,id)) WITHOUT ROWID;
 CREATE INDEX trace_neighbors ON matches(k,digest,host,t,id) WHERE k IN ('request_id','session');`); err != nil {
		return err
	}
	obs, err := tx.PrepareContext(ctx, "INSERT INTO observations VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	defer obs.Close()
	key, err := tx.PrepareContext(ctx, "INSERT INTO matches VALUES(?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer key.Close()
	// Preserve the source order in the manifest and error messages. Use a
	// stable host rank for the scratch index, replay and confidence checks.
	order := make([]int, len(src))
	for i := range order {
		order[i] = i
	}
	label := func(i int) string { return strings.ToLower(strings.TrimSuffix(m.Hosts[i].Host, ".")) }
	slices.SortFunc(order, func(i, j int) int { return strings.Compare(label(i), label(j)) })
	for rank, i := range order {
		if err = m.ingest(ctx, src[i], &m.Hosts[i], rank, obs, key, out, cfg); err != nil {
			return fmt.Errorf("source %d: %w", i+1, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	var written, rowsWritten int64
	for _, name := range []string{"timeline.jsonl", "links.jsonl"} {
		file, e := ev.New(filepath.Join(out, name))
		if e != nil {
			return e
		}
		csvName := strings.TrimSuffix(name, ".jsonl") + ".csv"
		report, e := ev.New(filepath.Join(out, csvName))
		if e != nil {
			return errors.Join(e, file.Close())
		}
		w := csv.NewWriter(exportBudget{report, &written, cfg.MaxTotal})
		if name == "timeline.jsonl" {
			e = w.Write([]string{"Adjusted UTC", "Observed UTC", "Clock error seconds", "Clock gap", "Host", "Module", "Action", "Outcome", "Source", "Line", "Event", "Elevated", "Scope", "SHA256"})
		} else {
			e = w.Write([]string{"Match", "Confidence", "First host", "First UTC", "First module", "First source", "First line", "First event", "Second host", "Second UTC", "Second module", "Second source", "Second line", "Second event", "Separation", "Order uncertain", "Session corroborated", "Repeated request", "Different requests", "Reason", "Check"})
		}
		if e != nil {
			return errors.Join(e, report.Close(), file.Close())
		}
		emit := func(item any) error {
			var row []string
			switch v := item.(type) {
			case Locator:
				row = []string{v.AdjustedUTC, v.ObservedUTC, fmt.Sprint(v.ClockErrorSeconds), fmt.Sprint(v.ClockGap), v.Host, v.Module, v.Action, v.Outcome, d.Safe(v.Source), fmt.Sprint(v.Line), fmt.Sprint(v.Event), fmt.Sprint(v.Elevated), v.ScopeID, v.SHA256}
			case Association:
				a, b := v.First, v.Second
				row = []string{v.Kind, v.Confidence, a.Host, a.AdjustedUTC, a.Module, d.Safe(a.Source), fmt.Sprint(a.Line), fmt.Sprint(a.Event), b.Host, b.AdjustedUTC, b.Module, d.Safe(b.Source), fmt.Sprint(b.Line), fmt.Sprint(b.Event), v.Separation, fmt.Sprint(v.OrderUncertain), fmt.Sprint(v.SessionCorroborated), fmt.Sprint(v.RepeatedRequest), fmt.Sprint(v.DifferentRequests), v.Reason, v.Check}
			default:
				return errors.New("invalid correlation record")
			}
			for i, cell := range row {
				row[i] = d.CSVCell(cell)
			}
			if err := w.Write(row); err != nil {
				return err
			}
			b, e := json.Marshal(item)
			if e != nil {
				return e
			}
			written += int64(len(b) + 1)
			if written > cfg.MaxTotal {
				return errors.New("cross-case export byte limit exceeded")
			}
			rowsWritten++
			if rowsWritten%256 == 0 || written%(1<<20) < int64(len(b)+1) {
				if e = ev.Space(out, cfg.Reserve); e != nil {
					return e
				}
			}
			_, e = file.Write(append(b, '\n'))
			return e
		}
		if name == "timeline.jsonl" {
			e = timelineRows(ctx, db, emit)
		} else {
			e = m.pairs(ctx, db, emit, cfg.MaxEntries, order)
		}
		w.Flush()
		if e = errors.Join(e, w.Error(), report.Sync(), report.Close(), file.Sync(), file.Close()); e != nil {
			return e
		}
		m.Files[csvName], err = ev.DigestContext(ctx, out, csvName)
		if err != nil {
			return err
		}
		m.Files[name], err = ev.DigestContext(ctx, out, name)
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Multi) ingest(ctx context.Context, s Source, h *Input, rank int, obs, key *sql.Stmt, out string, cfg configs.Config) error {
	db, a, err := ReadPinned(ctx, s.Case, s.Run, s.Pin, s.AnalysisPin)
	if err != nil {
		return err
	}
	defer db.Close()
	reference, _ := time.Parse(time.RFC3339Nano, s.ClockReferenceUTC) // validated before ingestion
	if a.Case.Host != h.Host {
		return errors.New("host label differs from sealed acquisition")
	}
	h.IndexSHA256, h.AnalyzerVersion, h.RulesSHA256 = a.IndexSHA256, a.AnalyzerVersion, a.RulesSHA256
	h.RequestedSources, h.AbsentSources, h.WithoutContent = a.RequestedSources, a.AbsentSources, a.WithoutContent
	h.Headers, h.Discontinuities = a.Headers, a.Discontinuities
	h.Issues, h.Unknown, h.Undated = a.Issues, a.Unknown, a.Undated
	periods, err := s.periods()
	if err != nil {
		return err
	}
	if err = db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('events') WHERE name='record_hash')").Scan(&h.RecordCopyCheck); err != nil {
		return err
	}
	column := "''"
	if h.RecordCopyCheck {
		column = "e.record_hash"
	}
	rows, err := db.QueryContext(ctx, `SELECT body,`+column+`,EXISTS(SELECT 1 FROM findings f WHERE f.event=e.id AND f.severity IN ('HIGH','CRITICAL') AND f.category!='Correlation' AND json_extract(f.body,'$.Status')<>?) FROM events e ORDER BY e.id`, d.Insufficient)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v tl.Event
		var body []byte
		var high bool
		var record string
		if err = rows.Scan(&body, &record, &high); err != nil {
			return err
		}
		if err = json.Unmarshal(body, &v); err != nil {
			return err
		}
		if v.Host != h.Host {
			return errors.New("inconsistent indexed host")
		}
		m.Events++
		if m.Events%256 == 0 {
			if err = ev.Space(out, cfg.Reserve); err != nil {
				return err
			}
		}
		f := v.Fields
		r := Locator{ScopeID: v.ScopeID, Host: h.Host, Event: v.ID, Line: v.Line, Source: v.Source, SHA256: v.SHA256, Module: v.Module, Action: v.Action, ObservedUTC: v.Time, TimeBasis: f["time_basis"], Outcome: f["outcome"], Elevated: high}
		var adjusted time.Time
		t := "~"
		if v.Time == "" {
			if !v.Header {
				m.Undated++
			}
		} else {
			stamp, e := time.Parse(tl.Layout, v.Time)
			if e != nil {
				return e
			}
			adjusted = s.adjust(stamp, reference, periods, &r)
			if r.ClockGap {
				m.ClockGaps++
				h.ClockGaps++
			} else {
				if adjusted.Year() < 0 || adjusted.Year() > 9999 {
					return errors.New("clock correction exceeds supported date range")
				}
				r.AdjustedUTC = adjusted.Format(tl.Layout)
				t = r.AdjustedUTC
			}
		}
		b, e := json.Marshal(r)
		if e != nil {
			return e
		}
		if _, e = obs.ExecContext(ctx, t, rank, v.ID, string(b)); e != nil {
			return e
		}
		if v.Header || !v.Parsed || !validPin.MatchString(v.SHA256) || r.AdjustedUTC == "" || r.TimeBasis != "" || r.Outcome == "failure" || f["parse_warning"] != "" {
			continue
		}
		add := func(k, val string) error {
			if v.ScopeID != "" {
				val = "scope:" + v.ScopeID + "\x00" + val
			}
			hash := fmt.Sprintf("%x", sha256.Sum256([]byte(k+"\x00"+val)))
			var earliest, latest any
			contextKey := traceContext(k, f)
			if k == "request_id" || k == "session" {
				if r.ClockErrorSeconds > 0 {
					delta := time.Duration(r.ClockErrorSeconds) * time.Second
					earliest, latest = boundUTC(adjusted.Add(-delta)), boundUTC(adjusted.Add(delta))
				}
			}
			_, e := key.ExecContext(ctx, k, hash, t, rank, v.ID, string(b), contextKey, record, earliest, latest)
			return e
		}
		if v.Module == "web" || v.Module == "application" || v.Module == "database" {
			if v := requestKey(f); v != "" {
				if e = add("request_id", v); e != nil {
					return e
				}
			}
			if v := f["session"]; len(v) == 24 && traceKey.MatchString(v) {
				if e = add("session", v); e != nil {
					return e
				}
			}
		}
		if v.Module == "authentication" && v.Action == "ssh.accepted" && f["ip"] != "" && f["user"] != "" && !strings.Contains(f["user"], "[") && !placeholder(f["user"]) {
			if token := f["ssh_key_id"]; f["auth"] == "publickey" && validPin.MatchString(token) {
				if e = add("ssh_key", token); e != nil {
					return e
				}
			}
			if e = add("ssh_account_ip", f["user"]+"\x00"+f["ip"]); e != nil {
				return e
			}
		}
		if v.Module == "filesystem" && v.Line == 0 && v.Action == "inventory" && f["size"] != "0" && !h.Partial && f["copy_status"] == "complete" {
			if e = add("file_sha256", v.SHA256); e != nil {
				return e
			}
		}
	}
	return rows.Err()
}

func (i Input) completeCoverage() bool {
	return !i.Partial && i.Issues == 0 && i.Unknown == 0 && i.AbsentSources == 0 && i.WithoutContent == 0 && i.Discontinuities == 0 && i.Undated == 0 && i.ClockGaps == 0
}

func placeholder(v string) bool {
	switch strings.ToLower(v) {
	case "unknown", "undefined", "none", "null", "default", "missing", "anonymous", "redacted", "-":
		return true
	}
	return strings.Trim(v, "0-") == ""
}

type exportBudget struct {
	file    *os.File
	written *int64
	limit   int64
}

func (w exportBudget) Write(b []byte) (int, error) {
	if int64(len(b)) > w.limit-*w.written {
		return 0, errors.New("cross-case export byte limit exceeded")
	}
	n, err := w.file.Write(b)
	*w.written += int64(n)
	return n, err
}
func timelineRows(ctx context.Context, db *sql.DB, emit func(any) error) error {
	rows, err := db.QueryContext(ctx, "SELECT ref FROM observations ORDER BY t,host,id")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err = rows.Scan(&b); err != nil {
			return err
		}
		var v Locator
		if err = json.Unmarshal(b, &v); err != nil {
			return err
		}
		if err = emit(v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// SQLite compares the fixed-width UTC times lexically. Only indexed
// observations within years 0000 through 9999 are eligible for matching.
func boundUTC(t time.Time) string {
	switch {
	case t.Year() < 0:
		return "0000-01-01T00:00:00.000000000Z"
	case t.Year() > 9999:
		return "9999-12-31T23:59:59.999999999Z"
	default:
		return t.Format(tl.Layout)
	}
}

type requestAlternates struct {
	priorEnd, laterStart time.Time
	prior, later         bool
}

// A preceding event's interval may extend past the time of interest. Its
// end is therefore a one-sided bound, not an absolute time difference.
func (a requestAlternates) possible(t time.Time, uncertainty int, window time.Duration) bool {
	limit := window + time.Duration(uncertainty)*time.Second
	return a.prior && t.Sub(a.priorEnd) <= limit || a.later && a.laterStart.Sub(t) <= limit
}

func (m *Multi) pairs(ctx context.Context, db *sql.DB, emit func(any) error, limit int, order []int) error {
	// A distant observation with a wider error interval can be a stronger
	// alternative than the immediate neighbor. Compute the two extrema per
	// host and scoped ID before splitting into session buckets. No self-join
	// over all pairs of occurrences of a frequently reused ID is needed.
	rows, err := db.QueryContext(ctx, `WITH candidates AS (
 SELECT k,digest,host,ref,context_key,record_hash,t,id,
 MAX(coalesce(latest,t)) OVER (PARTITION BY k,digest,host ORDER BY t,id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS prev,
 MIN(coalesce(earliest,t)) OVER (PARTITION BY k,digest,host ORDER BY t DESC,id DESC ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS next
 FROM matches WHERE k IN ('request_id','session')
 UNION ALL SELECT k,digest,host,ref,context_key,record_hash,t,id,NULL,NULL FROM matches WHERE k NOT IN ('request_id','session'))
 SELECT k,digest,host,ref,context_key,record_hash,prev,next,bucket FROM (
 SELECT *,'' AS bucket FROM candidates
 UNION ALL SELECT *,context_key AS bucket FROM candidates WHERE k='request_id' AND context_key<>''
 ) ORDER BY k,digest,bucket,t,host,id DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type candidate struct {
		Locator
		companion, record string
		alternates        requestAlternates
	}
	last := make([]candidate, len(m.Hosts))
	window := time.Duration(m.WindowSeconds) * time.Second
	var previous string
	for rows.Next() {
		var kind, hash, bucket string
		var host int
		var raw []byte
		var b candidate
		var prev, next sql.NullString
		if err = rows.Scan(&kind, &hash, &host, &raw, &b.companion, &b.record, &prev, &next, &bucket); err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &b.Locator); err != nil {
			return err
		}
		if group := hash + ":" + bucket; group != previous {
			clear(last)
			previous = group
		}
		// Alternatives were computed over the full source above. Collapsing
		// ties here cannot make a reused request ID appear unique. The session
		// pass still considers every distinct corroborating session.
		if (kind == "request_id" || kind == "session" || kind == "ssh_key" || kind == "ssh_account_ip") && last[host].Event != 0 && last[host].AdjustedUTC == b.AdjustedUTC {
			m.SkippedTiedCandidates++
			continue
		}
		now, err := time.Parse(tl.Layout, b.AdjustedUTC)
		if err != nil {
			return err
		}
		for index, adj := range []sql.NullString{prev, next} {
			if adj.Valid {
				other, e := time.Parse(tl.Layout, adj.String)
				if e != nil {
					return e
				}
				if index == 0 {
					b.alternates.prior, b.alternates.priorEnd = true, other
				} else {
					b.alternates.later, b.alternates.laterStart = true, other
				}
			}
		}
		for j, a := range last {
			if j == host || a.Event == 0 {
				continue
			}
			before, e := time.Parse(tl.Layout, a.AdjustedUTC)
			if e != nil {
				return e
			}
			gap := now.Sub(before)
			if gap > window {
				continue
			}
			// The session-specific pass recovers an earlier observation if
			// a later, conflicting session reused the request ID. Score once.
			if kind == "request_id" && bucket == "" && a.companion != "" && a.companion == b.companion {
				continue
			}
			if kind != "file_sha256" && a.SHA256 == b.SHA256 {
				m.SkippedDuplicates++
				continue
			}
			if kind != "file_sha256" && a.record != "" && a.record == b.record {
				m.SkippedRecordCopies++
				continue
			}
			uncertainty := a.ClockErrorSeconds + b.ClockErrorSeconds
			bounds := time.Duration(uncertainty) * time.Second
			if bounds > window-gap {
				m.SkippedClockBounds++
				continue
			}
			link := Association{Kind: kind, KeySHA256: hash, Confidence: "Low", First: a.Locator, Second: b.Locator, Separation: gap.String(), CombinedUncertaintySeconds: uncertainty, OrderUncertain: gap <= bounds, Check: "Validate original records, clock offset, identity and independent source provenance."}
			repeated := false
			if kind == "request_id" || kind == "session" {
				// For a pair that passed the upper-bound test, each endpoint
				// is in range of the other. Check both hosts for potential
				// reuse against either endpoint, including overlapping clocks.
				for _, alt := range []requestAlternates{a.alternates, b.alternates} {
					if alt.possible(before, a.ClockErrorSeconds, window) || alt.possible(now, b.ClockErrorSeconds, window) {
						repeated = true
						break
					}
				}
			}
			switch kind {
			case "request_id":
				link.RepeatedRequest = repeated
				if a.companion != "" && b.companion != "" {
					if a.companion != b.companion {
						m.SkippedConflicts++
						continue
					}
					link.SessionCorroborated = true
				}
				if link.RepeatedRequest && !link.SessionCorroborated {
					m.SkippedAmbiguous++
					continue
				}
				link.Reason = "Matching request identifiers. A reused or client-supplied ID can span unrelated requests."
				if link.RepeatedRequest {
					link.Reason = "Another use of the request ID is plausible within the clock bounds. The same session fingerprint supports this pair. Verify session reuse."
				}
			case "session":
				link.Reason = "Matching session fingerprints. Check shared sessions, rotation and redaction."
				link.RepeatedSession = repeated
				link.DifferentRequests = a.companion != "" && b.companion != "" && a.companion != b.companion
				if repeated {
					link.Reason += " Another session observation is possible within the clock bounds."
				}
				if link.DifferentRequests {
					link.Reason += " The request IDs differ. Check for separate operations."
				}
			case "ssh_key":
				link.Reason = "Both successful SSH public-key login records report the same key fingerprint. Check shared automation, delegated access, and duplicated logs. It does not identify a person."
			case "ssh_account_ip":
				link.Reason = "Accepted SSH access under the same account and source address. Check automation, proxies and jump hosts."
			case "file_sha256":
				if !a.Elevated && !b.Elevated {
					continue
				}
				link.Reason = "Identical file content with an elevated finding. Check approved deployments and copied artifacts."
			}
			if link.OrderUncertain {
				m.UncertainOrder++
			}
			if !link.OrderUncertain && !link.RepeatedRequest && !link.RepeatedSession && !link.DifferentRequests && a.Elevated && b.Elevated && kind != "ssh_account_ip" && kind != "ssh_key" &&
				m.Hosts[order[j]].completeCoverage() && m.Hosts[order[host]].completeCoverage() {
				link.Confidence = "Medium"
			}
			if m.Links >= int64(limit) {
				return errors.New("association limit exceeded")
			}
			m.Links++
			m.ByKey[kind]++
			if e = emit(link); e != nil {
				return e
			}
		}
		last[host] = b
	}
	return rows.Err()
}
