package reports

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"piperroot/discovery"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/reporting"
	tl "piperroot/internal/timeline"
)

type table struct {
	file   *os.File
	digest hash.Hash
	writer *csv.Writer
}
type bundle struct {
	dir     string
	tables  map[string]table
	err     error
	count   int
	reserve int64
}

func (b *bundle) row(name string, values ...string) {
	if b.err != nil {
		return
	}
	t, ok := b.tables[name]
	if !ok {
		f, err := ev.New(filepath.Join(b.dir, name+".csv"))
		if err != nil {
			b.err = err
			return
		}
		digest := sha256.New()
		t = table{f, digest, csv.NewWriter(io.MultiWriter(f, digest))}
		b.tables[name] = t
	}
	for j, v := range values {
		values[j] = reporting.Cell(v)
	}
	b.err = t.writer.Write(values)
	b.count++
	if b.err == nil && b.count%512 == 0 {
		b.err = ev.Space(b.dir, b.reserve)
	}
}
func (b *bundle) close() error {
	for _, t := range b.tables {
		t.writer.Flush()
		b.err = errors.Join(b.err, t.writer.Error(), t.file.Sync(), t.file.Close())
	}
	return b.err
}

func join(list []string) string { return d.Safe(strings.Join(list, ", ")) }
func number(v int64) string     { return strconv.FormatInt(v, 10) }
func isSQL(rule string) bool {
	return slices.Contains([]string{"WEB.union", "WEB.blind", "WEB.sql", "WEB.nosql", "WEB.injection"}, rule)
}

var levels = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}

type tally struct{ count, priority int }

type reportRows struct {
	findings   func(context.Context, func(tl.Finding) error) error
	timeline   func(context.Context, func(tl.Finding) error) error
	coverage   func(context.Context, bool, func(analysis.Coverage) error) error
	siteTotals func(context.Context) (siteTotals, error)
}

type siteTotals struct {
	databases map[string]int
	requests  map[string]RequestOutcomes
}

// Direct request findings are saved with the event's batch. Group by event in
// the index so a report only needs to retain counters for each site.
func requestCounts(ctx context.Context, db *sql.DB, after int64) (map[string]RequestOutcomes, error) {
	rows, err := db.QueryContext(ctx, `
SELECT COALESCE(json_extract(e.body,'$.Fields.site'),''), e.status
FROM findings f JOIN events e ON e.id=f.event
WHERE e.id>? AND e.module='web' AND f.rule IN ('WEB.union','WEB.blind','WEB.sql','WEB.injection')
GROUP BY e.id`, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]RequestOutcomes)
	for rows.Next() {
		var site, status string
		if err := rows.Scan(&site, &status); err != nil {
			return nil, err
		}
		if site != "" {
			count := out[site]
			count.add(status)
			out[site] = count
		}
	}
	return out, rows.Err()
}

func databaseCounts(ctx context.Context, db *sql.DB, after int64) (map[string]int, error) {
	counts := make(map[string]int)
	err := analysis.Query(ctx, db, analysis.Filter{Module: "database", AfterEvent: after}, true, func(f tl.Finding) error {
		e := f.Event
		if e.Parsed && e.Fields["engine"] != "" && e.Fields["statement_count"] != "" && e.Fields["parse_warning"] == "" {
			counts[e.Fields["site"]]++
		}
		return nil
	})
	return counts, err
}

func indexedRows(db *sql.DB, reportOnly bool) reportRows {
	return reportRows{
		findings: func(ctx context.Context, emit func(tl.Finding) error) error {
			return analysis.Query(ctx, db, analysis.Filter{PriorityOrder: true}, false, emit)
		},
		timeline: func(ctx context.Context, emit func(tl.Finding) error) error {
			return analysis.Query(ctx, db, analysis.Filter{FindingContext: reportOnly}, true, emit)
		},
		coverage: func(ctx context.Context, gaps bool, emit func(analysis.Coverage) error) error {
			return analysis.Sources(ctx, db, analysis.Filter{}, gaps, emit)
		},
		siteTotals: func(ctx context.Context) (siteTotals, error) {
			databases, err := databaseCounts(ctx, db, 0)
			if err != nil {
				return siteTotals{}, err
			}
			requests, err := requestCounts(ctx, db, 0)
			return siteTotals{databases: databases, requests: requests}, err
		},
	}
}

func Export(ctx context.Context, dir string, db *sql.DB, s analysis.Summary, inv *discovery.Inventory) (err error) {
	return export(ctx, dir, indexedRows(db, s.Case.ReportOnly), s, inv, nil)
}

func ExportWithSites(ctx context.Context, dir string, db *sql.DB, s analysis.Summary, inv *discovery.Inventory, report SiteReport) error {
	return export(ctx, dir, indexedRows(db, s.Case.ReportOnly), s, inv, &report)
}

func export(ctx context.Context, dir string, rows reportRows, s analysis.Summary, inv *discovery.Inventory, report *SiteReport) (err error) {
	b := bundle{dir: dir, tables: make(map[string]table), reserve: s.Settings.Reserve}
	if err = errors.Join(b.write(ctx, rows, s, inv), b.close(), ctx.Err()); err != nil {
		return err
	}
	sums := make(map[string]string, len(b.tables))
	for _, name := range csvNames {
		t, ok := b.tables[name]
		if !ok {
			return errors.New("incomplete report set")
		}
		sums[name+".csv"] = fmt.Sprintf("%x", t.digest.Sum(nil))
	}
	if report != nil {
		if err := ev.Save(filepath.Join(dir, "site-report.json"), report); err != nil {
			return err
		}
		f, err := ev.New(filepath.Join(dir, "site-report.txt"))
		if err != nil {
			return err
		}
		_, err = f.WriteString(report.Text())
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
		for _, name := range []string{"site-report.json", "site-report.txt"} {
			digest, err := ev.DigestContext(ctx, dir, name)
			if err != nil {
				return err
			}
			sums[name] = digest
		}
	}
	return ev.Save(filepath.Join(dir, ".complete"), sums)
}

func (b *bundle) write(ctx context.Context, rows reportRows, s analysis.Summary, inv *discovery.Inventory) (err error) {
	for _, name := range []string{"all-findings", "critical-findings", "malware", "suspicious-queries", "file-changes", "persistence"} {
		b.row(name, "Severity", "Finding", "Application", "Time UTC", "Source", "Line", "Rule", "Status", "Confidence", "IP", "Account", "Next step", "Alternative", "Event", "Related events", "SHA256", "Finding ID")
	}
	b.row("applications", "Application", "Stack", "Severity", "Findings", "Roots", "Database hints", "PIDs", "Upstreams", "Log paths", "Aliases", "Configuration")
	b.row("services", "Service or process", "State", "PID", "Listening endpoints", "Application", "Systemd unit", "Executable", "Working directory", "Database candidate")
	for _, p := range inv.Services {
		state := "Configured"
		site := ""
		if p.PID != "" {
			state = "Observed"
			site = inv.SiteFor(tl.Event{Source: "@live/proc.jsonl", Fields: map[string]string{"pid": p.PID}})
		}
		b.row("services", d.Safe(p.Name), state, p.PID, join(p.Listeners), d.Safe(site), d.Safe(p.Unit), d.Safe(p.Executable), d.Safe(p.Directory), p.Database())
	}
	totals := map[string]tally{}
	err = rows.findings(ctx, func(f tl.Finding) error {
		e, r := f.Event, f.Rule
		site := e.Fields["site"]
		t := totals[site]
		if t.count == 0 || slices.Index(levels, r.Severity) < t.priority {
			t.priority = slices.Index(levels, r.Severity)
		}
		t.count++
		totals[site] = t
		row := []string{r.Severity, d.Safe(r.Description), d.Safe(site), e.Time, e.Source, strconv.Itoa(e.Line), r.ID, r.Status, r.Confidence, e.Fields["ip"], e.Fields["user"], d.Safe(r.Next), d.Safe(r.FalsePositive), number(e.ID), fmt.Sprint(f.Related), e.SHA256, number(f.ID)}
		b.row("all-findings", row...)
		if r.Severity == "CRITICAL" {
			b.row("critical-findings", row...)
		}
		if r.Category == "Malware" || r.Category == "Backdoor" || r.Category == "Rootkit" || r.ID == "WEB.shell" || r.ID == "FS.payload" || r.ID == "FS.mismatch" {
			b.row("malware", row...)
		}
		if isSQL(r.ID) || e.Module == "database" && e.Fields["statement_count"] != "" && r.ID != "DB.read" && r.ID != "DB.write" {
			b.row("suspicious-queries", row...)
		}
		if r.Category == "Persistence" || e.Module == "persistence" {
			b.row("persistence", row...)
		}
		if r.Category == "Baseline" || r.Category == "Filesystem" {
			b.row("file-changes", row...)
		}
		return b.err
	})
	if err != nil {
		return err
	}
	for _, a := range inv.Sites {
		t := totals[d.Safe(a.Name)]
		risk := "Unrated"
		if t.count > 0 && t.priority >= 0 {
			risk = levels[t.priority]
		}
		b.row("applications", d.Safe(a.Name), join(a.Stacks), risk, strconv.Itoa(t.count), join(a.Roots), join(a.Databases), join(a.PIDs), join(a.Backends), join(a.Logs), join(a.Aliases), d.Safe(a.Config))
	}
	eventHeader := []string{"Time UTC", "Activity", "Application", "Module", "Source", "Line", "IP", "Account", "Engine", "Database", "Outcome", "Operation", "Object", "Rows", "PID", "Parent PID", "Executable", "Local", "Destination", "Time basis", "Event", "SHA256", "Endpoint", "HTTP status", "Error code", "Setting", "Configured value", "Count", "Binlog offset", "Binlog server ID", "Change format", "WAL LSN", "Transaction", "First transaction line", "Transaction rows", "Update or delete rows", "Before fields", "After fields", "WAL frames", "Database pages"}
	for _, name := range []string{"attack-timeline", "ssh", "processes", "network", "databases"} {
		b.row(name, eventHeader...)
	}
	for _, svc := range inv.Services {
		if engine := svc.Database(); engine != "" {
			row := make([]string, len(eventHeader))
			row[1], row[3], row[4] = "Database process observed", "process", "@live/proc.jsonl"
			row[8], row[14], row[16], row[17] = engine, svc.PID, d.Safe(svc.Executable), join(svc.Listeners)
			b.row("databases", row...)
		}
	}
	err = rows.timeline(ctx, func(f tl.Finding) error {
		e := f.Event
		if e.Module == "filesystem" && e.Line == 0 && e.Action == "inventory" {
			return nil
		}
		m := e.Fields
		activity := e.Action
		if activity == "" {
			activity = e.Module
		}
		row := []string{e.Time, activity, d.Safe(m["site"]), e.Module, e.Source, strconv.Itoa(e.Line), m["ip"], m["user"], m["engine"], m["database"], m["outcome"], m["operation"], m["object"], m["rows"], m["pid"], m["ppid"], m["exe"], m["local"], m["destination"], m["time_basis"], number(e.ID), e.SHA256, m["endpoint"], m["status"], m["error_code"], m["setting"], m["configured_value"], m["event_count"], m["binlog_position"], m["binlog_server_id"], m["change_format"], m["lsn"], m["transaction"], m["change_first_line"], m["transaction_rows"], m["update_delete_rows"], m["before_fields"], m["after_fields"], m["wal_frames"], m["database_pages"]}
		b.row("attack-timeline", row...)
		switch e.Module {
		case "authentication":
			b.row("ssh", row...)
		case "process":
			b.row("processes", row...)
		case "network":
			b.row("network", row...)
		case "database":
			b.row("databases", row...)
		}
		return b.err
	})
	if err != nil {
		return err
	}
	b.row("investigation-gaps", "Source", "Issue", "Module", "Unparsed", "Undated", "Assumed date or timezone", "First UTC", "Last UTC")
	for _, warnings := range [][]string{s.Case.Warnings, s.Warnings, inv.Warnings} {
		for _, msg := range warnings {
			b.row("investigation-gaps", "Investigation", d.Safe(msg), "", "", "", "", "", "")
		}
	}
	for _, m := range s.Review {
		if m.Records == 0 {
			b.row("investigation-gaps", m.Module, m.Status, m.Module, "", "", "", "", "")
		}
	}
	err = rows.coverage(ctx, true, func(c analysis.Coverage) error {
		issue := c.Issue
		if c.Collection == "missing" && s.Case.Live && len(s.Case.Config.Paths) == 0 && slices.Contains(s.Case.Scope, c.Path) {
			issue = "Default scan path absent. " + issue
		}
		b.row("investigation-gaps", d.Safe(c.Path), d.Safe(issue), c.Module, strconv.Itoa(c.Unknown), strconv.Itoa(c.Undated), strconv.Itoa(c.Inferred), c.First, c.Last)
		return b.err
	})
	if err != nil {
		return err
	}
	b.row("summary", "Measure", "Value")
	b.row("summary", "Host", d.Safe(inv.Host))
	b.row("summary", "System", d.Safe(inv.OS))
	b.row("summary", "Timezone for local timestamps", s.Settings.Timezone)
	b.row("summary", "Acquisition partial", strconv.FormatBool(s.Case.Partial))
	b.row("summary", "Applications", strconv.Itoa(len(inv.Sites)))
	b.row("summary", "Services and processes", strconv.Itoa(len(inv.Services)))
	if s.Case.ReportOnly {
		b.row("summary", "Storage", "Findings, related events and scan metadata")
		b.row("summary", "Sources checked", number(s.Files))
		b.row("summary", "Temporary index bytes", number(s.IndexBytes))
		b.row("summary", "Temporary index limit bytes", number(s.Settings.MaxIndex))
		b.row("summary", "Temporary index limit reached", strconv.FormatBool(s.IndexLimited))
		b.row("summary", "Report storage limit reached", strconv.FormatBool(s.ReportLimited))
		b.row("summary", "Saved index batches", strconv.Itoa(s.IndexBatches))
	} else {
		b.row("summary", "Evidence files", strconv.Itoa(s.Case.Files))
	}
	b.row("summary", "Records", number(s.Records))
	b.row("summary", "Source files scanned", number(s.SourceFiles))
	b.row("summary", "Findings", number(s.Findings))
	for _, level := range levels {
		b.row("summary", level, strconv.Itoa(s.Levels[level]))
	}
	b.row("summary", "Unparsed", number(s.Unknown))
	b.row("summary", "Undated", number(s.Undated))
	b.row("summary", "Case SHA256", s.Digest)
	b.row("summary", "Analysis SHA256", s.AnalysisPin)
	b.row("summary", "File comparison", map[bool]string{true: "Trusted baseline supplied", false: "Baseline unavailable"}[s.Baseline != ""])
	return b.err
}

var csvNames = strings.Fields("all-findings critical-findings malware suspicious-queries file-changes persistence applications services attack-timeline ssh processes network databases investigation-gaps summary")

var ErrLegacy = errors.New("legacy run has no report checksums, integrity is unverified")

// Verify detects changes since export. The local checksum list does not
// establish authenticity against someone who can replace the entire run.
func Verify(ctx context.Context, dir string) error {
	_, err := VerifyReports(ctx, dir)
	return err
}

// VerifyReports reports whether the verified seal includes the guided report.
func VerifyReports(ctx context.Context, dir string) (bool, error) {
	var sums map[string]string
	if err := ev.Load(dir, ".complete", &sums); err != nil {
		if f, e := ev.Open(dir, ".complete", false); e == nil {
			defer f.Close()
			if st, e := f.Stat(); e == nil && st.Size() == 0 {
				var c ev.Case
				if ev.Load(dir, "raw/case.json", &c) == nil && (c.Version == "0.21.0-dev" || c.Version == "1.0.0-rc.1") {
					return false, ErrLegacy
				}
			}
		}
		return false, fmt.Errorf("missing or unreadable report checksums: %w", err)
	}
	names := make([]string, 0, len(csvNames)+2)
	for _, base := range csvNames {
		names = append(names, base+".csv")
	}
	hasSiteReport := sums["site-report.json"] != "" || sums["site-report.txt"] != ""
	if hasSiteReport {
		names = append(names, "site-report.json", "site-report.txt")
	}
	if len(sums) != len(names) {
		return false, errors.New("incomplete report checksums")
	}
	for _, name := range names {
		got, err := ev.DigestContext(ctx, dir, name)
		if err != nil {
			return false, err
		}
		if sums[name] != got {
			return false, fmt.Errorf("report checksum mismatch for %s", name)
		}
	}
	return hasSiteReport, nil
}
