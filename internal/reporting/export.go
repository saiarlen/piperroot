package reporting

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	tl "piperroot/internal/timeline"
	"strings"
)

type bundle struct {
	dir     string
	files   []*os.File
	buffers []*bufio.Writer
	tables  map[string]*csv.Writer
	err     error
}

func (b *bundle) open(name string) io.Writer {
	if b.err != nil {
		return io.Discard
	}
	f, e := ev.New(filepath.Join(b.dir, name))
	if e != nil {
		b.err = e
		return io.Discard
	}
	w := bufio.NewWriterSize(f, 32768)
	b.files = append(b.files, f)
	b.buffers = append(b.buffers, w)
	return w
}
func (b *bundle) close() error {
	for _, w := range b.tables {
		w.Flush()
		b.err = errors.Join(b.err, w.Error())
	}
	for i, w := range b.buffers {
		b.err = errors.Join(b.err, w.Flush(), b.files[i].Sync(), b.files[i].Close())
	}
	return b.err
}
func Cell(s string) string {
	return d.CSVCell(s)
}
func (b *bundle) row(name string, row []string) {
	if b.err != nil {
		return
	}
	w, ok := b.tables[name]
	if !ok {
		w = csv.NewWriter(b.open(name + ".csv"))
		b.tables[name] = w
	}
	cells := make([]string, len(row))
	for i, v := range row {
		cells[i] = Cell(v)
	}
	if e := w.Write(cells); e != nil {
		b.err = e
	}
}
func md(s string) string {
	return strings.NewReplacer("\\", "\\\\", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]", "*", "\\*", "`", "'", "_", "\\_").Replace(d.Clean(s))
}
func Summary(s analysis.Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "PiperRoot   %s   /   %s\n\n%d inventory entries   %d records   %d findings\n", d.Safe(s.Case.ID), d.Safe(s.Case.Host), s.Files, s.Records, s.Findings)
	for _, v := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"} {
		fmt.Fprintf(&b, "%s %d   ", v, s.Levels[v])
	}
	fmt.Fprintf(&b, "\n\nSources with issues %d   %d unparsed records   %d undated records\n", s.Issues, s.Unknown, s.Undated)
	if s.Case.Partial {
		b.WriteString("Partial acquisition. Review the manifest before drawing conclusions.\n")
	}
	if s.ArchiveMembers > 0 {
		fmt.Fprintf(&b, "%d archive members examined or accounted for\n", s.ArchiveMembers)
	}
	if s.Findings == 0 && s.Records == 0 {
		b.WriteString("Insufficient evidence. No content records available.\n")
	} else if s.Findings == 0 {
		b.WriteString("No indicators observed within analyzed evidence. Coverage is limited.\n")
	}
	b.WriteString("\nEvidence by module\n")
	for _, m := range s.Review {
		fmt.Fprintf(&b, "%-16s %-24s %d entries   %d unparsed   %d issues\n", d.Clean(m.Module), d.Clean(m.Status), m.Records, m.Unparsed, m.Issues)
	}
	b.WriteString("\nCoverage and limitations\n")
	for _, w := range append(append([]string{}, s.Case.Warnings...), s.Warnings...) {
		fmt.Fprintf(&b, "- %s\n", d.Safe(w))
	}
	return b.String()
}
func Export(ctx context.Context, db *sql.DB, s analysis.Summary, out string, caseRun ...string) (err error) {
	if out == "" {
		return errors.New("report requires a new --output directory")
	}
	if e := ev.Space(filepath.Dir(out), s.Settings.Reserve); e != nil {
		return e
	}
	if e := os.Mkdir(out, 0700); e != nil {
		return e
	}
	b := bundle{dir: out, tables: map[string]*csv.Writer{}}
	defer func() {
		err = errors.Join(err, b.close())
		if err == nil {
			err = b.seal(ctx, Seal{CaseSHA256: s.Digest, IndexSHA256: s.IndexSHA256, Findings: s.Findings, Records: s.Records})
		}
	}()
	if len(caseRun) == 2 {
		notes := json.NewEncoder(b.open("analyst-notes.jsonl"))
		if e := analysis.Notes(caseRun[0], caseRun[1], func(n analysis.Note) error { return notes.Encode(n) }); e != nil {
			return e
		}
	}
	plain := Summary(s)
	fmt.Fprint(b.open("investigation-summary.txt"), plain)
	executive := b.open("executive-summary.md")
	full := b.open("full-investigation.md")
	critical := b.open("critical-findings.md")
	actions := b.open("recommended-actions.md")
	for _, w := range []io.Writer{executive, full} {
		fmt.Fprintln(w, "# Investigation summary")
		for _, line := range strings.Split(plain, "\n") {
			fmt.Fprintln(w, md(line)+"  ")
		}
	}
	fmt.Fprintln(executive, "\n## Priority observations (up to 20)")
	fmt.Fprintln(critical, "# Critical findings")
	fmt.Fprintln(actions, "# Next investigation steps\n\nValidate case hashes independently. Check coverage gaps and clocks before attributing activity. Preserve remote audit records and independently trusted deployment artifacts.")
	if s.Levels["CRITICAL"] == 0 {
		fmt.Fprintln(critical, "\nNo critical findings in analyzed evidence. See coverage limitations.")
	}
	integrity := map[string]any{"VerifiedAtAnalysis": true, "CaseSHA256": s.Digest, "ManifestSHA256": s.Case.ManifestSHA256, "IndexSHA256": s.IndexSHA256, "Partial": s.Case.Partial, "Entries": s.Case.Entries, "Objects": s.Case.Files, "Bytes": s.Case.Bytes, "CollectionID": s.Case.CollectionID}
	if err = json.NewEncoder(b.open("evidence-integrity.json")).Encode(integrity); err != nil {
		return err
	}
	cov := b.open("evidence-coverage.json")
	log := b.open("investigation-errors.log")
	fmt.Fprint(cov, "{\"summary\":")
	if err = json.NewEncoder(cov).Encode(PublicSummary(s)); err != nil {
		return err
	}
	fmt.Fprint(cov, ",\"sources\":[")
	rows, e := db.QueryContext(ctx, "SELECT body FROM coverage ORDER BY path")
	if e != nil {
		return e
	}
	sep := ""
	for rows.Next() {
		var data []byte
		var v analysis.Coverage
		if e = rows.Scan(&data); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(data, &v); e != nil {
			rows.Close()
			return e
		}
		v.Path = d.Safe(v.Path)
		v.Archive = d.Safe(v.Archive)
		v.Issue = d.Safe(v.Issue)
		if v.Issue != "" {
			fmt.Fprintln(log, v.Path, v.Issue)
		}
		fmt.Fprint(cov, sep)
		if e = json.NewEncoder(cov).Encode(v); e != nil {
			rows.Close()
			return e
		}
		sep = ","
	}
	if e = rows.Err(); e != nil {
		return e
	}
	rows.Close()
	fmt.Fprintln(cov, "]}")
	for _, n := range strings.Fields("findings suspicious-addresses modified-files suspicious-processes backdoor-indicators persistence-indicators potential-data-exfiltration") {
		b.row(n, []string{"finding", "severity", "confidence", "category", "status", "rule", "event", "UTC", "source", "record", "address", "user", "observation", "related", "next"})
	}
	fj := b.open("findings.json")
	fmt.Fprint(fj, "[")
	sep = ""
	seen := map[string]bool{}
	priority := 0
	err = analysis.Query(ctx, db, analysis.Filter{}, false, func(x tl.Finding) error {
		r, v := x.Rule, x.Event
		fmt.Fprint(fj, sep)
		if e := json.NewEncoder(fj).Encode(x); e != nil {
			return e
		}
		sep = ","
		row := []string{fmt.Sprint(x.ID), r.Severity, r.Confidence, r.Category, r.Status, r.ID, fmt.Sprint(v.ID), v.Time, v.Source, fmt.Sprint(v.Line), v.Fields["ip"], v.Fields["user"], r.Description, fmt.Sprint(x.Related), r.Next}
		b.row("findings", row)
		if v.Fields["ip"] != "" && r.Severity != "INFORMATIONAL" {
			b.row("suspicious-addresses", row)
		}
		switch r.Category {
		case "Baseline":
			b.row("modified-files", row)
		case "Process":
			b.row("suspicious-processes", row)
		case "Backdoor", "Rootkit", "Malware":
			b.row("backdoor-indicators", row)
		case "Persistence":
			b.row("persistence-indicators", row)
		}
		if strings.Contains(r.ID, "export") || strings.Contains(r.ID, "volume") || r.ID == "NET.transfer" {
			b.row("potential-data-exfiltration", row)
		}
		title := fmt.Sprintf("F%d  %s  %s", x.ID, r.Severity, md(r.Description))
		if (r.Severity == "CRITICAL" || r.Severity == "HIGH") && priority < 20 {
			fmt.Fprintln(executive, "- "+title)
			priority++
		}
		if !seen[r.ID] {
			fmt.Fprintf(actions, "\n- **%s**  %s\n", md(r.ID), md(r.Next))
			seen[r.ID] = true
		}
		details := fmt.Sprintf("\n## %s\n\n%s · %s confidence · %s v%d · %s\n\nEvent %d · %s · %s · %s record %d\n\n%s\n\nSHA-256 %s  \nRelated events %v  \nAlternative explanation — %s  \nNext — %s  \n%s\n", title, md(r.Status), r.Confidence, r.ID, r.Version, md(r.Category), v.ID, v.Time, v.Module, md(v.Source), v.Line, md(fmt.Sprint(v.Fields)), v.SHA256, x.Related, md(r.FalsePositive), md(r.Next), x.Limitations)
		fmt.Fprint(full, details)
		if r.Severity == "CRITICAL" {
			fmt.Fprint(critical, details)
		}
		if x.ID%500 == 0 {
			if e := ev.Space(out, s.Settings.Reserve); e != nil {
				return e
			}
		}
		return b.err
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(fj, "]")
	if priority == 0 {
		fmt.Fprintln(executive, "\nNo high or critical observations in analyzed evidence.")
	}
	for _, n := range []string{"attack-timeline", "ssh-activity", "database-activity"} {
		b.row(n, []string{"event", "UTC", "module", "action", "source", "record", "address", "user", "fields"})
	}
	for _, kind := range []string{"sessions", "transactions"} {
		if err = writeDBGroups(ctx, db, &b, s.Settings.Reserve, kind); err != nil {
			return err
		}
	}
	var changes *json.Encoder
	events := json.NewEncoder(b.open("events.jsonl"))
	return analysis.Query(ctx, db, analysis.Filter{}, true, func(x tl.Finding) error {
		v := x.Event
		raw, _ := json.Marshal(v.Fields)
		row := []string{fmt.Sprint(v.ID), v.Time, v.Module, v.Action, v.Source, fmt.Sprint(v.Line), v.Fields["ip"], v.Fields["user"], string(raw)}
		b.row("attack-timeline", row)
		if v.Module == "authentication" {
			b.row("ssh-activity", row)
		}
		if v.Module == "database" {
			b.row("database-activity", row)
			if v.Action == "database.change" && v.Fields["change_format"] != "" && v.Parsed {
				if changes == nil {
					changes = json.NewEncoder(b.open("database-changes.jsonl"))
				}
				if err := changes.Encode(v); err != nil {
					return err
				}
			}
		}
		if v.ID%1000 == 0 {
			if e := ev.Space(out, s.Settings.Reserve); e != nil {
				return e
			}
		}
		if b.err != nil {
			return b.err
		}
		return events.Encode(v)
	})
}

// Older sealed runs predate the session table. Preserve their export behavior.
func writeDBGroups(ctx context.Context, db *sql.DB, b *bundle, reserve int64, kind string) error {
	table := "db_sessions"
	if kind == "transactions" {
		table = "db_transactions"
	}
	var present int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&present); err != nil || present == 0 {
		return err
	}
	rows, err := db.QueryContext(ctx, "SELECT body FROM "+table+" ORDER BY first_event")
	if err != nil {
		return err
	}
	defer rows.Close()
	encoder := json.NewEncoder(b.open("database-" + kind + ".jsonl"))
	var n int
	for rows.Next() {
		var body []byte
		if err = rows.Scan(&body); err != nil {
			return err
		}
		if n%256 == 0 {
			if err = ev.Space(b.dir, reserve); err != nil {
				return err
			}
		}
		if err = encoder.Encode(json.RawMessage(body)); err != nil {
			return err
		}
		n++
	}
	return rows.Err()
}
