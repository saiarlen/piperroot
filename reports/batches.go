package reports

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"piperroot/discovery"
	"piperroot/internal/analysis"
	ev "piperroot/internal/evidence"
	tl "piperroot/internal/timeline"
)

type batchRow struct {
	Finding  *tl.Finding                `json:",omitempty"`
	Event    *tl.Event                  `json:",omitempty"`
	Coverage *analysis.Coverage         `json:",omitempty"`
	Database map[string]int             `json:",omitempty"`
	Requests map[string]RequestOutcomes `json:",omitempty"`
	Saved    *analysis.ReportBatch      `json:",omitempty"`
}

// BatchJournal preserves report data before the temporary index is reused.
// It is removed once the final checksummed reports have been written.
type BatchJournal struct {
	f              *os.File
	path           string
	reserve        int64
	exportOverhead int64
	seen           map[int64]bool
	saved          analysis.ReportBatch
	savedBytes     int64
}

var ErrReportSpace = errors.New("report storage limit reached")

func NewBatchJournal(dir string, reserve int64, inv *discovery.Inventory) (*BatchJournal, error) {
	path := filepath.Join(dir, "report-batches.jsonl")
	f, err := ev.New(path)
	if err != nil {
		return nil, err
	}
	return &BatchJournal{
		f: f, path: path, reserve: reserve, seen: make(map[int64]bool),
		exportOverhead: 2<<20 + int64(len(inv.Sites)+len(inv.Services))*4096,
	}, nil
}

func (j *BatchJournal) Close() error {
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

func (j *BatchJournal) Save(ctx context.Context, db *sql.DB, batch analysis.ReportBatch) (err error) {
	before, err := j.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_, seekErr := j.f.Seek(before, io.SeekStart)
			err = errors.Join(err, j.f.Truncate(before), seekErr, j.f.Sync())
		}
	}()
	seen := maps.Clone(j.seen)
	buffer := bufio.NewWriter(j.f)
	dir := filepath.Dir(j.path)
	size := before
	write := func(row batchRow) error {
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		size += int64(len(data))
		// Findings can appear in several CSVs. Leave space to expand the
		// compact journal into those reports while the journal still exists.
		needed := j.reserve + j.exportOverhead + 8*size + int64(buffer.Buffered()+len(data))
		if err := ev.Space(dir, needed); err != nil {
			if errors.Is(err, ev.ErrSpaceReserve) {
				return ErrReportSpace
			}
			return err
		}
		_, err = buffer.Write(data)
		return err
	}
	rows := indexedRows(db, true)
	if err := rows.findings(ctx, func(f tl.Finding) error {
		f.Event = reportEvent(f.Event)
		return write(batchRow{Finding: &f})
	}); err != nil {
		return err
	}
	if err := rows.timeline(ctx, func(f tl.Finding) error {
		e := f.Event
		if seen[e.ID] {
			return nil
		}
		if e.ID > batch.KeepAfter {
			seen[e.ID] = true
		}
		e = reportEvent(e)
		return write(batchRow{Event: &e})
	}); err != nil {
		return err
	}
	for id := range seen {
		if id <= batch.KeepAfter {
			delete(seen, id)
		}
	}
	if err := rows.coverage(ctx, false, func(c analysis.Coverage) error {
		return write(batchRow{Coverage: &c})
	}); err != nil {
		return err
	}
	dbCounts, err := databaseCounts(ctx, db, batch.AfterEvent)
	if err != nil {
		return err
	}
	if len(dbCounts) != 0 {
		if err := write(batchRow{Database: dbCounts}); err != nil {
			return err
		}
	}
	requests, err := requestCounts(ctx, db, batch.AfterEvent)
	if err != nil {
		return err
	}
	if len(requests) != 0 {
		if err := write(batchRow{Requests: requests}); err != nil {
			return err
		}
	}
	if err := write(batchRow{Saved: &batch}); err != nil {
		return err
	}
	if err := buffer.Flush(); err != nil {
		return err
	}
	if err := j.f.Sync(); err != nil {
		return err
	}
	j.seen, j.saved, j.savedBytes = seen, batch, size
	return nil
}

var exportedEventFields = strings.Fields("site ip user engine database outcome operation object rows pid ppid exe local destination time_basis endpoint status error_code setting configured_value event_count binlog_position binlog_server_id change_format lsn transaction change_first_line transaction_rows update_delete_rows before_fields after_fields wal_frames database_pages statement_count")

func reportEvent(e tl.Event) tl.Event {
	fields := make(map[string]string)
	for _, name := range exportedEventFields {
		if value, ok := e.Fields[name]; ok {
			fields[name] = value
		}
	}
	e.Fields, e.ScopeID = fields, ""
	return e
}

func (j *BatchJournal) PartialSummary(s analysis.Summary) analysis.Summary {
	last := j.saved
	s.Records, s.Files, s.Findings = last.Records, last.Files, last.Findings
	s.Unknown, s.Undated, s.Levels = last.Unknown, last.Undated, last.Levels
	s.SourceFiles = last.SourceFiles
	s.Case.Partial, s.ReportLimited = true, true
	s.Warnings = append(s.Warnings, "Report storage limit reached. Findings and coverage from the saved batches are included. The rest of the scan is incomplete.")
	return s
}

func (j *BatchJournal) read(ctx context.Context, emit func(batchRow) error) error {
	f, err := ev.Open(filepath.Dir(j.path), filepath.Base(j.path), false)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < j.savedBytes {
		return errors.New("saved report batches are incomplete")
	}
	dec := json.NewDecoder(ev.Reader{Ctx: ctx, R: io.LimitReader(f, j.savedBytes)})
	for {
		var row batchRow
		if err := dec.Decode(&row); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := emit(row); err != nil {
			return err
		}
	}
}

func (j *BatchJournal) rows() reportRows {
	return reportRows{
		findings: func(ctx context.Context, emit func(tl.Finding) error) error {
			for priority := 0; priority <= len(levels); priority++ {
				if err := j.read(ctx, func(row batchRow) error {
					if row.Finding == nil {
						return nil
					}
					rank := slices.Index(levels, row.Finding.Rule.Severity)
					if rank < 0 {
						rank = len(levels)
					}
					if rank == priority {
						return emit(*row.Finding)
					}
					return nil
				}); err != nil {
					return err
				}
			}
			return nil
		},
		timeline: func(ctx context.Context, emit func(tl.Finding) error) error {
			return j.read(ctx, func(row batchRow) error {
				if row.Event != nil {
					return emit(tl.Finding{Event: *row.Event})
				}
				return nil
			})
		},
		coverage: func(ctx context.Context, gaps bool, emit func(analysis.Coverage) error) error {
			return j.read(ctx, func(row batchRow) error {
				c := row.Coverage
				if c != nil && (!gaps || c.Issue != "" || c.Unknown > 0 || c.Undated > 0 || c.Inferred > 0) {
					return emit(*c)
				}
				return nil
			})
		},
		siteTotals: func(ctx context.Context) (siteTotals, error) {
			totals := siteTotals{
				databases: make(map[string]int),
				requests:  make(map[string]RequestOutcomes),
			}
			err := j.read(ctx, func(row batchRow) error {
				for site, count := range row.Database {
					totals.databases[site] += count
				}
				for site, batch := range row.Requests {
					total := totals.requests[site]
					total.merge(batch)
					totals.requests[site] = total
				}
				return nil
			})
			return totals, err
		},
	}
}

func (j *BatchJournal) Finish(ctx context.Context, s analysis.Summary, inv *discovery.Inventory) (SiteReport, error) {
	if err := j.Close(); err != nil {
		return SiteReport{}, err
	}
	rows := j.rows()
	dir := filepath.Dir(j.path)
	report, err := buildSiteReport(ctx, rows, s, inv, dir)
	if err != nil {
		return report, err
	}
	if err := export(ctx, dir, rows, s, inv, &report); err != nil {
		return report, err
	}
	return report, os.Remove(j.path)
}
