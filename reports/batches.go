package reports

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"piperroot/discovery"
	"piperroot/internal/analysis"
	ev "piperroot/internal/evidence"
	tl "piperroot/internal/timeline"
)

type batchRow struct {
	Finding  *tl.Finding           `json:",omitempty"`
	Event    *tl.Event             `json:",omitempty"`
	Coverage *analysis.Coverage    `json:",omitempty"`
	Database map[string]int        `json:",omitempty"`
	Saved    *analysis.ReportBatch `json:",omitempty"`
}

// BatchJournal preserves report data before the temporary index is reused.
// It is removed once the final checksummed reports have been written.
type BatchJournal struct {
	f       *os.File
	path    string
	reserve int64
	seen    map[int64]bool
}

func NewBatchJournal(dir string, reserve int64) (*BatchJournal, error) {
	path := filepath.Join(dir, "report-batches.jsonl")
	f, err := ev.New(path)
	if err != nil {
		return nil, err
	}
	return &BatchJournal{f: f, path: path, reserve: reserve, seen: make(map[int64]bool)}, nil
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
			err = errors.Join(err, j.f.Truncate(before))
		}
	}()
	buffer := bufio.NewWriter(j.f)
	enc := json.NewEncoder(buffer)
	n := 0
	write := func(row batchRow) error {
		if n%128 == 0 {
			if err := ev.Space(filepath.Dir(j.path), j.reserve); err != nil {
				return err
			}
		}
		n++
		return enc.Encode(row)
	}
	rows := indexedRows(db, true)
	if err := rows.findings(ctx, func(f tl.Finding) error {
		return write(batchRow{Finding: &f})
	}); err != nil {
		return err
	}
	if err := rows.timeline(ctx, func(f tl.Finding) error {
		e := f.Event
		if j.seen[e.ID] {
			return nil
		}
		if e.ID > batch.KeepAfter {
			j.seen[e.ID] = true
		}
		return write(batchRow{Event: &e})
	}); err != nil {
		return err
	}
	for id := range j.seen {
		if id <= batch.KeepAfter {
			delete(j.seen, id)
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
	if err := write(batchRow{Saved: &batch}); err != nil {
		return err
	}
	if err := buffer.Flush(); err != nil {
		return err
	}
	return j.f.Sync()
}

func (j *BatchJournal) read(ctx context.Context, emit func(batchRow) error) error {
	f, err := ev.Open(filepath.Dir(j.path), filepath.Base(j.path), false)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(ev.Reader{Ctx: ctx, R: f})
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
		databases: func(ctx context.Context) (map[string]int, error) {
			counts := make(map[string]int)
			err := j.read(ctx, func(row batchRow) error {
				for site, count := range row.Database {
					counts[site] += count
				}
				return nil
			})
			return counts, err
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
