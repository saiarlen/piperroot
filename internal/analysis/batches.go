package analysis

import (
	"context"
	"database/sql"
	"slices"

	"piperroot/configs"
	af "piperroot/internal/antiforensics"
	"piperroot/internal/correlation"
	d "piperroot/internal/detection"
)

const reportLookback = 256

func correlateIndex(ctx context.Context, tx *sql.Tx, config configs.Config, s *Summary, add correlation.Add, after int64, rolling bool) error {
	if _, err := tx.ExecContext(ctx, `
CREATE INDEX IF NOT EXISTS coverage_path ON coverage(path);
CREATE INDEX IF NOT EXISTS entity ON links(scope,kind,value,sec,nano,event);
CREATE INDEX IF NOT EXISTS chronology ON events(ts,id);
CREATE INDEX IF NOT EXISTS logins ON events(action,ip,username,sec);
CREATE INDEX IF NOT EXISTS module_time ON events(module,sec);
CREATE INDEX IF NOT EXISTS findings_event ON findings(event);
CREATE INDEX IF NOT EXISTS findings_category ON findings(category,severity);`); err != nil {
		return err
	}
	if rolling || s.Issues > 0 || s.Unknown > 0 || s.Undated > 0 || s.Discontinuities > 0 {
		// A source may still be streaming when a batch is correlated. Its
		// coverage is unknown until the parser emits the final source metadata.
		if _, err := tx.ExecContext(ctx, `
UPDATE links SET hit=1 WHERE hit=2 AND (
source IN (SELECT path FROM coverage WHERE issue<>'' OR json_extract(body,'$.Unknown')>0 OR json_extract(body,'$.Undated')>0 OR json_extract(body,'$.Discontinuities')>0)
OR (? AND NOT EXISTS (SELECT 1 FROM coverage WHERE path=links.source AND coalesce(json_extract(body,'$.Member'),0)=0))); `, rolling); err != nil {
			return err
		}
	}
	// Findings entirely within the lookback belonged to a previous batch.
	emit := func(id int64, rule d.Rule, related ...int64) error {
		if after != 0 && id <= after && !slices.ContainsFunc(related, func(id int64) bool { return id > after }) {
			return nil
		}
		return add(id, rule, related...)
	}
	if err := correlation.Run(ctx, tx, config, emit, s.LocalLinks); err != nil {
		return err
	}
	if err := af.CheckRotations(ctx, tx, config.GapHours, emit); err != nil {
		return err
	}
	return af.CheckLogins(ctx, tx, emit)
}

func indexPages(ctx context.Context, db *sql.DB) (int64, error) {
	var pages int64
	err := db.QueryRowContext(ctx, "SELECT (SELECT page_count FROM pragma_page_count) - (SELECT freelist_count FROM pragma_freelist_count)").Scan(&pages)
	return pages, err
}

func reuseIndex(ctx context.Context, db *sql.DB, keepAfter int64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{"DELETE FROM links WHERE event<=?", "DELETE FROM rotations WHERE event<=?", "DELETE FROM events WHERE id<=?"} {
		if _, err := tx.ExecContext(ctx, query, keepAfter); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM findings; DELETE FROM coverage; DELETE FROM inventory;
DROP TABLE IF EXISTS process_edges;
DROP TABLE IF EXISTS db_sessions;
DROP TABLE IF EXISTS db_transactions;`); err != nil {
		return err
	}
	return tx.Commit()
}
