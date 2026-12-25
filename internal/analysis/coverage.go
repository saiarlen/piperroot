package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	d "piperroot/internal/detection"
	"strings"
)

// Sources reports individual storage and parser gaps, including dropped
// records, partial dates and unsupported members. Queries are disk paged.
func Sources(ctx context.Context, db *sql.DB, f Filter, gaps bool, emit func(Coverage) error) error {
	q := "SELECT body FROM coverage WHERE 1=1"
	var args []any
	if gaps {
		q += " AND (issue<>'' OR json_extract(body,'$.Unknown')>0 OR json_extract(body,'$.Undated')>0 OR json_extract(body,'$.Inferred')>0)"
	}
	if f.Module != "" {
		q += " AND module=?"
		args = append(args, f.Module)
	}
	if f.File != "" {
		q += " AND instr(path,?)>0"
		args = append(args, strings.TrimPrefix(f.File, "/"))
	}
	q += " ORDER BY path"
	if f.Limit > 0 {
		q += " LIMIT ? OFFSET ?"
		args = append(args, f.Limit, f.Offset)
	}
	rs, e := db.QueryContext(ctx, q, args...)
	if e != nil {
		return e
	}
	defer rs.Close()
	for rs.Next() {
		var raw []byte
		var c Coverage
		if e = rs.Scan(&raw); e != nil {
			return e
		}
		if e = json.Unmarshal(raw, &c); e != nil {
			return e
		}
		c.Path = d.Safe(c.Path)
		c.Archive = d.Safe(c.Archive)
		c.Issue = d.Safe(c.Issue)
		c.Engine = d.Safe(c.Engine)
		c.Module = d.Clean(c.Module)
		c.First = d.Clean(c.First)
		c.Last = d.Clean(c.Last)
		if e = emit(c); e != nil {
			return e
		}
	}
	return rs.Err()
}
