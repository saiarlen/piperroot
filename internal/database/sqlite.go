package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	_ "modernc.org/sqlite"
	"net/url"
	"path/filepath"
	"time"
)

// Schema reads an acquired, immutable, standalone SQLite object only. Never run the DDL.
func Schema(ctx context.Context, file string, push func(int, string) bool) error {
	abs, e := filepath.Abs(file)
	if e != nil {
		return e
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1&_pragma=query_only(1)&_pragma=trusted_schema(0)"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return e
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, e := db.QueryContext(ctx, `SELECT type,substr(name,1,128),substr(sql,1,8192),length(sql) FROM sqlite_schema WHERE type IN ('table','view','trigger','index') ORDER BY rowid LIMIT 4097`)
	if e != nil {
		return e
	}
	defer rows.Close()
	i := 0
	clipped := false
	for rows.Next() {
		i++
		if i > 4096 {
			return errors.New("SQLite schema entry limit")
		}
		var kind, name string
		var ddl sql.NullString
		var length sql.NullInt64
		if e = rows.Scan(&kind, &name, &ddl, &length); e != nil {
			return e
		}
		if length.Int64 > 8192 {
			clipped = true
		}
		b, _ := json.Marshal(map[string]string{"action": "schema." + kind, "statement": ddl.String, "database": "SQLite", "object": name})
		if !push(i, string(b)) {
			return ctx.Err()
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if clipped {
		return errors.New("SQLite DDL truncated")
	}
	return nil
}
