package correlation

import (
	"context"
	"database/sql"
	d "piperroot/internal/detection"
)

// Do not infer ownership from a reused PID. A proc socket link must be
// observed in the same snapshot with a matching nonempty start time.
func processRelations(ctx context.Context, tx *sql.Tx, add Add) error {
	if _, err := tx.ExecContext(ctx, `
 CREATE INDEX IF NOT EXISTS proc_id ON events(source,ts,pid) WHERE module='process' AND pid<>'';
 CREATE TABLE process_edges(parent INTEGER,child INTEGER,kind TEXT,PRIMARY KEY(parent,child,kind)) WITHOUT ROWID;
 INSERT OR IGNORE INTO process_edges
 SELECT p.id,c.id,'parent' FROM events c JOIN events p
 ON p.module='process' AND p.pid<>'' AND p.source=c.source AND p.ts=c.ts AND p.pid=c.ppid
 WHERE c.module='process' AND c.source='@live/proc.jsonl' AND c.pid<>'' AND c.pid<>c.ppid AND c.ts<>''
 AND json_extract(p.body,'$.Fields.start_ticks') GLOB '[0-9]*' AND json_extract(p.body,'$.Fields.start_ticks') NOT GLOB '*[^0-9]*'
 AND json_extract(c.body,'$.Fields.start_ticks') GLOB '[0-9]*' AND json_extract(c.body,'$.Fields.start_ticks') NOT GLOB '*[^0-9]*'
 AND CAST(json_extract(p.body,'$.Fields.start_ticks') AS INTEGER)<=CAST(json_extract(c.body,'$.Fields.start_ticks') AS INTEGER);
 INSERT OR IGNORE INTO process_edges
 SELECT p.id,c.id,'socket' FROM events c JOIN events p
 ON p.module='process' AND p.pid<>'' AND p.source=c.source AND p.ts=c.ts AND p.pid=c.pid
 WHERE c.module='network' AND c.source='@live/proc.jsonl' AND c.pid<>'' AND c.ts<>''
 AND json_extract(c.body,'$.Fields.inode') IS NOT NULL
 AND json_extract(p.body,'$.Fields.start_ticks') GLOB '[0-9]*' AND json_extract(p.body,'$.Fields.start_ticks') NOT GLOB '*[^0-9]*'
 AND json_extract(p.body,'$.Fields.start_ticks')=json_extract(c.body,'$.Fields.start_ticks');
 `); err != nil {
		return err
	}
	// A missing parent is only meaningful in a process snapshot. Require
	// another indicator and never label PID 1 adoption as compromise.
	absent, err := tx.QueryContext(ctx, `SELECT c.id FROM events c
 WHERE c.source='@live/proc.jsonl' AND c.module='process' AND c.ts<>'' AND c.pid<>'' AND c.pid<>c.ppid
 AND c.ppid<>'' AND c.ppid NOT GLOB '*[^0-9]*' AND CAST(c.ppid AS INTEGER)>1
 AND json_extract(c.body,'$.Fields.start_ticks') IS NOT NULL
 AND EXISTS(SELECT 1 FROM findings f WHERE f.event=c.id AND f.severity IN ('MEDIUM','HIGH','CRITICAL') AND f.category<>'Correlation')
 AND NOT EXISTS(SELECT 1 FROM events p WHERE p.module='process' AND p.pid<>'' AND p.pid=c.ppid AND p.ts=c.ts AND p.source=c.source)`)
	if err != nil {
		return err
	}
	for absent.Next() {
		var id int64
		if err = absent.Scan(&id); err != nil {
			absent.Close()
			return err
		}
		rule := d.Signal("PROC.missingParent", "Process", "LOW", "Low", "Flagged process references a parent absent from the same snapshot", "Parent exited, permission restriction, incomplete inventory or namespace boundary", "Review snapshot limits and corroborate parent identity using separate execution records")
		if err = add(id, rule); err != nil {
			absent.Close()
			return err
		}
	}
	if err = absent.Err(); err != nil {
		absent.Close()
		return err
	}
	absent.Close()
	rs, err := tx.QueryContext(ctx, `SELECT r.parent,r.child,r.kind
 FROM process_edges r
 WHERE EXISTS(SELECT 1 FROM findings WHERE event=r.parent AND severity IN ('CRITICAL','HIGH','MEDIUM')) OR
 EXISTS(SELECT 1 FROM findings WHERE event=r.child AND severity IN ('CRITICAL','HIGH','MEDIUM'))
 ORDER BY r.child`)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var parent, child int64
		var kind string

		if e := rs.Scan(&parent, &child, &kind); e != nil {
			return e
		}
		why := "Parent PID and start ticks link a flagged process to a child in the same snapshot"
		if kind == "socket" {
			why = "A socket inode was observed for this process identity in the same snapshot. Connection direction is unresolved"
		}
		r := d.Signal("PROC."+kind, "Process", "LOW", "Medium", why, "A legitimate process tree or connection, or a race during observation", "Compare process start, ancestry, socket state and independent execution logs")
		if e := add(child, r, parent); e != nil {
			return e
		}
	}
	return rs.Err()
}
