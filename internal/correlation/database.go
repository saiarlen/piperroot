package correlation

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"piperroot/configs"
	d "piperroot/internal/detection"
	tl "piperroot/internal/timeline"
	"strconv"
	"strings"
	"time"
)

type dbRun struct {
	AfterGapLine                                                                                            int    `json:",omitempty"`
	ScopeID                                                                                                 string `json:",omitempty"`
	TimeBasis                                                                                               string `json:",omitempty"`
	Engine, Database, User, Address, Source, Session, FirstUTC, LastUTC                                     string
	FirstEvent, LastEvent, Events, Rejected, Reads, Writes, Exports, Begins, CommitMarkers, RollbackMarkers int64
}

// A run groups observations, not a claim of continuous connectivity. Keep
// correlation local to a source, identity, session fingerprint and time window.
func databaseRuns(ctx context.Context, tx *sql.Tx, c configs.Config, add Add) error {
	if _, err := tx.ExecContext(ctx, "CREATE TABLE db_sessions(first_event INTEGER PRIMARY KEY, body TEXT)"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "CREATE TABLE db_transactions(first_event INTEGER PRIMARY KEY,body TEXT)"); err != nil {
		return err
	}
	var span dbTransaction
	rows, err := tx.QueryContext(ctx, `SELECT e.body,e.sec,
 EXISTS(SELECT 1 FROM findings f WHERE f.event=e.id AND f.rule='DB.privilege'),
 EXISTS(SELECT 1 FROM findings f WHERE f.event=e.id AND f.rule='DB.export')
 FROM events e WHERE e.module='database' AND e.line>0 AND json_extract(e.body,'$.Fields.db_session') IS NOT NULL
 ORDER BY e.source,json_extract(e.body,'$.Fields.db_session'),e.line,e.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var r dbRun
	var last, when time.Time
	var grant int64
	window := time.Duration(c.WindowSeconds) * time.Second
	var lastSequence uint64
	flush := func() error {
		if r.Events == 0 {
			return nil
		}
		if e := span.finish(ctx, tx, "session boundary or end of evidence"); e != nil {
			return e
		}
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO db_sessions VALUES(?,?)", r.FirstEvent, string(data))
		r = dbRun{}
		grant = 0
		return err
	}
	for rows.Next() {
		var b []byte
		var sec int64
		var privilege, export bool
		if err = rows.Scan(&b, &sec, &privilege, &export); err != nil {
			return err
		}
		var v tl.Event
		if err = json.Unmarshal(b, &v); err != nil {
			return err
		}
		f := v.Fields
		// The native plugin emits local wall times. Its explicit connection and
		// record order support a local span only, never a cross-host time assertion.
		if sec <= 0 || !v.Parsed || f["time_basis"] != "" && f["audit"] != "server_audit" && f["log_format"] != "general_log" || f["parse_warning"] != "" {
			if err = flush(); err != nil {
				return err
			}
			continue
		}
		at, err := time.Parse(tl.Layout, v.Time)
		if err != nil {
			return err
		}
		sequence, _ := strconv.ParseUint(f["pg_line"], 10, 63)
		if r.Events > 0 && r.Session == f["db_session"] && r.Source == v.Source && (lastSequence != 0 || sequence != 0) && (lastSequence == 0 || sequence != lastSequence+1) {
			if err = span.finish(ctx, tx, "PostgreSQL session line discontinuity"); err != nil {
				return err
			}
			if err = flush(); err != nil {
				return err
			}
		}
		lastSequence = sequence
		if r.Events > 0 && r.Session == f["db_session"] && r.Source == v.Source && r.AfterGapLine != v.AfterGapLine {
			if err = span.finish(ctx, tx, "source continuity interrupted"); err != nil {
				return err
			}
			if err = flush(); err != nil {
				return err
			}
		}
		if r.ScopeID != v.ScopeID || r.Session != f["db_session"] || r.Source != v.Source || at.Sub(last) > window || v.Time < r.LastUTC || f["authentication"] != "" || strings.EqualFold(v.Action, "Connect") || r.User != f["user"] || r.Database != f["database"] || r.Address != f["ip"] || r.Engine != f["engine"] {
			if err = flush(); err != nil {
				return err
			}
		}
		if r.Events == 0 {
			r = dbRun{AfterGapLine: v.AfterGapLine, ScopeID: v.ScopeID, TimeBasis: f["time_basis"], Engine: f["engine"], Database: f["database"], User: f["user"], Address: f["ip"], Source: v.Source, Session: f["db_session"], FirstUTC: v.Time, FirstEvent: v.ID}
		}
		last = at
		r.LastUTC = v.Time
		r.LastEvent = v.ID
		r.Events++
		if f["failure_line"] != "" {
			// Count the rejection and any transaction ID on its diagnostic.
			grant = 0
			continue
		}
		if err = span.observe(ctx, tx, v, export); err != nil {
			return err
		}
		if f["operation"] == "BATCH" || f["operation"] == "REVOKE" || f["operation"] == "BEGIN" {
			grant = 0
		}
		if f["outcome"] == "failure" {
			r.Rejected++
			grant = 0
		} else {
			switch f["operation"] {
			case "BEGIN":
				r.Begins++
			case "COMMIT":
				r.CommitMarkers++
			case "ROLLBACK", "ROLLBACK TO":
				r.RollbackMarkers++
				grant = 0
			case "SELECT":
				r.Reads++
			case "UPDATE", "INSERT", "DELETE", "MERGE", "REPLACE":
				r.Writes++
			}
			if export {
				r.Exports++
				if grant != 0 && at.Sub(when) <= window && f["time_basis"] == "" && f["audit"] != "general_log" {
					rule := d.Signal("DB.grantExport", "Database", "HIGH", "Medium", "A grant marker precedes an export marker in the same observed database session", "Administrative maintenance, backup, connection reuse or an unrecorded rollback", "Verify grant recipient, transaction boundaries, export destination and authorization independently")
					if err = add(v.ID, rule, grant); err != nil {
						return err
					}
				}
			}
			if privilege && f["operation"] == "GRANT" {
				grant = v.ID
				when = at
			}
		}
		if strings.EqualFold(v.Action, "Quit") || strings.EqualFold(v.Action, "disconnect") || f["authentication"] == "failure" {
			if err = flush(); err != nil {
				return err
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if err = flush(); err != nil {
		return err
	}
	if err = rolePaths(ctx, tx, add); err != nil {
		return err
	}
	if c.DatabaseBurstPerMinute > 0 {
		if err = databaseBursts(ctx, tx, c.DatabaseBurstPerMinute, add); err != nil {
			return err
		}
	}
	return loginSequences(ctx, tx, c, add)
}

// Source order matters. Sorting failures by time alone could manufacture a
// sequence across a reversal, a damaged record or an intervening success.
// Keep at most FailureCount distinct failures for the current identity.
func loginSequences(ctx context.Context, tx *sql.Tx, c configs.Config, add Add) error {
	rows, err := tx.QueryContext(ctx, `SELECT module, scope, source, username, ip,
 coalesce(json_extract(body,'$.Fields.engine'),''),coalesce(json_extract(body,'$.Fields.database'),''),
 coalesce(json_extract(body,'$.Fields.ssh_origin'),''),coalesce(json_extract(body,'$.Fields.audit_server'),''),
 coalesce(json_extract(body,'$.Fields.time_basis'),''),
 coalesce(json_extract(body,'$.AfterGapLine'),0),ts,id,record_hash,
 CASE WHEN module='database' THEN json_extract(body,'$.Fields.authentication')='failure' ELSE action='ssh.failed' END
 FROM events WHERE sec>0 AND line>0 AND username<>'' AND ip<>'' AND
 ((module='database' AND json_extract(body,'$.Fields.authentication') IN ('success','failure')
 AND json_extract(body,'$.Fields.time_basis') IS NULL)
 OR (module='authentication' AND action IN ('ssh.accepted','ssh.failed')
 AND json_extract(body,'$.Fields.invalid_user') IS NULL))
 AND json_extract(body,'$.Fields.parse_warning') IS NULL
 ORDER BY 1,2,3,4,5,6,7,8,9,10,line,id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type failure struct {
		at   time.Time
		id   int64
		hash string
	}
	var recent []failure
	var prev [10]string
	var previousGap int64
	var last time.Time
	seen := make(map[string]bool)
	oldest := 0
	reset := func() {
		for _, r := range recent {
			delete(seen, r.hash)
		}
		recent = recent[:0]
		oldest = 0
	}
	window := time.Duration(c.WindowSeconds) * time.Second
	for rows.Next() {
		var k [10]string
		var id, gap int64
		var stamp, hash string
		var failed bool
		if err := rows.Scan(&k[0], &k[1], &k[2], &k[3], &k[4], &k[5], &k[6], &k[7], &k[8], &k[9], &gap, &stamp, &id, &hash, &failed); err != nil {
			return err
		}
		if strings.ContainsAny(k[6], "[…") || strings.ContainsAny(k[3], "[…") || k[3] == "-" || k[3] == "unknown" {
			continue
		}
		at, err := time.Parse(tl.Layout, stamp)
		if err != nil {
			return err
		}
		if k != prev || gap != previousGap || at.Before(last) {
			reset()
		}
		prev, previousGap, last = k, gap, at
		if failed {
			if hash == "" || seen[hash] {
				continue
			}
			f := failure{at, id, hash}
			if len(recent) < c.FailureCount {
				recent = append(recent, f)
			} else {
				delete(seen, recent[oldest].hash)
				recent[oldest] = f
				oldest = (oldest + 1) % c.FailureCount
			}
			seen[hash] = true
			continue
		}
		if len(recent) == c.FailureCount && at.Sub(recent[oldest].at) <= window {
			what := "database"
			if k[0] == "authentication" {
				what = "SSH"
			}
			reason := fmt.Sprintf("At least %d distinct rejected %s login records followed by a reported success for the same account and address within %d seconds in one source", c.FailureCount, what, c.WindowSeconds)
			if k[9] != "" {
				reason += ". Timing uses the same inferred clock basis"
			}
			rule := d.Signal("DB.loginSequence", "Database", "MEDIUM", "Medium", reason, "Mistyped credentials, pooled clients or shared gateway", "Review identity provider, client and session activity against the change calendar")
			if what == "SSH" {
				rule = d.Signal("SSH.sequence", "Correlation", "HIGH", "Medium", reason, "User retries, shared gateway or automation", "Check authentication methods, host identity, account and source records")
				rule.Status = d.Suspicious
			}
			// Avoid unbounded lists in each exported finding. Retain the endpoints
			// of the qualifying run if the configured threshold exceeds sixteen.
			refs := []int64{recent[oldest].id}
			if len(recent) > 16 {
				refs = append(refs, recent[(oldest+len(recent)-1)%len(recent)].id)
			} else {
				for i := 1; i < len(recent); i++ {
					refs = append(refs, recent[(oldest+i)%len(recent)].id)
				}
			}
			if err := add(id, rule, refs...); err != nil {
				return err
			}
		}
		reset()
	}
	return rows.Err()
}
