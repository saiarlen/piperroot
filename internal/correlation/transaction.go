package correlation

import (
	"context"
	"database/sql"
	"encoding/json"
	tl "piperroot/internal/timeline"
	"strings"
)

// Transaction is a span of log observations. Neither a statement marker
// nor an outcome flag proves durability, row visibility or transfer.
type dbTransaction struct {
	ScopeID                                                                       string `json:",omitempty"`
	AfterGapLine                                                                  int    `json:",omitempty"`
	TimeBasis                                                                     string `json:",omitempty"`
	Engine, Database, Source, User, Session, Transaction                          string
	FirstEvent, LastEvent                                                         int64
	FirstUTC, LastUTC, Boundary                                                   string
	BeginObserved                                                                 bool
	Events, Reads, Writes, Exports, Rejected, UnknownOutcomes, SavepointRollbacks int64
}

func (r *dbTransaction) finish(ctx context.Context, tx *sql.Tx, reason string) error {
	if r.Events == 0 {
		return nil
	}
	r.Boundary = reason
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO db_transactions VALUES(?,?)", r.FirstEvent, string(b))
	*r = dbTransaction{}
	return e
}

func (r *dbTransaction) observe(ctx context.Context, tx *sql.Tx, v tl.Event, export bool) error {
	f := v.Fields
	id := f["transaction"]
	if id == "0" || id == "-" || strings.EqualFold(id, "unknown") || len(id) > 128 || strings.ContainsAny(id, "[…") {
		id = ""
	}
	if id != "" {
		id = tl.Session("transaction:" + id)
	}
	op := f["operation"]
	failed := f["outcome"] == "failure"
	if op == "BATCH" {
		return r.finish(ctx, tx, "ambiguous batch")
	}
	if op == "BEGIN" && !failed {
		if e := r.finish(ctx, tx, "new begin"); e != nil {
			return e
		}
	} else if id != "" && r.Transaction != "" && r.Transaction != id {
		if e := r.finish(ctx, tx, "transaction identifier changed"); e != nil {
			return e
		}
	}
	if r.Events == 0 {
		if id == "" && op != "BEGIN" && op != "COMMIT" && op != "ROLLBACK" {
			return nil
		}
		*r = dbTransaction{ScopeID: v.ScopeID, AfterGapLine: v.AfterGapLine, TimeBasis: f["time_basis"], Engine: f["engine"], Database: f["database"], User: f["user"], Source: v.Source, Session: f["db_session"], FirstEvent: v.ID, FirstUTC: v.Time}
	}
	if id != "" {
		r.Transaction = id
	}
	r.Events++
	r.LastEvent = v.ID
	r.LastUTC = v.Time
	if failed {
		r.Rejected++
		return nil
	}
	if f["outcome"] != "success" {
		r.UnknownOutcomes++
	}
	if export {
		r.Exports++
	}
	switch op {
	case "BEGIN":
		r.BeginObserved = true
	case "COMMIT":
		return r.finish(ctx, tx, "commit marker")
	case "ROLLBACK":
		return r.finish(ctx, tx, "rollback marker")
	case "ROLLBACK TO":
		r.SavepointRollbacks++
	case "SELECT":
		r.Reads++
	case "UPDATE", "DELETE", "INSERT", "MERGE", "REPLACE":
		r.Writes++
	}
	return nil
}
