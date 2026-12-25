package timeline

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	d "piperroot/internal/detection"
)

// Used only while reading a single source. A public query pattern erases
// literals, so it cannot establish that a diagnostic refers to the same SQL.
type pgStatementRecord struct {
	submission bool
	diagnostic bool
	tag        string
	identity   [32]byte
	pid        uint64
	sequence   uint64
	tx         uint64
}

var pgSession = regexp.MustCompile("^[0-9a-f]{1,16}[.][0-9a-f]{1,8}$")
var pgError = regexp.MustCompile("^[0-9A-Z]{5}$")

func (e *Event) pgRecord(m map[string]string, raw string) {
	if !pgSession.MatchString(m["session_id"]) || e.Fields["db_session"] == "" {
		return
	}
	line, started, virtual, remote, xid := m["line_num"], m["session_start"], m["vxid"], m["remote_host"], m["txid"]
	if line == "" {
		line, started, virtual, remote, xid = m["session_line_num"], m["session_start_time"], m["virtual_transaction_id"], m["connection_from"], m["transaction_id"]
	}
	seq, err := strconv.ParseUint(line, 10, 63)
	if err != nil || seq == 0 || started == "" {
		return
	}
	e.Fields["pg_line"] = strconv.FormatUint(seq, 10)
	phase := m["pg_phase"]
	setup := phase == "parse" || phase == "bind" || phase == "duration"
	if e.Time == "" || m["time_basis"] != "" || !setup && (m["statement_count"] != "1" || m["operation"] == "") || m["authentication"] != "" ||
		!usableID(m["user"]) || !usableID(m["database"]) || !usableID(remote) || !usableID(virtual) || m["backend_type"] != "client backend" {
		return
	}
	tx, err := strconv.ParseUint(xid, 10, 32)
	if err != nil {
		return
	}
	pid, err := strconv.ParseUint(m["pid"], 10, 32)
	if err != nil || pid == 0 || !strings.HasSuffix(m["session_id"], "."+strconv.FormatUint(pid, 16)) {
		return
	}
	tag := m["ps"]
	if m["line_num"] == "" {
		tag = m["command_tag"]
	}
	if phase == "execute" {
		switch tag {
		case "UPDATE", "INSERT", "DELETE", "SELECT", "MERGE":
			if tag != m["operation"] {
				return
			}
		default:
			return
		}
	}
	submission := !setup && m["error_severity"] == "LOG" && (m["outcome"] == "" || m["outcome"] == "unknown") && (m["sqlstate"] == "" || m["sqlstate"] == "00000") &&
		(phase == "execute" || m["message"] == "statement: "+m["statement"])
	diagnostic := !setup && m["error_severity"] == "ERROR" && m["outcome"] == "failure" && pgError.MatchString(m["sqlstate"]) && m["sqlstate"][:2] > "02"
	if !submission && !diagnostic && !setup {
		return
	}
	// Require native flat records. Never use metadata inherited from a
	// nested JSON object or SQL supplied by an unrelated alias.
	var row map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &row) != nil {
		return
	}
	for _, v := range row {
		if v[0] == '{' || v[0] == '[' {
			return
		}
	}
	field := "statement"
	if m["line_num"] == "" {
		field = "query"
	}
	if setup || phase == "execute" || diagnostic && tag != "" {
		// Require the native command and message columns, never a projected
		// alias. Mixing CSV and JSON identity columns is not a native record.
		tagKey := "ps"
		if field == "query" {
			tagKey = "command_tag"
		}
		var actual, message string
		if json.Unmarshal(row[tagKey], &actual) != nil || tag != actual || json.Unmarshal(row["message"], &message) != nil || message == "" || !setup && m["message"] != message ||
			m["line_num"] != "" && m["session_line_num"] != "" {
			return
		}
	}
	if setup {
		// A positively identified setup event can interleave between other
		// clients, but consumes an outstanding candidate on its own backend.
		if tag == "" || m["error_severity"] != "LOG" && m["error_severity"] != "ERROR" {
			return
		}
		e.pg = &pgStatementRecord{pid: pid, sequence: seq}
		return
	}
	var query string
	if val, ok := row[field]; ok && json.Unmarshal(val, &query) != nil {
		return
	}
	if submission && query != "" || diagnostic && query != m["statement"] {
		return
	}
	parts := []string{field, m["session_id"], started, virtual, m["user"], m["database"], m["pid"], remote, m["remote_port"], m["app"], m["statement"]}
	for _, s := range parts {
		if strings.IndexByte(s, 0) >= 0 {
			return
		}
	}
	e.pg = &pgStatementRecord{submission: submission, diagnostic: diagnostic, tag: tag, identity: sha256.Sum256([]byte(strings.Join(parts, "\x00"))), pid: pid, sequence: seq, tx: tx}
}

// PGWindow keeps source order while other client backends write records
// between a submission and its diagnostic. Never cross an unidentified row.
// Bound both record count and total input size retained for lookahead.
type PGWindow struct {
	queue      []pgSlot
	size       int
	statements int
}

type pgSlot struct {
	event   *Event
	size    int
	waiting bool
}

// Keep the original bound of 64 SQL observations. Interleaved setup
// and timing messages also occupy slots, with a separate total ceiling.
func (p pgStatementRecord) sqlRecord() bool { return p.submission || p.diagnostic }

func (w *PGWindow) drain(all bool, emit func(*Event) bool) bool {
	for len(w.queue) > 0 && (all || !w.queue[0].waiting || w.statements > 64 || len(w.queue) > 192 || w.size > 256<<10) {
		slot := w.queue[0]
		if !all && slot.waiting {
			// Eviction is visible to analysts even if a later diagnostic
			// cannot be attributed. It says nothing about actual success.
			slot.event.Fields["pg_pairing_limit"] = "records"
			if w.size > 256<<10 {
				slot.event.Fields["pg_pairing_limit"] = "bytes"
			}
		}
		if slot.event.pg.sqlRecord() {
			w.statements--
		}
		w.size -= slot.size
		w.queue[0] = pgSlot{}
		w.queue = w.queue[1:]
		if !emit(slot.event) {
			w.queue = nil
			w.size = 0
			w.statements = 0
			return false
		}
	}
	return true
}

func (w *PGWindow) Flush(emit func(*Event) bool) bool {
	return w.drain(true, emit)
}

func (w *PGWindow) Push(e *Event, size int, emit func(*Event) bool) bool {
	if e.pg == nil {
		return (len(w.queue) == 0 || w.Flush(emit)) && emit(e)
	}
	// A second record from the same PID closes the first candidate even
	// when it fails the identity, sequence or time checks. Never search
	// past it to match a previous statement with the same SQL text.
	for i := len(w.queue) - 1; i >= 0; i-- {
		prev := &w.queue[i]
		if prev.event.pg.pid != e.pg.pid {
			continue
		}
		if prev.waiting {
			prev.waiting = false
			prev.event.linkPGFailure(e)
		}
		break
	}
	if len(w.queue) == 0 && !e.pg.submission {
		return emit(e)
	}
	w.queue = append(w.queue, pgSlot{e, size, e.pg.submission})
	if e.pg.sqlRecord() {
		w.statements++
	}
	w.size += size
	return w.drain(false, emit)
}

func (e *Event) linkPGFailure(next *Event) {
	if e.pg == nil || !e.pg.submission || next.pg == nil || !next.pg.diagnostic || e.Source != next.Source || e.SHA256 != next.SHA256 ||
		e.AfterGapLine != next.AfterGapLine || e.pg.sequence+1 != next.pg.sequence || e.pg.identity != next.pg.identity || e.pg.tx != 0 && e.pg.tx != next.pg.tx {
		return
	}
	// A simple Query can still report "idle" on submission. An extended
	// Execute must carry the same command tag as the following error.
	if e.Fields["pg_phase"] == "execute" && e.pg.tag != next.pg.tag {
		return
	}
	start, err1 := time.Parse(Layout, e.Time)
	end, err2 := time.Parse(Layout, next.Time)
	if err1 != nil || err2 != nil || end.Before(start) || end.Sub(start) > 30*time.Second {
		return
	}
	e.Fields["failure_line"] = strconv.Itoa(next.Line)
	e.Fields["outcome"] = "failure"
	e.Fields["outcome_note"] = "Consecutive PostgreSQL session error for the same statement. Side effects unknown"
	next.Fields["submission_line"] = strconv.Itoa(e.Line)
	kept := e.Hits[:0]
	for _, hit := range e.Hits {
		if hit.Category == "Database" {
			duplicate := false
			for _, other := range next.Hits {
				if hit.ID == other.ID {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			hit.Status = d.Insufficient
			hit.Description += ". Next PostgreSQL session record reports failure"
		}
		kept = append(kept, hit)
	}
	e.Hits = kept
}
