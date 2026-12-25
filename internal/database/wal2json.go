package database

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"piperroot/internal/jsoncheck"
)

type walColumn struct {
	Name  string
	Value json.RawMessage
}

// Version 2 emits one object per logical event. Consume structural fields
// only. Column values and replication messages never enter the event index.
func (s *ChangeStream) wal2json(raw string, line int, c *Change) bool {
	var row struct {
		Action, Schema, Table, LSN, Timestamp string
		XID                                   json.Number
		Columns, Identity                     []walColumn
	}
	b := []byte(raw)
	if jsoncheck.Check(b) != nil || json.Unmarshal(b, &row) != nil {
		return false
	}
	xid := row.XID.String()
	if xid != "" {
		if _, ok := listingUint(xid, 32); !ok {
			return false
		}
	}
	m := c.Fields
	if row.LSN != "" {
		if !position.MatchString(row.LSN) {
			return false
		}
		hi, lo, _ := strings.Cut(row.LSN, "/")
		upper, _ := strconv.ParseUint(hi, 16, 32)
		lower, _ := strconv.ParseUint(lo, 16, 32)
		pos := upper<<32 | lower
		if pos == 0 {
			return false
		}
		// BEGIN carries the transaction's final LSN in some exports.
		if row.Action != "B" {
			if pos < s.lastLSN {
				return false
			}
			s.lastLSN = pos
		}
		m["lsn"] = row.LSN
	}
	if row.Timestamp != "" {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z07"} {
			if t, err := time.Parse(layout, row.Timestamp); err == nil {
				c.UTC = t.UTC()
				break
			}
		}
		if c.UTC.IsZero() {
			return false
		}
	}
	for _, fields := range [][]walColumn{row.Columns, row.Identity} {
		seen := map[string]bool{}
		for _, col := range fields {
			if col.Name == "" || len(col.Value) == 0 || seen[col.Name] {
				return false
			}
			seen[col.Name] = true
		}
	}
	matches := s.Open() && (xid == s.xid || s.xid == "implicit" && xid == "")
	switch row.Action {
	case "B", "C":
		if row.Schema != "" || row.Table != "" || row.Columns != nil || row.Identity != nil {
			return false
		}
		if row.Action == "B" {
			if s.Open() {
				return false
			}
			s.xid = xid
			if xid == "" {
				s.xid = "implicit"
			}
			s.first = line
			m["operation"] = "BEGIN"
		} else {
			if !matches {
				return false
			}
			m["operation"] = "COMMIT"
			m["transaction_rows"] = strconv.Itoa(s.rows)
			m["update_delete_rows"] = strconv.Itoa(s.writes)
			c.Bulk = s.writes >= 100
		}
	case "I", "U", "D", "T":
		if !matches || !plainObject.MatchString(row.Schema) || !plainObject.MatchString(row.Table) || len(row.Schema) > 63 || len(row.Table) > 63 {
			return false
		}
		if (row.Action == "I" || row.Action == "U") != (len(row.Columns) > 0) || row.Action == "D" && len(row.Identity) == 0 || (row.Action == "T" || row.Action == "I") && len(row.Identity) > 0 {
			return false
		}
		m["operation"] = map[string]string{"I": "INSERT", "U": "UPDATE", "D": "DELETE", "T": "TRUNCATE"}[row.Action]
		m["object"] = row.Schema + "." + row.Table
		m["before_fields"] = strconv.Itoa(len(row.Identity))
		m["after_fields"] = strconv.Itoa(len(row.Columns))
		if row.Action != "T" {
			s.rows++
		}
		if row.Action == "U" || row.Action == "D" {
			s.writes++
		}
	default:
		return false
	}
	m["change_first_line"] = strconv.Itoa(s.first)
	m["transaction"] = xid
	if row.Action == "C" {
		s.first, s.rows, s.writes, s.xid = 0, 0, 0, ""
	}
	return true
}
