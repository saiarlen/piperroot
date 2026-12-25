package database

import (
	"bytes"
	"encoding/json"
	"path"
	"piperroot/internal/jsoncheck"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Each decoder lives for one source/member. Change records deliberately
// bypass generic field extraction. Never interpret the contents of a row.
type ChangeStream struct {
	listing             eventListing
	images              binlogImages
	format, engine, xid string
	first, rows, writes int
	offset              string
	lastLSN             uint64
}

func NewChanges(name string) *ChangeStream {
	switch strings.TrimSuffix(path.Base(strings.ToLower(name)), ".gz") {
	case "postgresql.wal2json.jsonl", "wal2json.jsonl":
		return &ChangeStream{engine: "PostgreSQL", format: "wal2json_v2"}
	case "postgresql.test_decoding.log":
		return &ChangeStream{engine: "PostgreSQL", format: "test_decoding"}
	case "postgresql.test_decoding.jsonl":
		return &ChangeStream{engine: "PostgreSQL", format: "test_decoding_json"}
	case "mariadb.binlog.log":
		return &ChangeStream{engine: "MariaDB", format: "binlog_rows"}
	case "mysql.binlog-events.tsv":
		return &ChangeStream{engine: "MySQL", format: "binlog_events"}
	case "mysql.binlog.log":
		return &ChangeStream{engine: "MySQL", format: "binlog_rows"}
	case "debezium.jsonl":
		return &ChangeStream{format: "debezium"}
	}
	return nil
}
func (s *ChangeStream) Open() bool { return s != nil && (s.xid != "" || s.listing.pending) }
func (s *ChangeStream) Reset() {
	if s != nil {
		s.listing = eventListing{}
		s.images = binlogImages{}
		s.xid = ""
		s.offset = ""
		// The WAL position belongs to this source and survives transaction gaps.
		s.first = 0
		s.rows = 0
		s.writes = 0
	}
}

var boundary = regexp.MustCompile("^(BEGIN|COMMIT) ([1-9][0-9]{0,9})$")
var position = regexp.MustCompile("^[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}$")
var logicalRow = regexp.MustCompile("(?s)^table ([a-z_][a-z0-9_$]{0,62}[.][a-z_][a-z0-9_$]{0,62}): (INSERT|UPDATE|DELETE|TRUNCATE): .+$")

type Change struct {
	Fields map[string]string
	UTC    time.Time
	Bulk   bool
}

func (s *ChangeStream) Parse(record string, line int) Change {
	m := map[string]string{"change_format": s.format}
	c := Change{Fields: m}
	if s.format == "debezium" {
		if !envelope(record, &c) {
			return Change{Fields: map[string]string{"parse_warning": "unsupported or inconsistent change envelope"}}
		}
		return c
	}
	m["engine"] = s.engine
	bad := func() Change {
		s.Reset()
		m["parse_warning"] = "unsupported logical record or broken transaction boundary"
		return c
	}
	if s.format == "wal2json_v2" {
		if !s.wal2json(record, line, &c) {
			return bad()
		}
		return c
	}
	if s.format == "binlog_events" {
		return s.listingEvent(record, line, c, bad)
	}
	if s.format == "binlog_rows" {
		return s.binaryRow(record, line, c, bad)
	}
	var xid string
	if s.format == "test_decoding_json" {
		var row struct {
			LSN, Data string
			XID       json.Number
		}
		b := []byte(record)
		if jsoncheck.Check(b) != nil || json.Unmarshal(b, &row) != nil || row.Data == "" || !position.MatchString(row.LSN) {
			return bad()
		}
		hi, lo, _ := strings.Cut(row.LSN, "/")
		upper, _ := strconv.ParseUint(hi, 16, 32)
		lower, _ := strconv.ParseUint(lo, 16, 32)
		pos := upper<<32 | lower
		if pos == 0 || pos < s.lastLSN {
			return bad()
		}
		s.lastLSN = pos
		m["lsn"] = row.LSN
		xid = row.XID.String()
		if xid == "" {
			return bad()
		}
		record = row.Data
	}
	if b := boundary.FindStringSubmatch(record); b != nil {
		if xid != "" && xid != b[2] {
			return bad()
		}
		if _, e := strconv.ParseUint(b[2], 10, 32); e != nil {
			return bad()
		}
		if b[1] == "BEGIN" {
			if s.Open() {
				return bad()
			}
			s.xid = b[2]
			s.first = line
		} else if !s.Open() || s.xid != b[2] {
			return bad()
		}
		m["operation"] = b[1]
		if b[1] == "COMMIT" {
			m["transaction_rows"] = strconv.Itoa(s.rows)
			m["update_delete_rows"] = strconv.Itoa(s.writes)
			c.Bulk = s.writes >= 100
		}
	} else {
		row := logicalRow.FindStringSubmatch(record)
		if !s.Open() || row == nil || xid != "" && xid != s.xid {
			return bad()
		}
		m["object"] = row[1]
		m["operation"] = row[2]
		if row[2] != "TRUNCATE" {
			s.rows++
		}
		if row[2] == "UPDATE" || row[2] == "DELETE" {
			s.writes++
		}
	}
	m["transaction"] = s.xid
	m["change_first_line"] = strconv.Itoa(s.first)
	if m["operation"] == "COMMIT" {
		s.Reset()
	}
	return c
}

type changeEnvelope struct {
	Op     string
	Source struct {
		Connector, DB, Schema, Table, File string
		TsMs                               int64 `json:"ts_ms"`
		LSN, Pos                           *uint64
		Snapshot                           any
	}
	Before, After json.RawMessage
	Transaction   *struct{ ID string }
}

func envelope(raw string, c *Change) bool {
	data := []byte(raw)
	if jsoncheck.Check(data) != nil {
		return false
	}
	var outer struct {
		Payload json.RawMessage
		Op      string
	}
	if json.Unmarshal(data, &outer) != nil {
		return false
	}
	if outer.Payload != nil {
		if outer.Op != "" {
			return false
		}
		data = outer.Payload
	}
	var row changeEnvelope
	if json.Unmarshal(data, &row) != nil {
		return false
	}
	src := row.Source
	engine := map[string]string{"postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB", "sqlserver": "SQL Server", "oracle": "Oracle"}[src.Connector]
	op := map[string]string{"c": "INSERT", "u": "UPDATE", "d": "DELETE", "r": "SNAPSHOT"}[row.Op]
	if op == "" || engine == "" || !plainObject.MatchString(src.DB) || !plainObject.MatchString(src.Table) || len(src.Table) > 128 || len(src.DB) > 128 {
		return false
	}
	obj := src.Table
	if src.Schema != "" {
		if len(src.Schema) > 128 || !plainObject.MatchString(src.Schema) {
			return false
		}
		obj = src.Schema + "." + obj
	}
	switch v := src.Snapshot.(type) {
	case nil:
	case bool:
		if v != (op == "SNAPSHOT") {
			return false
		}
	case string:
		if v != "false" && v != "true" && v != "last" && v != "incremental" || (v != "false") != (op == "SNAPSHOT") {
			return false
		}
	default:
		return false
	}
	count := func(b json.RawMessage) int {
		if len(b) == 0 || bytes.Equal(b, []byte("null")) {
			return 0
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil || len(fields) == 0 {
			return -1
		}
		return len(fields)
	}
	before, after := count(row.Before), count(row.After)
	if before < 0 || after < 0 || op == "DELETE" && after != 0 || op != "DELETE" && after == 0 || (op == "INSERT" || op == "SNAPSHOT") && before != 0 {
		return false
	}
	m := c.Fields
	m["engine"], m["database"], m["object"], m["operation"] = engine, src.DB, obj, op
	m["before_fields"], m["after_fields"] = strconv.Itoa(before), strconv.Itoa(after)
	if src.LSN != nil && engine == "PostgreSQL" {
		m["lsn"] = strconv.FormatUint(*src.LSN, 10)
	}
	if src.Pos != nil && (engine == "MySQL" || engine == "MariaDB") && src.File != "" && len(src.File) <= 128 {
		m["binlog_file"] = src.File
		m["binlog_position"] = strconv.FormatUint(*src.Pos, 10)
	}
	if row.Transaction != nil && len(row.Transaction.ID) > 0 && len(row.Transaction.ID) <= 128 {
		m["change_id"] = row.Transaction.ID
	}
	if src.TsMs != 0 {
		if src.TsMs < 100000000000 || src.TsMs > 253402300799999 {
			return false
		}
		c.UTC = time.UnixMilli(src.TsMs).UTC()
	}
	return true
}
