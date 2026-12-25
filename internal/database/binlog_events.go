package database

import (
	"regexp"
	"strconv"
	"strings"
)

// A narrow reader for a headerless, tab-delimited SHOW BINLOG EVENTS
// listing. The Info column is never emitted, executed or searched for SQL.
// Row events may cover many rows, so never infer a row count or impact.
type eventListing struct {
	file, server           string
	next                   uint64
	pending, allowPrevious bool
	rowEvents              int
	tables                 map[string]string
}

var namedGTID = regexp.MustCompile(`^SET @@SESSION\.GTID_NEXT= '[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}:[1-9][0-9]{0,18}'$`)
var listingName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,120}\.[0-9]{6,10}$`)
var tableMapping = regexp.MustCompile(`^table_id: ([1-9][0-9]{0,14}) \(([a-zA-Z_][a-zA-Z0-9_$]{0,63})\.([a-zA-Z_][a-zA-Z0-9_$]{0,63})\)$`)
var rowMapping = regexp.MustCompile(`^table_id: ([1-9][0-9]{0,14}) flags: (STMT_END_F)?$`)
var xidCommit = regexp.MustCompile(`^COMMIT /\* xid=([1-9][0-9]{0,19}) \*/$`)

func listingUint(raw string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(raw, 10, bits)
	return n, err == nil && n > 0 && raw[0] != '0'
}

func (s *ChangeStream) listingEvent(raw string, line int, c Change, bad func() Change) Change {
	if len(raw) > 65536 {
		return bad()
	}
	parts := strings.SplitN(raw, "\t", 6)
	if len(parts) != 6 || strings.ContainsAny(parts[5], "\r\n\t\x00") {
		return bad()
	}
	file, kind, server, info := parts[0], parts[2], parts[3], parts[5]
	start, ok := listingUint(parts[1], 32)
	end, endOK := listingUint(parts[4], 32)
	_, serverOK := listingUint(server, 32)
	if !ok || !endOK || !serverOK || start < 4 || end <= start || end-start < 19 || !listingName.MatchString(file) {
		return bad()
	}
	l := &s.listing
	m := c.Fields
	if kind == "Format_desc" {
		if s.Open() || start != 4 || l.file != "" || !strings.HasPrefix(info, "Server ver: ") || !strings.HasSuffix(info, ", Binlog ver: 4") {
			return bad()
		}
		l.file, l.server = strings.Clone(file), strings.Clone(server)
	} else if file != l.file || server != l.server || start != l.next {
		return bad()
	}
	m["binlog_file"], m["binlog_position"], m["end_log_position"], m["binlog_server_id"] = file, parts[1], parts[4], server
	l.next = end
	switch kind {
	case "Previous_gtids", "Format_desc":
		if s.Open() || kind == "Previous_gtids" && !l.allowPrevious {
			return bad()
		}
		delete(m, "change_format")
		m["operation"] = "BINLOG CONTEXT"
	case "Gtid", "Anonymous_Gtid":
		if s.Open() || kind == "Anonymous_Gtid" && info != "SET @@SESSION.GTID_NEXT= 'ANONYMOUS'" || kind == "Gtid" && !namedGTID.MatchString(info) {
			return bad()
		}
		l.pending = true
		delete(m, "change_format")
		m["operation"] = "BINLOG CONTEXT"
	case "Query":
		if !l.pending || info != "BEGIN" || s.xid != "" {
			return bad()
		}
		l.pending = false
		s.xid = "open"
		s.first = line
		m["operation"] = "BEGIN"
	case "Table_map":
		match := tableMapping.FindStringSubmatch(info)
		if s.xid == "" || match == nil || len(l.tables) >= 256 {
			return bad()
		}
		if _, ok := listingUint(match[1], 48); !ok || l.tables[match[1]] != "" {
			return bad()
		}
		if l.tables == nil {
			l.tables = map[string]string{}
		}
		l.tables[strings.Clone(match[1])] = match[2] + "." + match[3]
		m["operation"] = "TABLE MAP"
		m["table_id"], m["database"], m["object"] = match[1], match[2], l.tables[match[1]]
	case "Write_rows", "Update_rows", "Delete_rows":
		match := rowMapping.FindStringSubmatch(info)
		if s.xid == "" || match == nil || l.tables[match[1]] == "" {
			return bad()
		}
		m["operation"] = map[string]string{"Write_rows": "INSERT EVENT", "Update_rows": "UPDATE EVENT", "Delete_rows": "DELETE EVENT"}[kind]
		m["table_id"], m["object"] = match[1], l.tables[match[1]]
		m["database"], _, _ = strings.Cut(m["object"], ".")
		l.rowEvents++
		if match[2] != "" {
			l.tables = nil
		}
	case "Xid":
		match := xidCommit.FindStringSubmatch(info)
		if s.xid == "" || match == nil || l.rowEvents == 0 || len(l.tables) != 0 {
			return bad()
		}
		if _, ok := listingUint(match[1], 64); !ok {
			return bad()
		}
		m["operation"] = "COMMIT"
		m["transaction_row_events"] = strconv.Itoa(l.rowEvents)
		m["change_id"] = file + ":" + server + ":" + match[1]
	default:
		return bad()
	}
	l.allowPrevious = kind == "Format_desc"
	if s.first != 0 {
		m["change_first_line"] = strconv.Itoa(s.first)
	}
	if kind == "Xid" {
		s.xid = ""
		l.rowEvents = 0
		s.first = 0
	}
	return c
}
