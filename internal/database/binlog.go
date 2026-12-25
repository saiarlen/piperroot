package database

import (
	"regexp"
	"strconv"
	"strings"
)

// Accept already decoded verbose row markers, never binary data or SQL.
// A # at line is a locator in the text export, not necessarily the exact
// physical start offset of an individual row, especially for compressed events.
var binRow = regexp.MustCompile("^### (INSERT INTO|UPDATE|DELETE FROM) `([A-Za-z_][A-Za-z0-9_$]{0,63})`[.]`([A-Za-z_][A-Za-z0-9_$]{0,63})`$")
var binPos = regexp.MustCompile("^# at ([0-9]{1,20})$")

// Track structure only. Never retain column values. Minimal row images
// can omit columns and can use different column sets before and after.
type binlogImages struct {
	op, section                         string
	header, column, firstGap, groupRows int
}

func (b *binlogImages) gap(line int) {
	if b.firstGap == 0 {
		b.firstGap = line
	}
}

func (b *binlogImages) finish() {
	if b.header == 0 {
		return
	}
	if b.column == 0 || (b.op == "DELETE") != (b.section == "### WHERE") {
		b.gap(b.header)
	}
	b.header, b.column, b.op, b.section = 0, 0, "", ""
}

func (b *binlogImages) part(raw string, line int) {
	if b.header == 0 {
		b.gap(line)
		return
	}
	switch raw {
	case "### WHERE", "### SET":
		if b.section == "" {
			if (b.op == "INSERT") != (raw == "### SET") {
				b.gap(b.header)
			}
		} else if b.op != "UPDATE" || b.section != "### WHERE" || b.column == 0 || raw != "### SET" {
			b.gap(b.header)
		}
		b.section, b.column = raw, 0
	default:
		number, value, ok := strings.Cut(strings.TrimPrefix(raw, "###   @"), "=")
		n, valid := listingUint(number, 16)
		if !ok || !valid || b.section == "" || int(n) <= b.column || strings.TrimSpace(value) == "" {
			b.gap(b.header)
			return
		}
		b.column = int(n)
	}
}

func (s *ChangeStream) binaryRow(raw string, line int, c Change, bad func() Change) Change {
	m := c.Fields
	// Column images stay in the original evidence. Ignore only recognized
	// scaffolding and never feed auxiliary text into generic command rules.
	auxiliary := func() Change {
		delete(m, "change_format")
		m["operation"] = "BINLOG CONTEXT"
		return c
	}
	b := &s.images
	if raw == "### WHERE" || raw == "### SET" || strings.HasPrefix(raw, "###   @") {
		if !s.Open() || s.rows == 0 {
			return bad()
		}
		b.part(raw, line)
		return auxiliary()
	}
	b.finish()
	switch raw {
	case "ROLLBACK /* added by mysqlbinlog */;":
		if s.Open() {
			return bad()
		}
		return auxiliary()
	case "BEGIN", "START TRANSACTION", "START TRANSACTION/*!*/;", "BEGIN/*!*/;":
		if s.Open() || s.offset == "" {
			return bad()
		}
		s.xid = "open"
		s.first = line
		m["operation"] = "BEGIN"
	case "COMMIT/*!*/;", "COMMIT;", "COMMIT", "ROLLBACK/*!*/;":
		if !s.Open() {
			return bad()
		}
		m["operation"] = "COMMIT"
		if strings.HasPrefix(raw, "ROLLBACK") {
			m["operation"] = "ROLLBACK"
		}
		if b.firstGap != 0 {
			m["image_warning"] = "incomplete or inconsistent binlog row images"
			m["incomplete_image_line"] = strconv.Itoa(b.firstGap)
			m["row_headers"] = strconv.Itoa(s.rows)
		} else {
			m["transaction_rows"] = strconv.Itoa(s.rows)
			m["update_delete_rows"] = strconv.Itoa(s.writes)
			c.Bulk = s.writes >= 100 && m["operation"] == "COMMIT"
		}
	default:
		if pos := binPos.FindStringSubmatch(raw); pos != nil {
			offset, err := strconv.ParseUint(pos[1], 10, 64)
			previous, _ := strconv.ParseUint(s.offset, 10, 64)
			if err != nil || offset < 4 || offset < previous {
				return bad()
			}
			b.groupRows = 0
			s.offset = pos[1]
			return auxiliary()
		}
		if n, ok := strings.CutPrefix(raw, "# Number of rows: "); ok && s.Open() {
			total, valid := listingUint(n, 32)
			if !valid || total != uint64(b.groupRows) {
				b.gap(line)
			}
			b.groupRows = 0
			return auxiliary()
		}
		if strings.HasPrefix(raw, "###") {
			row := binRow.FindStringSubmatch(raw)
			if !s.Open() || row == nil {
				return bad()
			}
			op, _, _ := strings.Cut(row[1], " ")
			b.header, b.op = line, op
			b.groupRows++
			m["operation"] = op
			m["database"] = row[2]
			m["object"] = row[2] + "." + row[3]
			s.rows++
			if op != "INSERT" {
				s.writes++
			}
		} else if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "/*!") || strings.HasPrefix(raw, "/*M!") || strings.HasPrefix(raw, "SET ") || strings.HasPrefix(raw, "DELIMITER ") {
			return auxiliary()
		} else {
			return bad()
		}
	}
	m["binlog_position"] = s.offset
	m["change_first_line"] = strconv.Itoa(s.first)
	if m["operation"] == "COMMIT" || m["operation"] == "ROLLBACK" {
		s.Reset()
	}
	return c
}
