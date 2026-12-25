package timeline

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	bin "github.com/go-mysql-org/go-mysql/replication"
	"piperroot/configs"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
)

var binlogName = regexp.MustCompile("^[a-zA-Z0-9_$-]{1,64}$")

// ReadBinlog accepts offline v4 frames only. Check lengths before calling the
// library decoders, and never pass raw SQL, row data or decoder errors to reports.
func ReadBinlog(ctx context.Context, r io.Reader, a ev.Artifact, c configs.Config, eng d.Engine, emit func(Event) bool) error {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != "\xfebin" {
		return fmt.Errorf("invalid binlog header")
	}
	var format bin.FormatDescriptionEvent
	var header [bin.EventHeaderSize]byte
	le := binary.LittleEndian
	engine := "MySQL"
	tables := make(map[string]string)
	offset := int64(4)
	fail := func(reason string) error { return fmt.Errorf("binlog byte %d: %s", offset, reason) }
	for n := 1; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := io.ReadFull(r, header[:])
		if err == io.EOF && n > 1 {
			return nil
		}
		if err != nil {
			return fail("missing or incomplete event header")
		}
		var h bin.EventHeader
		if h.Decode(header[:]) != nil || h.EventSize < bin.EventHeaderSize+4 {
			return fail("invalid event header")
		}
		end := offset + int64(h.EventSize)
		if n > c.MaxEntries || h.EventSize > 4<<20 || end > c.MaxExpanded {
			return fail("event or byte limit")
		}
		if int64(h.LogPos) != end {
			return fail("discontinuous event position")
		}
		body := make([]byte, int(h.EventSize)-len(header))
		if _, err = io.ReadFull(r, body); err != nil {
			return fail("incomplete event")
		}
		data := body[:len(body)-4]
		// MySQL clears LOG_EVENT_BINLOG_IN_USE_F for the format header CRC.
		if h.EventType == bin.FORMAT_DESCRIPTION_EVENT {
			header[17] &^= 1
		}
		if crc32.Update(crc32.ChecksumIEEE(header[:]), crc32.IEEETable, data) != le.Uint32(body[len(data):]) {
			return fail("CRC32 mismatch or unsupported checksum")
		}
		if n == 1 {
			if h.EventType != bin.FORMAT_DESCRIPTION_EVENT || len(body) < 62 || format.Decode(body) != nil || format.Version != 4 || format.ChecksumAlgorithm != bin.BINLOG_CHECKSUM_ALG_CRC32 {
				return fail("expected a v4 format description with CRC32")
			}
			if strings.Contains(strings.ToLower(format.ServerVersion), "mariadb") {
				engine = "MariaDB"
			}
			offset = end
			continue
		}
		e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Parsed: true, Action: "binlog." + h.EventType.String(), Fields: map[string]string{"engine": engine}}
		m := e.Fields
		post := 0
		if h.EventType > 0 && int(h.EventType) <= len(format.EventTypeHeaderLengths) {
			post = int(format.EventTypeHeaderLengths[h.EventType-1])
		}
		switch h.EventType {
		case bin.QUERY_EVENT:
			clear(tables)
			if post != 13 || len(data) < 13 {
				return fail("invalid query header")
			}
			last := 13 + int(data[8]) + int(le.Uint16(data[11:]))
			if last+1 >= len(data) || data[last] != 0 || len(data)-last-1 > c.MaxLine {
				return fail("invalid or oversized query")
			}
			var q bin.QueryEvent
			if q.Decode(data) != nil || len(q.Schema) > 0 && !binlogName.Match(q.Schema) {
				return fail("unsupported query or schema")
			}
			m["database"], m["statement"], m["action"] = string(q.Schema), string(q.Query), "binlog.query"
			if q.ErrorCode != 0 {
				m["error_code"] = strconv.Itoa(int(q.ErrorCode))
			}
			e = fromFields(a, n, "", m, "database", c, time.UTC, eng)
			if q.ErrorCode != 0 {
				e.Fields["error_code"] = m["error_code"]
			}
		case bin.TABLE_MAP_EVENT:
			if post != 8 || len(data) < 12 || len(tables) >= 256 {
				return fail("invalid or oversized table map")
			}
			dbEnd := 9 + int(data[8])
			if dbEnd+2 >= len(data) || data[dbEnd] != 0 {
				return fail("invalid schema length")
			}
			tableEnd := dbEnd + 2 + int(data[dbEnd+1])
			if tableEnd+1 >= len(data) || data[tableEnd] != 0 || !binlogName.Match(data[9:dbEnd]) || !binlogName.Match(data[dbEnd+2:tableEnd]) {
				return fail("unsupported table identity")
			}
			m["database"] = string(data[9:dbEnd])
			m["object"] = m["database"] + "." + string(data[dbEnd+2:tableEnd])
			m["operation"] = "TABLE MAP"
			key := string(data[:6])
			if prev := tables[key]; prev != "" && prev != m["object"] {
				return fail("conflicting table map")
			}
			tables[key] = m["object"]
		case bin.WRITE_ROWS_EVENTv1, bin.UPDATE_ROWS_EVENTv1, bin.DELETE_ROWS_EVENTv1, bin.WRITE_ROWS_EVENTv2, bin.UPDATE_ROWS_EVENTv2, bin.DELETE_ROWS_EVENTv2:
			if len(data) < 11 || post != 8 && post != 10 {
				return fail("invalid row event")
			}
			if post == 10 {
				extra := int(le.Uint16(data[8:]))
				if extra < 2 || 8+extra+2 >= len(data) {
					return fail("invalid row header")
				}
			}
			m["object"] = tables[string(data[:6])]
			if m["object"] == "" {
				return fail("row event without a matching table map")
			}
			m["database"], _, _ = strings.Cut(m["object"], ".")
			switch h.EventType {
			case bin.WRITE_ROWS_EVENTv1, bin.WRITE_ROWS_EVENTv2:
				m["operation"] = "INSERT EVENT"
			case bin.UPDATE_ROWS_EVENTv1, bin.UPDATE_ROWS_EVENTv2:
				m["operation"] = "UPDATE EVENT"
			default:
				m["operation"] = "DELETE EVENT"
			}
			if data[6]&1 != 0 {
				clear(tables)
			}
		case bin.XID_EVENT:
			if len(data) != 8 {
				return fail("invalid XID event")
			}
			clear(tables)
			m["operation"] = "XID"
		case bin.GTID_EVENT, bin.ANONYMOUS_GTID_EVENT, bin.PREVIOUS_GTIDS_EVENT, bin.ROTATE_EVENT, bin.STOP_EVENT:
			clear(tables)
		default:
			return fail("unsupported event type " + strconv.Itoa(int(h.EventType)))
		}
		if h.Timestamp != 0 {
			e.Time = time.Unix(int64(h.Timestamp), 0).UTC().Format(Layout)
		}
		e.Fields["binlog_position"] = strconv.FormatInt(offset, 10)
		e.Fields["binlog_server_id"] = strconv.FormatUint(uint64(h.ServerID), 10)
		e.Fields["change_format"] = "binlog_v4"
		if !emit(e) {
			return fmt.Errorf("binlog analysis interrupted")
		}
		offset = end
	}
}
