package database

import (
	"errors"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var auditFile = regexp.MustCompile(`^(?:mariadb[._-])?server_audit(?:\.log|\.csv)?(?:\.[0-9]+|[-.]\d{4}-\d{2}-\d{2})?$`)
var hostLabel = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}$`)

// The plugin is also commonly exported under a mysql directory. Match the
// file itself, not a tenant or parent directory that happens to contain maria.
func MariaAuditFile(name string) bool {
	return auditFile.MatchString(strings.TrimSuffix(strings.ToLower(path.Base(name)), ".gz"))
}

type MariaRecord struct {
	Fields                  map[string]string
	Server, Client, QueryID string
	Table, TableError       bool
}

// A table access line ends with an empty return code. Its existence does not
// establish a successful statement. Query lines can include embedded commas.
func MariaAudit(raw string) (MariaRecord, error) {
	var record MariaRecord
	invalid := errors.New("malformed or unsupported MariaDB audit record")
	parts := strings.SplitN(raw, ",", 9)
	if len(parts) != 9 {
		return record, invalid
	}
	stamp, err := time.Parse("20060102 15:04:05", parts[0])
	if err != nil || parts[1] == "" {
		return record, invalid
	}
	for _, s := range parts[1:8] {
		if len(s) > 256 || strings.ContainsAny(s, "\n\r\x00") {
			return record, invalid
		}
	}
	for _, id := range parts[4:6] {
		if _, err = strconv.ParseUint(id, 10, 64); err != nil || len(id) > 1 && id[0] == '0' {
			return record, invalid
		}
	}
	end := strings.LastIndexByte(parts[8], ',')
	if end < 0 {
		return record, invalid
	}
	body, code := parts[8][:end], parts[8][end+1:]
	op := strings.ToUpper(parts[6])
	m := map[string]string{"timestamp": stamp.Format("2006-01-02 15:04:05"), "engine": "MariaDB", "user": parts[2], "connection": parts[4], "action": op, "database": parts[7]}
	if addr, err := netip.ParseAddr(parts[3]); err == nil {
		m["ip"] = addr.Unmap().String()
	} else if parts[3] != "" && !hostLabel.MatchString(parts[3]) {
		return record, invalid
	}
	switch op {
	case "QUERY", "QUERY_DDL", "QUERY_DML", "QUERY_DCL", "QUERY_DML_NO_SELECT":
		if len(body) < 3 || body[0] != 39 || body[len(body)-1] != 39 {
			return record, invalid
		}
		var sql strings.Builder
		for i := 1; i < len(body)-1; i++ {
			if body[i] == 39 {
				return record, invalid
			}
			if body[i] != '\\' {
				sql.WriteByte(body[i])
				continue
			}
			i++
			if i >= len(body)-1 {
				return record, invalid
			}
			switch body[i] {
			case 39, 92:
				sql.WriteByte(body[i])
			case 'r':
				sql.WriteByte('\r')
			case 'n':
				sql.WriteByte('\n')
			case 't':
				sql.WriteByte('\t')
			default:
				sql.WriteByte('\\')
				sql.WriteByte(body[i])
			}
		}
		m["statement"] = sql.String()
	case "CONNECT", "DISCONNECT", "FAILED_CONNECT":
		if body != "" {
			return record, invalid
		}
		if op == "FAILED_CONNECT" {
			m["action"] = "Connect"
			m["outcome"] = "failure"
		}
	case "READ", "WRITE", "CREATE", "DROP", "ALTER", "RENAME":
		if len(body) == 0 || len(body) > 256 || strings.ContainsAny(body, ",\n\r\x00") {
			return record, invalid
		}
		record.Table = true
		m["object"] = body
	default:
		return record, invalid
	}
	if !record.Table || code != "" {
		if _, err := strconv.ParseUint(code, 10, 32); err != nil || len(code) > 1 && code[0] == '0' {
			return MariaRecord{}, invalid
		}
		if op == "FAILED_CONNECT" && code == "0" {
			return MariaRecord{}, invalid
		}
		if !record.Table {
			m["retcode"] = code
		} else {
			record.TableError = code != "0"
		}
	}
	record.Fields = m
	record.Server, record.Client, record.QueryID = parts[1], parts[3], parts[5]
	return record, nil
}
