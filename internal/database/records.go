package database

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Extract typed fields before generic timestamp and address inference.
// A date, request ID or IP embedded in a SQL argument is not provenance.
var sqlStart = regexp.MustCompile("(?i)^(?:select|delete|update|insert|replace|with|create|alter|drop|truncate|grant|revoke|copy|backup|exec(?:ute)?|set|commit|rollback|begin|start transaction|call|merge)\\b")
var pgDuration = regexp.MustCompile(`(?i)^duration:\s*[0-9]+(?:[.][0-9]+)?\s+ms\s*$`)
var pgMarker = regexp.MustCompile("(?i)\\bAUDIT:\\s*")
var loginUser = regexp.MustCompile("(?i)(?:user=|for user ['\"]?)([A-Za-z0-9_.-]+)")
var loginIP = regexp.MustCompile("(?i)(?:host=|client: |@')([0-9a-f.:]+)")
var pgPrefix = regexp.MustCompile("(?i)\\b(?:statement|execute [^:]{1,120}):\\s*")
var sqlError = regexp.MustCompile("^[0-9A-Z]{5}$")

func Prepare(a *Adapter, raw string, m map[string]string) {
	if a == nil {
		return
	}
	trim := strings.TrimSpace(raw)
	structured := strings.HasPrefix(trim, "{")
	if structured {
		if a.Name == "MongoDB" {
			var obj struct {
				TS struct {
					Date string `json:"$date"`
				}
				T struct {
					Date string `json:"$date"`
				}
				Remote struct{ IP string }
				Users  []struct{ User, DB string }
				Param  struct{ User, DB, Command, NS string }
			}
			if json.Unmarshal([]byte(trim), &obj) == nil {
				fallback(m, "timestamp", "ts", "t")
				if m["timestamp"] == "" {
					m["timestamp"] = obj.TS.Date
					if m["timestamp"] == "" {
						m["timestamp"] = obj.T.Date
					}
				}
				if m["ip"] == "" {
					m["ip"] = obj.Remote.IP
				}
				if len(obj.Users) == 1 && m["user"] == "" {
					m["user"] = obj.Users[0].User
					m["database"] = obj.Users[0].DB
				}
				if m["database"] == "" {
					m["database"] = obj.Param.DB
				}
			}
		}
		fallback(m, "ip", "remote_host", "client_host", "client_ip", "remote")
		if a.Name == "PostgreSQL" && (m["connection_from"] == "[local]" || m["remote_host"] == "[local]") && m["ip"] == "[local]" {
			delete(m, "ip")
			m["client_transport"] = "local"
		}
		fallback(m, "user", "user_name", "dbusername", "session_server_principal_name", "database_principal_name", "authenticateduser")
		fallback(m, "database", "dbname", "db_name")
		return
	}
	// Only the prefix of a native statement log may supply metadata.
	end := len(raw)
	if sqlStart.MatchString(trim) || strings.HasPrefix(trim, "/*") || strings.HasPrefix(trim, "--") {
		end = 0
	} else if a.Name == "MySQL" || a.Name == "MariaDB" {
		if pos := general.FindStringSubmatchIndex(raw); pos != nil {
			end = pos[6]
		}
	} else if a.Name == "PostgreSQL" {
		if pos := pgPrefix.FindStringIndex(raw); pos != nil {
			end = pos[0]
		}
		if pos := pgMarker.FindStringIndex(raw); pos != nil && pos[0] < end {
			end = pos[0]
		}
	}
	if end < len(raw) {
		for k := range m {
			delete(m, k)
		}
		m["text"] = raw
		m["log_prefix"] = raw[:end]
		if end == 0 && (sqlStart.MatchString(trim) || strings.HasPrefix(trim, "/*") || strings.HasPrefix(trim, "--")) {
			m["statement"] = raw
		}
	}
}

// Protocol messages may include SQL and parameter values. Parse and Bind
// cannot establish submission. Only accept a single, bounded execution name.
// A duration line is a separate observation, never an error-link candidate.
var pgExecute = regexp.MustCompile(`^(duration: [0-9]+(?:[.][0-9]+)? ms +)?execute (?:<unnamed>|[a-zA-Z_][a-zA-Z0-9_$]{0,62}): `)
var pgExecutePrefix = regexp.MustCompile(`^duration: [0-9]+(?:[.][0-9]+)? ms +execute `)
var pgSetup = regexp.MustCompile(`^duration: [0-9]+(?:[.][0-9]+)? ms +(parse|bind) `)

func pgProtocol(msg string, m map[string]string) bool {
	tag := first(m, "ps", "command_tag")
	if m["backend_type"] != "client backend" || tag == "" {
		return false
	}
	stage := ""
	if tag == "PARSE" || tag == "BIND" {
		stage = strings.ToLower(tag)
	}
	if m["error_severity"] == "LOG" && m["statement"] == "" && pgDuration.MatchString(msg) {
		stage = "duration"
	}
	if match := pgSetup.FindStringSubmatch(msg); match != nil && stage != match[1] {
		m["parse_warning"] = "inconsistent PostgreSQL protocol phase"
		return true
	}
	if stage == "parse" || stage == "bind" || stage == "duration" {
		if m["error_severity"] == "LOG" && stage != "duration" && (!pgSetup.MatchString(msg) || m["statement"] != "") {
			m["parse_warning"] = "unrecognized PostgreSQL setup envelope"
			return true
		}
		// Do not let a diagnostic or a quoted parameter become query, login,
		// request or policy evidence. Keep the backend, sequence and SQLSTATE.
		m["pg_phase"] = stage
		m["action"] = "postgres." + stage
		for _, k := range []string{"audit", "request_id", "duration_ms", "application_session_id", "statement", "query", "text", "message", "object", "rows", "rows_sent", "affected_rows", "rows_affected", "table_rows_before"} {
			delete(m, k)
		}
		return true
	}
	if m["error_severity"] != "LOG" {
		return false
	}
	start := pgExecute.FindStringSubmatchIndex(msg)
	if start == nil {
		if strings.HasPrefix(msg, "execute ") || pgExecutePrefix.MatchString(msg) {
			m["parse_warning"] = "unsupported PostgreSQL execution envelope"
			return true
		}
		return false
	}
	if m["statement"] != "" || start[1] == len(msg) {
		m["parse_warning"] = "ambiguous PostgreSQL execution text"
		return true
	}
	m["statement"] = msg[start[1]:]
	m["pg_phase"] = "execute"
	if start[2] >= 0 {
		m["pg_phase"] = "execute_duration"
	}
	return true
}

// The first recognized envelope owns the whole payload. A later AUDIT:
// inside a string literal is data. Keep newlines so WHERE clauses and
// closing quotes on continuation lines remain visible to the SQL scanner.
func pgStatement(msg string, m map[string]string) {
	trim := strings.TrimSpace(msg)
	if sqlStart.MatchString(trim) && !(strings.HasPrefix(strings.ToLower(trim), "execute ") && pgPrefix.MatchString(trim)) {
		m["statement"] = trim
		return
	}
	start := pgPrefix.FindStringIndex(msg)
	audit := pgMarker.FindStringIndex(msg)
	// CSV and structured message fields exclude the server's log prefix.
	// Do not treat a quoted diagnostic fragment as a new audit envelope.
	structured := m["message"] != ""
	if start != nil && (audit == nil || start[0] < audit[0]) {
		before := strings.TrimSpace(msg[:start[0]])
		if !structured || before == "" || pgDuration.MatchString(before) {
			m["statement"] = msg[start[1]:]
		}
	} else if audit != nil && (!structured || strings.TrimSpace(msg[:audit[0]]) == "") {
		parsePgAudit(msg[audit[1]:], m)
	}
}

var pgAuditTag = regexp.MustCompile(`^[A-Z][A-Z0-9_ ]{0,63}$`)

func parsePgAudit(msg string, m map[string]string) {
	entry := strings.TrimSpace(msg)
	upper := strings.ToUpper(entry)
	if !strings.HasPrefix(upper, "SESSION,") && !strings.HasPrefix(upper, "OBJECT,") {
		if sqlStart.MatchString(entry) {
			m["statement"] = entry
		}
		return
	}
	r := csv.NewReader(strings.NewReader(entry))
	row, err := r.Read()
	if err != nil || len(row) < 9 || len(row) > 10 {
		m["parse_warning"] = "malformed pgAudit fields"
		return
	}
	if _, err = r.Read(); err != io.EOF {
		m["parse_warning"] = "trailing pgAudit data"
		return
	}
	for _, id := range row[1:3] {
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil || n == 0 || id[0] == '0' {
			m["parse_warning"] = "invalid pgAudit statement identifier"
			return
		}
	}
	if !pgAuditTag.MatchString(row[3]) || !pgAuditTag.MatchString(row[4]) || m["object"] != "" && m["object"] != row[6] {
		m["parse_warning"] = "invalid pgAudit class, command or conflicting object"
		return
	}
	// Column nine contains parameters, even when it looks numeric. Only
	// the optional tenth field is a statement-level row observation.
	if len(row) == 10 {
		n, err := strconv.ParseUint(row[9], 10, 63)
		if err != nil || strconv.FormatUint(n, 10) != row[9] {
			m["parse_warning"] = "invalid pgAudit row count"
			return
		}
		for _, k := range []string{"rows", "row_count", "rows_affected", "affected_rows", "rows_sent", "returned_rows", "nreturned"} {
			if m[k] != "" && m[k] != row[9] {
				m["parse_warning"] = "conflicting pgAudit row counts"
				return
			}
		}
		m["rows"], m["row_metric"] = row[9], "pgaudit_rows"
	}
	m["audit_kind"], m["audit_class"], m["action"], m["object"] = strings.ToUpper(row[0]), row[3], row[4], row[6]
	m["audit_statement_id"], m["audit_sub_id"] = row[1], row[2]
	switch row[7] {
	case "", "<not logged>", "<previously logged>":
		m["text"] = ""
	default:
		m["statement"] = row[7]
	}
}

func authentication(m map[string]string, engine, msg string) {
	action := strings.ToLower(strings.TrimSpace(m["action"]))
	// Neither business SQL nor pgAudit parameters are login decisions.
	if m["statement"] != "" || engine == "PostgreSQL" && m["audit_kind"] != "" {
		return
	}
	result := m["outcome"]
	switch {
	case engine == "SQL Server" && action == "lgif":
		result = "failure"
	case engine == "SQL Server" && action == "lgis":
		if result == "" {
			result = "success"
		}
	case engine == "Oracle" && action == "logon", engine == "MongoDB" && action == "authenticate", action == "connect" && (engine == "MySQL" || engine == "MariaDB"):
		if strings.Contains(strings.ToLower(msg), "access denied for user") {
			result = "failure"
		}
		if result == "" {
			result = "unknown"
		}
	default:
		lower := strings.ToLower(msg)
		switch {
		case strings.Contains(lower, "authentication failed"), strings.Contains(lower, "login failed"), strings.Contains(lower, "access denied for user"), strings.Contains(lower, "failed to authenticate"), strings.Contains(lower, "ora-01017"), strings.Contains(lower, "wrongpass"), m["sqlstate"] == "28P01":
			result = "failure"
		case strings.Contains(lower, "connection authorized"), strings.Contains(lower, "login succeeded"), strings.Contains(lower, "successfully authenticated"):
			if result == "" {
				result = "success"
			}
		default:
			return
		}
	}
	if m["user"] == "" {
		if v := loginUser.FindStringSubmatch(msg); v != nil {
			m["user"] = v[1]
		}
	}
	if m["ip"] == "" {
		if v := loginIP.FindStringSubmatch(msg); v != nil {
			m["ip"] = v[1]
		}
	}
	m["outcome"] = result
	m["authentication"] = result
	switch result {
	case "success":
		m["text"] = "login succeeded"
	case "failure":
		m["text"] = "authentication failed"
	default:
		m["text"] = ""
	}
}

func commandText(m map[string]string, engine, msg string) string {
	switch engine {
	case "Redis":
		if cmd := first(m, "cmd", "command"); cmd != "" {
			parts := strings.Fields(cmd)
			if len(parts) == 0 {
				return ""
			}
			switch strings.ToUpper(parts[0]) {
			case "ACL", "MODULE", "CONFIG":
				return strings.Join(parts[:min(2, len(parts))], " ")
			}
			return parts[0]
		}
	case "MongoDB":
		if cmd := first(m, "command", "atype"); cmd != "" {
			if strings.EqualFold(cmd, "find") {
				return `"find":`
			}
			return cmd
		}
	}
	return msg
}
