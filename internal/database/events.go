package database

import (
	d "piperroot/internal/detection"
	"regexp"
	"strconv"
	"strings"
)

var general = regexp.MustCompile(`(?i)\b(\d+)\s+(Query|Execute|Connect|Quit)\s+(.+)`)
var ddl = regexp.MustCompile(`(?i)^\s*(select|update|delete|insert|replace|alter|create|drop|truncate|grant|revoke|copy|backup|execute|exec|call|merge|commit|rollback)\b`)

// Only evaluate the SQL token stream, after comments and quoted values have
// been removed. A delay in a predicate or a catalog UNION warrants review.
var probe = regexp.MustCompile(`\b(?:where|and|or|if|when|then|else|having)\b[^;]{0,192}\b(?:pg_sleep|sleep|benchmark) \( |\bunion (?:all )?select [^;]{0,384}\bfrom (?:information_schema|pg_catalog|mysql|sys) \. `)

var stackedDelay = regexp.MustCompile(`(?:^|;\s+)waitfor delay \?(?: ;|$)`)

func first(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if m[k] != "" {
			return m[k]
		}
	}
	return ""
}
func fallback(m map[string]string, k string, names ...string) {
	if m[k] == "" {
		m[k] = first(m, names...)
	}
}

// Normalize retained audit fields. An outcome describes this record only.
// No statement is sent to a database, including for classification.
func Normalize(a *Adapter, s string, m map[string]string) []d.Rule {
	if a == nil {
		if m["statement"] != "" {
			sqlShape(m["statement"], "", m)
		}
		return nil
	}
	m["engine"] = a.Name
	if strings.HasPrefix(strings.TrimSpace(s), "{") && conflictingFields(a.Name, m) {
		clear(m)
		m["engine"], m["parse_warning"] = a.Name, "conflicting database statement or outcome aliases"
		return nil
	}
	if m["outcome"] != "" {
		m["outcome"] = outcome(m["outcome"], false)
	}
	declared := m["outcome"]
	msg := m["message"]
	if msg == "" {
		if strings.HasPrefix(strings.TrimSpace(s), "{") {
			msg = m["action"]
		} else {
			msg = s
		}
	}
	delete(m, "unfiltered")
	fallback(m, "connection", "connection_id", "thread_id", "connectionid")
	fallback(m, "transaction", "transaction_id", "transactionid", "xid")
	fallback(m, "object", "object_name", "table_name", "collection", "namespace", "ns")
	fallback(m, "user", "dbusername", "session_server_principal_name", "database_principal_name", "authenticateduser")
	fallback(m, "ip", "userhost", "client_ip", "remote_ip")
	fallback(m, "rows", "affected_rows", "rows_affected", "rows_sent", "returned_rows", "nreturned", "row_count")
	switch a.Name {
	case "SQL Server":
		fallback(m, "action", "action_id", "event_name")
		fallback(m, "statement", "batch_text", "statement_text")
		fallback(m, "database", "database_name")
		if m["succeeded"] != "" {
			m["outcome"] = outcome(m["succeeded"], false)
		}
	case "Oracle":
		fallback(m, "action", "action_name")
		if m["return_code"] != "" {
			m["outcome"] = outcome(m["return_code"], true)
		}
	case "PostgreSQL":
		fallback(m, "transaction", "txid")
		if !pgProtocol(msg, m) && m["statement"] == "" {
			pgStatement(msg, m)
		}
		fallback(m, "sqlstate", "sql_state_code", "state_code")
		if code := strings.ToUpper(m["sqlstate"]); sqlError.MatchString(code) && !strings.HasPrefix(code, "00") && !strings.HasPrefix(code, "01") && !strings.HasPrefix(code, "02") {
			m["outcome"] = "failure"
		}
		if sev := strings.ToUpper(first(m, "error_severity", "severity")); sev == "ERROR" || sev == "FATAL" || sev == "PANIC" {
			m["outcome"] = "failure"
		}
		if m["pg_phase"] == "parse" || m["pg_phase"] == "bind" || m["pg_phase"] == "duration" || m["parse_warning"] != "" {
			if m["outcome"] == "success" {
				m["outcome"] = "unknown"
			}
			m["text"] = ""
			return nil
		}
	case "MySQL", "MariaDB":
		fallback(m, "action", "command_class", "command_type", "command")
		fallback(m, "statement", "sqltext", "sql_command_text")
		if strings.EqualFold(m["action"], "query") || strings.EqualFold(m["action"], "execute") {
			fallback(m, "statement", "argument")
		}
		if v := general.FindStringSubmatch(msg); v != nil && m["statement"] == "" {
			m["connection"] = v[1]
			m["action"] = v[2]
			if strings.EqualFold(v[2], "query") || strings.EqualFold(v[2], "execute") {
				m["statement"] = v[3]
			}
		}
		fallback(m, "retcode", "returncode", "error_code", "mysql_errno")
		if m["retcode"] != "" {
			m["outcome"] = outcome(m["retcode"], true)
		}
	case "MongoDB":
		fallback(m, "action", "atype", "command")
		if m["result"] != "" {
			m["outcome"] = outcome(m["result"], true)
		}
	case "Redis":
		fallback(m, "action", "cmd", "command", "reason")
		fallback(m, "user", "username", "acl_user")
	case "SQLite":
		fallback(m, "statement", "expanded_sql")
	}
	if m["statement"] == "" && sqlStart.MatchString(strings.TrimSpace(msg)) {
		m["statement"] = msg
	}
	target := ""
	if q := m["statement"]; q != "" {
		target = sqlShape(q, a.Name, m)
	} else if m["text"] == s || m["text"] == s+" "+m["message"] {
		m["text"] = commandText(m, a.Name, msg)
	}
	if m["pg_phase"] == "execute" || m["pg_phase"] == "execute_duration" {
		switch tag := first(m, "ps", "command_tag"); tag {
		case "UPDATE", "DELETE", "INSERT", "SELECT", "MERGE":
			if m["statement_count"] == "1" && m["operation"] != "" && m["operation"] != tag {
				m["parse_warning"] = "conflicting PostgreSQL execution command"
			}
		}
	}
	if target != "" && m["parse_warning"] == "" {
		m["sql_target"] = target
	}
	if m["parse_warning"] != "" {
		delete(m, "unfiltered")
		m["text"] = ""
	}
	for _, signal := range []string{declared, outcome(m["success"], false)} {
		if signal != "failure" && signal != "success" {
			continue
		}
		if m["outcome"] == "" || m["outcome"] == "unknown" {
			m["outcome"] = signal
			continue
		}
		if signal != m["outcome"] {
			m["outcome"] = "failure"
			m["parse_warning"] = "conflicting database outcome fields"
		}
	}
	// A refused database selection and a rejected login are different
	// outcomes. Other nonzero connection codes do not establish either.
	mysqlFamily := a.Name == "MySQL" || a.Name == "MariaDB"
	mysqlConnection := mysqlFamily && m["statement"] == "" && strings.EqualFold(m["action"], "Connect")
	if mysqlFamily && m["statement"] == "" && strings.HasPrefix(msg, "Access denied for user ") {
		facts := map[string]string{}
		if !denialFields(facts, msg) || m["outcome"] == "success" {
			m["parse_warning"] = "incomplete or contradictory access denial"
		} else {
			if facts["client_host"] != "" && m["ip"] != "" || facts["ip"] != "" && m["client_host"] != "" && m["client_host"] != facts["ip"] {
				m["parse_warning"] = "conflicting denial peer"
			}
			for k, v := range facts {
				if k != "outcome" && m[k] != "" && v != m[k] {
					m["parse_warning"] = "conflicting access denial identity or code"
				}
			}
			if m["parse_warning"] == "" {
				for k, v := range facts {
					m[k] = v
				}
				mysqlConnection = true
			}
		}
	}
	if mysqlFamily && m["parse_warning"] != "" {
		m["text"] = ""
	} else if mysqlConnection && m["retcode"] != "" && m["retcode"] != "0" && m["retcode"] != "1045" {
		m["text"] = ""
		if m["retcode"] == "1044" && m["outcome"] == "failure" && m["parse_warning"] == "" {
			m["authorization"] = "failure"
		}
	} else {
		authentication(m, a.Name, msg)
	}
	if m["outcome"] == "failure" {
		m["outcome_note"] = "source reported failure. Side effects unknown"
	}
	var hits []d.Rule
	if m["sql_shape"] != "" && m["parse_warning"] == "" && (probe.MatchString(m["text"]) || a.Name == "SQL Server" && m["operation"] == "BATCH" && stackedDelay.MatchString(m["text"])) {
		hits = append(hits, d.Signal("DB.sqlProbe", "Database", "HIGH", "Medium", "SQL delay in a predicate or batch, or a UNION reading a system catalog", "Diagnostic query or authorized schema inspection", "Compare with the originating request and application query template before attributing SQL injection"))
	}
	if m["authorization"] == "failure" {
		hits = append(hits, SchemaDenied())
	}
	// Only use counts attributed to the same successful single-table audit
	// statement. A returned row count, estimate or separate snapshot is unsafe.
	if m["outcome"] == "success" && m["parse_warning"] == "" && target != "" && target == m["object"] && (m["table_name"] == "" || m["table_name"] == target) && (m["object_name"] == "" || m["object_name"] == target) && m["statement_count"] == "1" && (m["operation"] == "UPDATE" || m["operation"] == "DELETE") {
		before, bErr := strconv.ParseUint(m["table_rows_before"], 10, 64)
		affected, aErr := strconv.ParseUint(first(m, "rows_affected", "affected_rows"), 10, 64)
		conflict := m["rows_affected"] != "" && m["affected_rows"] != "" && m["rows_affected"] != m["affected_rows"]
		if conflict || bErr != nil || aErr != nil || before == 0 || affected > before {
			if m["table_rows_before"] != "" {
				m["impact_basis"] = "invalid or conflicting counts"
			}
		} else if affected == before {
			m["impact_basis"] = "all rows reported"
			hits = append(hits, d.Signal("DB.fullTableImpact", "Database", "HIGH", "Medium", "Reported affected count equals the recorded pre-statement table size", "Expected full refresh, small table, inaccurate counts or trigger side effects", "Check table identity, count semantics, transaction outcome and approved change records"))
		} else if affected >= 100 && affected >= before-before/10 {
			m["impact_basis"] = "at least 90 percent of reported rows"
			hits = append(hits, d.Signal("DB.largeTableImpact", "Database", "HIGH", "Medium", "Reported affected rows cover at least 90 percent of a table and at least 100 rows", "Planned refresh, triggers or imprecise counters", "Check the source counters, approved change and transaction outcome"))
		} else {
			m["impact_basis"] = "partial or zero affected rows"
		}
	}
	for _, key := range []string{"rows_affected", "affected_rows", "rows_sent", "returned_rows", "nreturned", "rows"} {
		if n, err := strconv.ParseUint(m[key], 10, 64); err == nil && n >= 10000 {
			if m["row_metric"] == "" {
				m["row_metric"] = key
			}
			m["rows"] = m[key]
			hits = append(hits, d.Signal("DB.rowVolume", "Database", "HIGH", "Medium", "At least 10,000 rows reported by one audit record", "Planned report, migration or batch processing", "Verify count semantics, transaction outcome, identity and client destination"))
			break
		}
	}
	return hits
}

// Alias priority cannot resolve contradictory audit data. Only compare
// fields that act as alternatives for this engine.
func conflictingFields(engine string, m map[string]string) bool {
	disagree := func(keys ...string) bool {
		var seen string
		for _, k := range keys {
			if v := m[k]; v != "" {
				if seen != "" && seen != v {
					return true
				}
				seen = v
			}
		}
		return false
	}
	if disagree("statement", "sql", "sql_text", "query") || disagree("database", "db", "database_name", "dbname", "db_name") {
		return true
	}
	switch engine {
	case "PostgreSQL":
		return disagree("ps", "command_tag") || disagree("app", "application_name") || disagree("transaction", "transaction_id", "transactionid", "xid", "txid") || disagree("sqlstate", "sql_state_code", "state_code") ||
			disagree("session_line_num", "line_num") || disagree("session_id", "sessionid", "sid") || disagree("pid", "process_id") ||
			disagree("error_severity", "severity") || disagree("connection_from", "remote_host") || disagree("database", "database_name", "dbname") || disagree("user", "user_name", "username")
	case "SQL Server":
		return disagree("statement", "batch_text", "statement_text")
	case "SQLite":
		return disagree("statement", "expanded_sql")
	case "MySQL", "MariaDB":
		if disagree("statement", "sqltext", "sql_command_text") || disagree("retcode", "returncode", "error_code", "mysql_errno") {
			return true
		}
		if code := first(m, "retcode", "returncode", "error_code", "mysql_errno"); code != "" && outcome(code, true) == "unknown" {
			return true
		}
		return (strings.EqualFold(m["action"], "query") || strings.EqualFold(m["action"], "execute")) && disagree("statement", "sqltext", "sql_command_text", "argument")
	}
	return false
}

func outcome(s string, zeroOK bool) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "success", "succeeded":
		return "success"
	case "false", "failed", "failure":
		return "failure"
	}
	n, e := strconv.Atoi(s)
	if e != nil {
		return "unknown"
	}
	if !zeroOK && n != 0 && n != 1 {
		return "unknown"
	}
	if (n == 0) == zeroOK {
		return "success"
	}
	return "failure"
}
