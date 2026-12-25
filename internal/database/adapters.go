package database

import (
	"regexp"
	"strings"
)

type Adapter struct {
	Name    string
	Pattern *regexp.Regexp
	Audit   *regexp.Regexp
}

func adapter(name, p, a string) Adapter {
	return Adapter{name, regexp.MustCompile("(?i)" + p), regexp.MustCompile("(?i)" + a)}
}

var Adapters = []Adapter{
	adapter("SQL Server", `mssql|sqlserver|sqlagent|errorlog|sql_server|\.sqlaudit|\.xel`, `audit_schema_version|action_id|server_principal_name`),
	adapter("MariaDB", `maria(db)?[./_-]`, `server_audit|,query,|audit_record`),
	adapter("MySQL", `mysql|mysqld|slow.query|mysql-bin`, `audit_record|,query,|general_log|\d+\s+Query\s`),
	adapter("PostgreSQL", `postgres|pg_audit|pgaudit|pg_wal|pgsql`, `audit:|statement:|duration:.*execute`),
	adapter("Oracle", `oracle|listener\.log|alert_.*log|unified.audit|/rdbms/`, `sql_text|unified_audit|action_name`),
	adapter("MongoDB", `mongo(d|db|s)?[./_-]`, `"atype"|"auditLog"`),
	adapter("Redis", `redis`, `acl log|monitor|slowlog`),
	adapter("SQLite", `sqlite|\.db$`, `sqlite_trace|trace_stmt`),
}

func Identify(p string) *Adapter {
	for i := range Adapters {
		if Adapters[i].Pattern.MatchString(p) {
			return &Adapters[i]
		}
	}
	return nil
}
func Fields(a *Adapter, s string, m map[string]string) {
	if a != nil {
		m["engine"] = a.Name
		if (a.Audit.MatchString(s) && m["statement"] == "") || m["server_audit"] == "true" || m["action_id"] != "" || m["atype"] != "" || m["action_name"] != "" {
			m["audit"] = "statement or audit markers observed"
		}
	}
	if a != nil {
		return
	}
	q := m["statement"]
	if q == "" {
		q = s
	}
	l := strings.ToLower(strings.TrimSpace(q))
	if !strings.Contains(l, "where") && !strings.Contains(l, "limit") {
		m["unfiltered"] = l
	}
}
