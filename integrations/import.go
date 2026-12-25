package integrations

import (
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
)

func Doctor() map[string]string {
	m := map[string]string{"Sigma Linux process_creation": "restricted .sigma.json rules", "Volatility 3 psxview JSONL": "import only", "rkhunter and chkrootkit": "selected report rows only", "extracted trees": "enabled", "Plaso json_line": "enabled", "osquery JSONL": "enabled", "Semgrep JSON findings": "enabled (one result per line)", "external execution": "disabled", "local SHA-256 rules": "enabled"}
	for _, n := range []string{"yara", "clamscan", "vol", "osqueryi", "rkhunter", "chkrootkit", "aide", "semgrep", "psort.py", "uac", "velociraptor"} {
		if _, e := exec.LookPath(n); e == nil {
			m[n] = "present, not executed"
		} else {
			m[n] = "not found on PATH"
		}
	}
	return m
}

// FlattenObserved counts independent SQL or audit objects and lets the reader
// check field provenance before projection loses nested or conflicting keys.
func FlattenObserved(v map[string]any, m map[string]string, depth int, observe func(string, any, int)) int {
	if depth > 3 {
		return 0
	}
	local, children := 0, 0
	for _, original := range slices.Sorted(maps.Keys(v)) {
		k := strings.ToLower(original)
		x := v[original]
		if observe != nil {
			observe(k, x, depth)
		}
		switch y := x.(type) {
		case string, json.Number, bool, float64:
			switch k {
			case "statement", "sql", "sql_text", "query", "sqltext", "expanded_sql", "sql_command_text", "argument", "batch_text", "statement_text",
				"rows_affected", "affected_rows", "table_rows_before", "object", "table_name", "object_name",
				"user", "username", "user_name", "account", "acct", "server_principal_name", "session_server_principal_name", "database_principal_name", "authenticateduser", "dbusername",
				"database", "db", "database_name", "db_name", "dbname",
				"success", "succeeded", "outcome", "error_code", "mysql_errno", "retcode", "returncode", "return_code":
				local = 1
			}
			if depth == 0 || m[k] == "" {
				m[k] = fmt.Sprint(y)
			}
		case map[string]any:
			if k == "columns" || k == "attributes" || k == "extra" || k == "properties" || k == "attr" || k == "audit_record" || k == "param" || k == "data" || k == "event_data" {
				children += FlattenObserved(y, m, depth+1, observe)
			}
		}
	}
	return local + children
}
