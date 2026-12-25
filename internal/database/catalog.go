package database

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"time"

	d "piperroot/internal/detection"
)

// Only the collector's own paths or explicitly named snapshot imports carry
// catalog decisions. A metadata-looking message in an audit log is not one.
func CatalogEngine(source string) string {
	name := strings.TrimSuffix(strings.ToLower(source), ".gz")
	switch name {
	case "@live/postgresql.jsonl":
		return "PostgreSQL"
	case "@live/mysql.jsonl":
		return "MySQL"
	case "@live/mariadb.jsonl":
		return "MariaDB"
	}
	if !strings.HasSuffix(name, ".catalog.jsonl") {
		return ""
	}
	base := path.Base(name)
	switch strings.TrimRight(strings.TrimSuffix(base, ".catalog.jsonl"), "0123456789") {
	case "postgresql", "postgres", "pgsql":
		return "PostgreSQL"
	case "mysql":
		return "MySQL"
	case "mariadb":
		return "MariaDB"
	}
	return ""
}

var catalogStamp = regexp.MustCompile("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$")
var snapshotLabel = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,96}$")
var pgMetadata = map[string]bool{"role": true, "membership": true, "role_flag": true, "owner": true, "extension": true, "trigger": true, "routine": true, "logging": true}
var mysqlMetadata = map[string]bool{"privilege": true, "schema_privilege": true, "table_privilege": true, "view": true, "trigger": true, "routine": true, "job": true, "plugin": true}

func broadRole(name string) bool {
	switch name {
	case "pg_read_all_data", "pg_write_all_data", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program":
		return true
	}
	return false
}

// Catalog rows are flat, string-valued objects. The timeline reader has
// already checked duplicate JSON keys. Never infer SQL or correlation keys.
func Catalog(engine, raw string) (time.Time, string, map[string]string, []d.Rule) {
	bad := func() (time.Time, string, map[string]string, []d.Rule) {
		return time.Time{}, "unparsed", map[string]string{"engine": engine, "parse_warning": "invalid or unsupported catalog record"}, nil
	}
	var values map[string]any
	if json.Unmarshal([]byte(raw), &values) != nil {
		return bad()
	}
	action, _ := values["action"].(string)
	kind, ok := strings.CutPrefix(action, "metadata.")
	valid := engine == "PostgreSQL" && pgMetadata[kind] || (engine == "MySQL" || engine == "MariaDB") && mysqlMetadata[kind]
	if !ok || !valid {
		return bad()
	}
	fields := map[string]string{"engine": engine}
	var at time.Time
	for k, x := range values {
		v, ok := x.(string)
		if !ok || d.Clean(v) != v || len(v) > 1024 {
			return bad()
		}
		switch k {
		case "action":
			continue
		case "timestamp":
			stamp, err := time.Parse(time.RFC3339Nano, v)
			if err != nil || !catalogStamp.MatchString(v) || stamp.UTC().Year() < 1 || stamp.UTC().Year() > 9999 {
				return bad()
			}
			at = stamp.UTC()
			continue
		case "snapshot_id":
			if !snapshotLabel.MatchString(v) {
				return bad()
			}
			// The caller projects only a comparison token.
			fields[k] = v
			continue
		case "database", "object", "attribute":
		case "grantor":
			if kind != "membership" || v == "" {
				return bad()
			}
		case "admin_option", "inherit_option", "set_option":
			if kind != "membership" || v != "true" && v != "false" && v != "unknown" {
				return bad()
			}
		default:
			return bad()
		}
		fields[k] = d.Safe(v)
	}
	if fields["object"] == "" || fields["database"] == "" || fields["attribute"] == "" && kind != "logging" {
		return bad()
	}
	if _, ok := values["attribute"]; !ok {
		return bad()
	}
	attr := fields["attribute"]
	var hits []d.Rule
	if kind == "role" && attr == "administrator" || (kind == "view" || kind == "routine") && attr == "DEFINER" || kind == "trigger" || kind == "job" || kind == "role_flag" || kind == "membership" && broadRole(attr) {
		hits = append(hits, d.Signal("DB.metadata", "Database", "LOW", "High", "Privileged database object, broad membership or scheduled operation present", "DBA-managed role or migration", "Compare against independently trusted role and object lists"))
	}
	if kind == "membership" && fields["admin_option"] == "true" {
		hits = append(hits, d.Signal("DB.membershipAdmin", "Database", "MEDIUM", "High", "PostgreSQL membership records an ADMIN option for the member", "Approved delegated role management", "Check the grantor, role owner and approval history. This record alone cannot establish use of privileges"))
	}
	return at, action, fields, hits
}
