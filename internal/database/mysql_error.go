package database

import (
	"net/netip"
	"path"
	d "piperroot/internal/detection"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Error logs share the mysql directory on many MariaDB installations.
// Decide the format from the record, never the directory alone.
var diagnosticFile = regexp.MustCompile(`^(?:(?:mysql|mariadb|mysqld)[_.-]error|mysqld|mariadb)\.log(?:\.[0-9]+|[-.]\d{4}-?\d{2}-?\d{2})?$`)
var errorFile = regexp.MustCompile(`^error\.log(?:\.[0-9]+|[-.]\d{4}-?\d{2}-?\d{2})?$`)

func MySQLErrorFile(name string) bool {
	base := strings.TrimSuffix(path.Base(name), ".gz")
	if diagnosticFile.MatchString(base) {
		return true
	}
	if !errorFile.MatchString(base) {
		return false
	}
	switch path.Base(path.Dir(name)) {
	case "mysql", "mysqld", "mariadb":
		return true
	}
	return false
}

var mysqlErrorPrefix = regexp.MustCompile(`^(\S{20,35}) ([0-9]{1,20}) \[(System|Warning|Note|ERROR)\] \[(MY-[0-9]{6})\] \[([A-Za-z0-9_.-]{1,48})\] (.+)$`)
var mariaErrorPrefix = regexp.MustCompile(`^(\d{4}-\d\d-\d\d [ 0-9]\d:\d\d:\d\d) ([0-9]{1,20}) \[(Note|Warning|ERROR)\] (.+)$`)
var mariaVersion = regexp.MustCompile(`^Version: '([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})-MariaDB[-a-zA-Z0-9_.+]*'  socket: '[^'\r\n]{1,256}'  port: [0-9]{1,5}  mariadb.org binary distribution$`)
var mariaAuditPrefix = regexp.MustCompile(`^(\d{6} [ 0-9]\d:\d\d:\d\d) server_audit: (.+)$`)
var denied = regexp.MustCompile(`^Access denied for user '([a-zA-Z0-9_$.-]{1,128})'@'([a-zA-Z0-9_.:-]{1,253})' (?:to database '([a-zA-Z0-9_$.-]{1,128})'|\(using password: (?:YES|NO)\))$`)
var aborted = regexp.MustCompile(`^Aborted connection ([0-9]{1,20}) to db: '([a-zA-Z0-9_$.-]{1,128})' user: '([a-zA-Z0-9_$.-]{1,128})' host: '([a-zA-Z0-9_.:-]{1,253})' \([^()\r\n]{1,256}\)$`)

func clientAddress(m map[string]string, host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		m["ip"] = ip.Unmap().String()
		return true
	}
	if !hostLabel.MatchString(host) || strings.Trim(host, ".0123456789") == "" {
		return false
	}
	m["client_host"] = host
	return true
}

func denialFields(m map[string]string, body string) bool {
	v := denied.FindStringSubmatch(body)
	if v == nil || !clientAddress(m, v[2]) {
		return false
	}
	m["user"], m["outcome"] = v[1], "failure"
	if v[3] != "" {
		m["database"], m["retcode"] = v[3], "1044"
	} else {
		m["retcode"] = "1045"
	}
	return true
}

func SchemaDenied() d.Rule {
	return d.Signal("DB.schemaDenied", "Database", "LOW", "High", "The server denied access to a database", "Stale application configuration or an expected permission boundary", "Compare the account and requested database with approved grants and deployment changes")
}

// MySQLError projects only typed observations. Free-form message text can
// contain queries, credentials or fields supplied by an application.
func MySQLError(raw string, loc *time.Location) (time.Time, map[string]string) {
	m := map[string]string{"log_format": "mysql_error"}
	bad := func() (time.Time, map[string]string) {
		return time.Time{}, map[string]string{"log_format": "mysql_error", "engine": m["engine"], "parse_warning": "unsupported or malformed database diagnostic"}
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return bad()
	}
	if v := mariaVersion.FindStringSubmatch(raw); v != nil {
		m["engine"], m["diagnostic"], m["server_version"] = "MariaDB", "server.version", v[1]
		return time.Time{}, m
	}
	var t time.Time
	var body, thread string
	var err error
	server := true
	switch {
	case mariaErrorPrefix.MatchString(raw):
		v := mariaErrorPrefix.FindStringSubmatch(raw)
		m["engine"], thread, m["severity"], body = "MariaDB", v[2], v[3], v[4]
		stamp := v[1]
		if stamp[11] == ' ' {
			stamp = stamp[:11] + "0" + stamp[12:]
		}
		t, err = time.ParseInLocation("2006-01-02 15:04:05", stamp, loc)
		if err != nil || t.Format("2006-01-02 15:04:05") != stamp {
			return bad()
		}
		m["time_basis"] = "assumed timezone or inferred year"
	case mariaAuditPrefix.MatchString(raw):
		m["engine"] = "MariaDB"
		v := mariaAuditPrefix.FindStringSubmatch(raw)
		// The MariaDB plugin can omit the newline after this exact warning.
		// A second, complete server prefix supplies the logging start time.
		const cacheWarning = "Query cache is enabled with the TABLE events. Some table reads can be veiled."
		if suffix, ok := strings.CutPrefix(v[2], cacheWarning); ok {
			if next := mariaAuditPrefix.FindStringSubmatch(suffix); next != nil && strings.HasPrefix(next[2], "logging started to the file ") {
				v = next
			}
		}
		stamp := v[1]
		if stamp[7] == ' ' {
			stamp = stamp[:7] + "0" + stamp[8:]
		}
		t, err = time.ParseInLocation("060102 15:04:05", stamp, loc)
		if err != nil || t.Format("060102 15:04:05") != stamp {
			return bad()
		}
		m["time_basis"] = "assumed timezone or inferred year"
		switch {
		case v[2] == "STOPPED":
			m["diagnostic"] = "audit.stopped"
		case strings.HasPrefix(v[2], "logging started to the file ") && strings.HasSuffix(v[2], "."):
			m["diagnostic"] = "audit.started"
		default:
			m["diagnostic"] = "audit.message"
		}
		return t, m
	default:
		v := mysqlErrorPrefix.FindStringSubmatch(raw)
		if v == nil {
			return bad()
		}
		m["engine"] = "MySQL"
		if !validNativeISO(v[1]) {
			return bad()
		}
		t, _ = time.Parse(time.RFC3339Nano, v[1])
		thread, m["severity"], m["diagnostic_code"], body = v[2], v[3], v[4], v[6]
		server = v[5] == "Server"
	}
	if t.IsZero() || t.UTC().Year() < 1 || t.UTC().Year() > 9999 {
		return bad()
	}
	if _, err = strconv.ParseUint(thread, 10, 64); err != nil || len(thread) > 1 && thread[0] == '0' {
		return bad()
	}
	m["diagnostic_thread"] = thread
	m["diagnostic"] = "message"
	if !server {
		return t, m
	}
	switch {
	case strings.HasPrefix(body, "Access denied for user"):
		if thread == "0" || !denialFields(m, body) {
			return bad()
		}
		if m["retcode"] == "1044" {
			m["diagnostic"], m["authorization"] = "schema.denied", "failure"
		} else {
			m["diagnostic"], m["authentication"] = "login.denied", "failure"
		}
		delete(m, "retcode") // inferred class, not an observed numeric return code
	case strings.HasPrefix(body, "Aborted connection"):
		v := aborted.FindStringSubmatch(body)
		if v == nil || v[1] != thread || thread == "0" || !clientAddress(m, v[4]) {
			return bad()
		}
		m["database"], m["user"], m["diagnostic"] = v[2], v[3], "connection.aborted"
	case thread == "0" && (strings.HasPrefix(body, "mariadbd: ready for connections.") || strings.HasPrefix(body, "mysqld: ready for connections.") || m["diagnostic_code"] == "MY-010931" && strings.Contains(body, "mysqld: ready for connections.")):
		m["diagnostic"] = "server.ready"
	case thread == "0" && (body == "mariadbd: Shutdown complete" || body == "mysqld: Shutdown complete" || m["diagnostic_code"] == "MY-010910" && strings.Contains(body, "mysqld: Shutdown complete")):
		m["diagnostic"] = "server.stopped"
	}
	return t, m
}
