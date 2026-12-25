package timeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path"
	"piperroot/configs"
	"piperroot/integrations"
	"piperroot/internal/authentication"
	"piperroot/internal/containers"
	"piperroot/internal/database"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/jsoncheck"
	"piperroot/internal/malware"
	"piperroot/internal/network"
	"piperroot/internal/nginx"
	"piperroot/internal/persistence"
	"piperroot/internal/processes"
	"piperroot/internal/sourcecode"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	pg                                         *pgStatementRecord
	AfterGapLine                               int    `json:",omitempty"` // Last source boundary before this database or authentication record.
	Header                                     bool   `json:",omitempty"` // Set by the framing parser only, never by a payload action.
	ScopeID                                    string `json:",omitempty"`
	RecordSHA256                               string `json:"-"` // private index only, never include raw-record fingerprints in reports
	ID                                         int64
	Time, Host, Source, SHA256, Module, Action string
	Line                                       int
	Fields                                     map[string]string `json:",omitempty"`
	Hits                                       []d.Rule          `json:"-"`
	Parsed                                     bool
}
type Finding struct {
	ID          int64
	Rule        d.Rule
	Event       Event
	Related     []int64
	Limitations string
}

const Limit = "Evidence may be incomplete or spoofed. Matches and HTTP status do not prove execution, authorization, or data loss."

var date = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z| ?[+-]\d\d:?\d\d| UTC)?|\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}|^[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d`)
var address = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
var validHash = regexp.MustCompile("(?i)^[0-9a-f]{64}$")
var auditStamp = regexp.MustCompile(`audit\((\d{10})\.`)

const Layout = "2006-01-02T15:04:05.000000000Z"

func Timestamp(s string, loc *time.Location, ref time.Time) (string, bool) {
	if s == "" {
		return "", false
	}
	if n, e := strconv.ParseInt(s, 10, 64); e == nil && len(s) >= 10 && len(s) <= 19 {
		switch len(s) {
		case 10:
			return time.Unix(n, 0).UTC().Format(Layout), false
		case 13:
			return time.UnixMilli(n).UTC().Format(Layout), false
		case 16:
			return time.UnixMicro(n).UTC().Format(Layout), false
		case 19:
			return time.Unix(0, n).UTC().Format(Layout), false
		}
	}
	s = date.FindString(s)
	if s == "" {
		return "", false
	}
	if s[0] >= 'A' {
		t, e := time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprint(ref.Year())+" "+s, loc)
		if e == nil {
			if t.After(ref.Add(48 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t.UTC().Format(Layout), true
		}
	}
	for _, layout := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700", "2006-01-02 15:04:05Z07:00", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, e := time.ParseInLocation(layout, s, loc); e == nil {
			if strings.HasSuffix(s, " UTC") {
				t, _ = time.Parse(layout, s)
			}
			return t.UTC().Format(Layout), len(layout) <= 19
		}
	}
	return "", false
}
func fields(s string) (map[string]string, traceFields, map[string]any) {
	var v map[string]any
	var trace traceFields
	m := map[string]string{}
	if strings.HasPrefix(strings.TrimSpace(s), "{") {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&v) == nil && dec.Decode(new(any)) == io.EOF {
			objects := integrations.FlattenObserved(v, m, 0, trace.observe)
			if !trace.unsafe() && trace.request != "" {
				m["request_id"] = trace.request
			}
			delete(m, "parse_warning_internal")
			if objects > 1 {
				m["parse_warning_internal"] = "multiple SQL or measurement objects"
			}
		} else {
			m["parse_warning"] = "invalid JSON"
		}
	} else {
		keyValues(s, m, &trace)
	}
	for _, group := range []string{"timestamp @timestamp event_time event_timestamp event_timestamp_utc time time_local time_iso8601 log_time datetime __realtime_timestamp _timestamp unixtime", "ip remote_addr connection_from src src_ip client_ip client_addr client", "request request_uri uri url path_info", "method request_method", "status status_code http_status", "bytes body_bytes_sent bytes_sent response_size", "agent http_user_agent user_agent", "forwarded http_x_forwarded_for x-forwarded-for", "request_id requestid x_request_id x-request-id trace_id rid", "session_id sessionid sid", "user username user_name account acct server_principal_name", "app application application_name server_name vhost service", "container container_id containerid", "destination dst dest dest_ip dst_ip", "bytes_out out_bytes sent_bytes", "statement sql sql_text query", "database db database_name", "pid process_id _pid", "ppid parent_pid", "action event event_type operation", "file filename file_path", "sha256 hash", "exe executable", "message log msg"} {
		keys := strings.Fields(group)
		for _, k := range keys {
			if m[k] != "" {
				m[keys[0]] = m[k]
				break
			}
		}
	}
	return m, trace, v
}
func Scope(p string, m map[string]string) string {
	// A coverage lookup has no event map. Classifiers annotate their input.
	if m == nil {
		m = map[string]string{}
	}
	if laravelFile.MatchString(p) {
		return "application"
	}
	if database.NewChanges(p) != nil {
		return "database"
	}
	if strings.HasSuffix(p, ".psxview.jsonl") || strings.HasSuffix(p, ".psxview.jsonl.gz") {
		return "process"
	}
	if p == "/@live/docker.json" {
		return "container"
	}
	if p == "/@live/proc.jsonl" {
		if m["socket_state"] != "" {
			return "network"
		}
		if m["source"] != "" {
			return "system"
		}
		return "process"
	}
	if strings.Contains(p, "/httpd/") && (strings.HasPrefix(path.Base(p), "access_log") || strings.HasPrefix(path.Base(p), "error_log")) || strings.Contains(p, "/nginx/") && strings.Contains(p, ".log") || strings.Contains(path.Base(p), "access.log") || strings.Contains(p, "apache") && strings.Contains(p, ".log") {
		return "web"
	}
	if !sourcecode.File(p) && database.Identify(p) != nil {
		return "database"
	}
	if strings.Contains(p, "auth.log") || strings.Contains(p, "sshd") || strings.Contains(p, "authorized_keys") || strings.Contains(p, "sudoers") || strings.Contains(p, "pam.d") || p == "/etc/group" || path.Base(p) == "passwd" || path.Base(p) == "secure" || strings.HasPrefix(p, "/var/log/secure-") || strings.HasPrefix(p, "/var/log/secure.") {
		return "authentication"
	}
	if strings.Contains(p, "/apt/") {
		return "system"
	}

	if strings.Contains(p, "history") {
		return "history"
	}
	if sourcecode.File(p) {
		return "source"
	}
	if persistence.Identify(p, m) {
		return "persistence"
	}
	if containers.Identify(p, m) {
		return "container"
	}
	if m["socket_state"] != "" || strings.Contains(p, "netflow") || strings.Contains(p, "network") || strings.Contains(p, "firewall") || strings.Contains(p, "dns.") || strings.Contains(p, "vpn") || strings.Contains(p, "suricata") || m["bytes_out"] != "" {
		return "network"
	}
	if strings.Contains(p, "@live/") || strings.Contains(p, "process") || strings.Contains(p, "osquery") || m["ppid"] != "" || m["forks_per_sec"] != "" {
		return "process"
	}
	if strings.Contains(p, "access") || strings.Contains(p, "nginx") || strings.Contains(p, "apache") || m["method"] != "" || m["request"] != "" || strings.Contains(m["text"], " HTTP/") {
		return "web"
	}
	if database.Identify(p) != nil || strings.Contains(p, "database") || strings.Contains(p, "audit.sql") || m["statement"] != "" {
		return "database"
	}
	for _, k := range []string{"syslog", "journal", "kernel", "kern.", "audit", "dpkg", "/apt/", "boot", "messages", "/etc/", "os-release", "ufw", "dmesg"} {
		if strings.Contains(p, k) {
			return "system"
		}
	}
	return "application"
}

// Recognize just simple inventory declarations. Values are scanned for
// indicators, but never projected as log fields, times or request IDs.
var assignment = regexp.MustCompile(`^(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=`)
var requirement = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?:[ \t]*(?:==|~=|>=|<=|!=|>|<)[ \t]*[a-z0-9][a-z0-9.+_-]*)?$`)

func Parse(a ev.Artifact, n int, s string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	p := "/" + strings.ToLower(a.Path)
	var action string
	switch {
	case p == "/etc/os-release" || p == "/usr/lib/os-release" || strings.HasSuffix(p, "/.env"):
		if assignment.MatchString(strings.TrimSpace(s)) {
			action = "configuration.assignment"
		}
	case strings.HasSuffix(p, "/requirements.txt"):
		if requirement.MatchString(strings.TrimSpace(s)) {
			action = "dependency.declaration"
		}
	}
	if action != "" {
		scope := "application"
		if p == "/etc/os-release" || p == "/usr/lib/os-release" {
			scope = "system"
		}
		hits := eng.Match(scope, map[string]string{"text": s})
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "filesystem", Action: action, Parsed: true, Fields: map[string]string{}, Hits: hits}
	}
	if strings.Contains(p, "rkhunter") || strings.Contains(p, "chkrootkit") || strings.Contains(p, "psxview") {
		if obs, ok := integrations.Supplement(p, s); ok {
			for k, v := range obs.Fields {
				obs.Fields[k] = d.Safe(v)
			}
			e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: obs.Module, Fields: obs.Fields, Action: obs.Action, Parsed: obs.Action != ""}
			if obs.Lead == "PROC.visibility" {
				e.Hits = []d.Rule{d.Signal(obs.Lead, "Process", "MEDIUM", "Low", "A process appears in two scan views but is absent from the active process list", "Exit race, acquisition gaps or incompatible memory symbols", "Check exit time, thread ownership and other independent process records")}
			} else if obs.Lead != "" {
				e.Hits = []d.Rule{d.Signal(obs.Lead, "Rootkit", "LOW", "Low", "Supplementary scanner reported a warning", "Package updates, stale signatures or local customization", "Check original scanner report, package provenance and independent file evidence")}
			}
			return e
		}
	}
	if strings.HasSuffix(strings.TrimSuffix(a.Path, ".gz"), ".docker-diff") {
		action, m, hits := containers.Diff(a.Path, s)
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "container", Fields: m, Action: action, Parsed: m["parse_warning"] == "", Hits: hits}
	}
	if database.MySQLErrorFile(p) {
		stamp, m := database.MySQLError(s, loc)
		if m["engine"] == "" {
			if a := database.Identify(p); a != nil && (a.Name == "MySQL" || a.Name == "MariaDB") {
				m["engine"] = a.Name
			}
		}
		for k, v := range m {
			m[k] = d.Safe(v)
		}
		e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "unparsed", Fields: m}
		if m["parse_warning"] != "" {
			return e
		}
		e.Parsed = true
		if !stamp.IsZero() {
			e.Time = stamp.UTC().Format(Layout)
		}
		e.Action = "diagnostic." + m["diagnostic"]
		if m["authorization"] == "failure" {
			e.Hits = []d.Rule{database.SchemaDenied()}
		}
		if m["authentication"] == "failure" {
			e.Hits = eng.Match("database", map[string]string{"text": "authentication failed"})
		}
		return e
	}
	if len(s) > 0 && (s[0] == '[' || s[0] >= '0' && s[0] <= '9') {
		if e, ok := serverError(a, n, p, s, c, loc, eng); ok {
			return e
		}
	}
	structured := strings.HasPrefix(strings.TrimSpace(s), "{")
	invalidJSON := structured && jsoncheck.Check([]byte(s)) != nil
	if engine := database.CatalogEngine(a.Path); engine != "" {
		e := Event{Module: "database", Action: "unparsed", Source: a.Path, Line: n, SHA256: a.SHA256}
		if invalidJSON {
			e.Fields = map[string]string{"engine": engine, "parse_warning": "malformed, ambiguous or excessive catalog JSON"}
			return e
		}
		at, action, fields, hits := database.Catalog(engine, s)
		if id := fields["snapshot_id"]; id != "" {
			fields["snapshot_id"] = Session("catalog:" + id)
		}
		e.Action, e.Fields, e.Hits, e.Parsed = action, fields, hits, fields["parse_warning"] == ""
		if !at.IsZero() {
			e.Time = at.Format(Layout)
		}
		return e
	}
	if structured && strings.Contains(p, "mongo") {
		if adapter := database.Identify(p); adapter != nil && adapter.Name == "MongoDB" && (!invalidJSON || jsoncheck.MongoLockModes([]byte(s)) == nil) {
			if observation, ok := database.ParseMongoDiagnostic(s); ok {
				fields := observation.Fields
				e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "mongo." + fields["mongo_type"], Fields: fields, Hits: observation.Hits, Parsed: fields["parse_warning"] == ""}
				if !observation.Time.IsZero() {
					e.Time = observation.Time.UTC().Format(Layout)
				}
				return e
			}
		}
	}
	if invalidJSON {
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: Scope(p, nil), Fields: map[string]string{"parse_warning": "malformed, ambiguous or excessive JSON"}}
	}
	if stamp, action, m := database.AccessLog(p, s, loc); m != nil {
		e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: action, Fields: m, Parsed: m["parse_warning"] == ""}
		if !stamp.IsZero() {
			e.Time = stamp.UTC().Format(Layout)
		}
		switch action {
		case "login.failure":
			m["outcome"] = "failure"
			e.Hits = eng.Match("database", map[string]string{"text": "authentication failed"})
		case "login.success":
			m["outcome"] = "success"
			e.Hits = eng.Match("database", map[string]string{"text": "login succeeded"})
			e.Hits = append(e.Hits, database.CheckPolicy(c, m)...)
		case "server.configuration":
			if m["previous_value"] == "0" && m["configured_value"] == "1" {
				switch strings.ToLower(m["setting"]) {
				case "xp_cmdshell", "ole automation procedures", "ad hoc distributed queries", "clr enabled", "external scripts enabled":
					e.Hits = []d.Rule{d.Signal("DB.sensitiveSetting", "Database", "MEDIUM", "High", "Sensitive SQL Server option configured for enablement", "Approved maintenance or deployment", "Check the effective setting, change record and later activity")}
				}
			}
		case "audit.writeFailure":
			e.Hits = []d.Rule{d.Signal("DB.auditWrite", "Database", "HIGH", "High", "Oracle reported an audit trail write or creation failure", "Storage capacity or filesystem permissions", "Check audit coverage and compare independent logs for the affected period")}
		case "acl.denied":
			e.Hits = []d.Rule{d.Signal("DB.aclDenied", "Database", "LOW", "Medium", "Redis ACL denied access", "Application permission mismatch", "Review the account and its allowed operations")}
		}
		for k, v := range m {
			m[k] = d.Safe(v)
		}
		return e
	}
	if login, ok := authentication.ParseSSH(p, s); ok {
		e := Event{Module: "authentication", Source: a.Path, SHA256: a.SHA256, Line: n, Action: login.Action, Fields: login.Fields}
		if login.Action == "unparsed" {
			return e
		}
		var inferred bool
		e.Time, inferred = Timestamp(login.Timestamp, loc, a.Mod)
		if e.Time == "" || strings.HasPrefix(e.Time, "0000-") || len(e.Time) != len(Layout) {
			e.Action = "unparsed"
			e.Fields = map[string]string{"parse_warning": "invalid SSH timestamp"}
			return e
		}
		if inferred {
			e.Fields["time_basis"] = "assumed timezone or inferred year"
		}
		e.Parsed = true
		m := e.Fields
		if login.Action == "ssh.accepted" && !authentication.Trusted(c, m, e.Time) {
			e.Hits = append(e.Hits, d.Signal("SSH.access", "Authentication", "LOW", "High", "SSH access outside configured trust criteria or no allowlist", "Legitimate administrator or jump host", "Validate source, time, key and session activity"))
		}
		// Match against the validated login decision, not ancillary fields or
		// journal metadata. Keep the reported fingerprint out of exported data.
		m["text"] = strings.TrimPrefix(login.Action, "ssh.") + " " + m["auth"] + " for " + m["user"] + " from " + m["ip"]
		for _, hit := range eng.Match(e.Module, m) {
			if hit.ID == "SSH.root" && m["user"] != "root" {
				continue
			}
			e.Hits = append(e.Hits, hit)
		}
		delete(m, "text")
		// Group on exact source identity, even when host names or boot
		// identifiers require redaction in the human-readable fields.
		m["ssh_origin"] = Session("ssh-origin:" + m["ssh_host"] + "\x00" + m["boot_id"])
		for k, v := range m {
			if k == "ssh_key_id" || k == "ssh_origin" {
				continue
			}
			m[k] = d.Safe(v)
		}
		return e
	}
	if !structured && laravelFile.MatchString(p) {
		return laravel(a, n, s, c, loc, eng)
	}
	m, trace, obj := fields(s)
	if obj != nil && (m["level"] != "" || m["level_name"] != "" || m["levelname"] != "" || m["@l"] != "" || m["loglevel"] != "" || m["severity"] != "") {
		if e, ok := appJSON(a, n, p, obj, &trace, c, loc, eng); ok {
			return checkedTrace(e, trace)
		}
	}
	if m["parse_warning_internal"] != "" && Scope(p, m) == "database" {
		return Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: "database", Action: "unparsed", Fields: map[string]string{"parse_warning": "ambiguous database record across nested objects"}}
	}
	return checkedTrace(fromFields(a, n, s, m, "", c, loc, eng), trace)
}
func checkedTrace(e Event, trace traceFields) Event {
	if trace.unsafe() && (e.Module == "web" || e.Module == "application" || e.Module == "database") {
		delete(e.Fields, "request_id")
		delete(e.Fields, "request_token")
		delete(e.Fields, "session")
		if trace.invalidSession {
			delete(e.Fields, "db_session")
		}
		e.Fields["trace_warning"] = "conflicting, nested or incomplete trace fields excluded"
	}
	return e
}
func fromFields(a ev.Artifact, n int, s string, m map[string]string, mod string, c configs.Config, loc *time.Location, eng d.Engine) Event {
	p := "/" + strings.ToLower(a.Path)
	mapped := mod != ""
	if strings.HasPrefix(m["action"], "metadata.") || strings.HasPrefix(m["action"], "ssh.") || strings.HasPrefix(m["action"], "wtmp.") || strings.HasPrefix(m["action"], "packet.") {
		delete(m, "action")
	}
	for _, k := range []string{"pg_phase", "client_transport", "query_pattern", "change_format", "sql_target", "ddl_target", "ddl_kind", "impact_basis", "object_policy", "unfiltered", "key", "nonroot", "loader", "audit", "time_basis", "parse_warning_internal", "operation", "outcome_note", "sql_shape", "log_prefix", "statement_count", "row_metric", "authorization", "authentication", "policy_status", "audit_kind", "audit_class", "audit_statement_id", "audit_sub_id"} {
		delete(m, k)
	}
	m["text"] = s
	if m["message"] != "" {
		m["text"] += " " + m["message"]
	}
	if !mapped {
		mod = Scope(p, m)
	} else {
		m["text"] = strings.TrimSpace(m["action"] + " " + m["message"])
	}
	prefix := s
	if mod == "database" && !mapped {
		database.Prepare(database.Identify(p), s, m)
		if v, ok := m["log_prefix"]; ok {
			prefix = v
		} else if strings.HasPrefix(strings.TrimSpace(s), "{") {
			prefix = ""
		}
	}
	if mod == "container" && m["imageid"] != "" {
		m["digest"] = m["imageid"]
	}
	if mod == "process" {
		if m["exe"] == "" {
			m["exe"] = m["image"]
		}
		if m["cmd"] == "" {
			m["cmd"] = m["commandline"]
		}
		if m["parent_image"] == "" {
			m["parent_image"] = m["parentimage"]
		}
		if m["pid"] == "" {
			m["pid"] = m["processid"]
		}
		if m["ppid"] == "" {
			m["ppid"] = m["parentprocessid"]
		}
	}
	if mod == "process" && m["exe"] != "" {
		m["file"] = m["exe"]
	}
	if mod == "web" && m["request"] == "" && m["method"] != "" {
		m["request"] = m["path"]
	}
	if mod == "container" && m["container"] == "" {
		m["container"] = m["id"]
	}
	e := Event{Source: a.Path, Line: n, SHA256: a.SHA256, Module: mod, Fields: map[string]string{}}
	if m["timestamp"] == "" && mod != "source" {
		m["timestamp"] = date.FindString(prefix)
		if v := auditStamp.FindStringSubmatch(prefix); v != nil {
			m["timestamp"] = v[1]
		}
	}
	var inferred bool
	e.Time, inferred = Timestamp(m["timestamp"], loc, a.Mod)
	if inferred {
		m["time_basis"] = "assumed timezone or inferred year"
	}
	if m["ip"] == "" && mod != "source" {
		first, _, _ := strings.Cut(prefix, " ")
		if ip, err := netip.ParseAddr(first); err == nil {
			m["ip"] = ip.String()
		} else if mod == "network" || mod == "authentication" || mod == "database" {
			m["ip"] = address.FindString(prefix)
		}
	}
	switch mod {
	case "web":
		nginx.Parse(s, m)
		if nginx.Large(m, c.LargeTransfer) {
			e.Hits = append(e.Hits, d.Signal("WEB.volume", "Web", "MEDIUM", "Medium", "Large recorded response", "Expected download", "Verify endpoint and delivered content"))
		}
	case "authentication":
		authentication.Parse(p, m["text"], m)
		if p == "/etc/group" {
			e.Hits = append(e.Hits, authentication.Group(s, m)...)
		}
	case "database":
		adapter := database.Identify(p)
		if mapped {
			// The mapping labels the engine. Never infer another engine from a directory name.
			adapter = &database.Adapter{Name: m["engine"]}
			s = "{}"
			m["text"] = s
		} else {
			database.Fields(adapter, m["text"], m)
		}
		e.Hits = append(e.Hits, database.Normalize(adapter, s, m)...)
	case "source", "history", "persistence":
		e.Hits = append(e.Hits, malware.Decoded(eng, s)...)
		if mod == "source" && malware.RequestExecution(p, s) {
			e.Hits = append(e.Hits, d.Signal("MAL.requestExecution", "Malware", "HIGH", "Medium", "A process or interpreter call directly references HTTP input", "Test fixture, sample code or intentionally restricted administration feature", "Review authorization and input validation. Check the access log and process evidence for execution."))
		}
		if sourcecode.RecursiveSpawn(s) {
			e.Hits = append(e.Hits, d.Signal("CODE.recursiveSpawn", "Malware", "HIGH", "Medium", "Shell function backgrounds two recursive calls", "Training material or a sandbox example", "Inspect the source without running it. Compare process counts and fork failures for the same host and time."))
		}
	case "process":
		e.Hits = append(e.Hits, processes.Check(m)...)
		e.Hits = append(e.Hits, processes.Workers(c, m)...)
	case "network":
		e.Hits = append(e.Hits, network.Inspect(m, c.LargeTransfer)...)
	}
	if m["ip"] != "" {
		if ip := canonicalIP(m["ip"]); ip != "" {
			m["ip"] = ip
		} else {
			delete(m, "ip")
			m["parse_warning"] = "unrecognized source address"
		}
	}
	if mod == "database" && m["authentication"] == "success" {
		e.Hits = append(e.Hits, database.CheckPolicy(c, m)...)
	}
	if m["check_id"] != "" && strings.Contains(p, "semgrep") {
		e.Hits = append(e.Hits, d.Signal("APP.semgrep", "Application", "MEDIUM", "Low", "Imported static analysis finding", "Approved code path", "Review original rule and code location"))
	}
	hits := eng.Match(mod, m)
	if mod == "web" {
		e.Hits = append(e.Hits, nginx.Injection(m["request"], hits)...)
	}
	if mod == "authentication" {
		// Login alerts are emitted above only for a parsed OpenSSH decision.
		hits = slices.DeleteFunc(hits, func(h d.Rule) bool { return h.ID == "SSH.root" || h.ID == "SSH.password" })
	}
	e.Hits = append(e.Hits, hits...)
	if mod == "database" {
		e.Hits = append(e.Hits, database.CheckObject(c, m, e.Hits)...)
	}
	if mod == "database" && m["outcome"] == "failure" {
		for j := range e.Hits {
			if e.Hits[j].Category == "Database" && e.Hits[j].ID != "DB.failed" && e.Hits[j].ID != "DB.schemaDenied" {
				e.Hits[j].Status = d.Insufficient
				e.Hits[j].Description += ". Audit record reports failure"
			}
		}
	}
	if mod == "process" && m["deleted_fd"] != "" {
		m["file"] = m["deleted_fd"]
		m["action"] = "open deleted file"
	}
	if mod == "system" && a.Path == "@live/proc.jsonl" {
		switch m["source"] {
		case "version", "uptime", "loadavg", "sys/kernel/random/boot_id":
			m["observation"] = m["value"]
		}
	}
	e.Action = d.Clip(d.Safe(m["action"]), 100)
	for _, k := range strings.Fields("ip client_transport pg_phase user method endpoint status bytes agent forwarded request_id app container engine audit database pid ppid destination local bytes_out protocol socket_state exe state uid threads fds sockets name image imageid digest sha256 auth file time_basis parse_warning check_id start_ticks source created object attribute operation outcome outcome_note authentication authorization policy_status sqlstate connection transaction audit_kind audit_class audit_statement_id audit_sub_id statement_count sql_shape query_pattern sql_target ddl_kind ddl_target object_policy impact_basis rows_examined duration_ms rows row_metric rows_affected affected_rows table_rows_before inode vmrss cpu_percent forks_per_sec user_ticks system_ticks cgroup boot_id observation group members") {
		if v := m[k]; v != "" {
			e.Fields[k] = d.Safe(v)
			if (k == "sha256" || k == "container") && validHash.MatchString(v) || k == "digest" && strings.HasPrefix(v, "sha256:") && validHash.MatchString(v[7:]) {
				e.Fields[k] = strings.ToLower(v)
			}
		}
	}
	// Some 32-hex request IDs contain long decimal runs. Preserve masking
	// in the report and compare only a domain-separated token for those IDs.
	if id := m["request_id"]; generatedID.MatchString(id) && usableID(id) && e.Fields["request_id"] != id {
		e.Fields["request_token"] = Session("hex-trace:" + id)
	}
	if v := m["session_id"]; usableID(v) {
		// Numeric DB session identifiers and backend process IDs are local.
		_, err := strconv.ParseUint(v, 10, 64)
		if mod != "database" || (!mapped && err != nil && m["engine"] != "PostgreSQL" && m["engine"] != "Oracle") {
			e.Fields["session"] = Session(v)
		}
	}
	if mod == "database" {
		if v := m["session_id"]; usableID(v) {
			e.Fields["db_session"] = Session("session:" + v)
		} else if v = m["connection"]; usableID(v) {
			e.Fields["db_session"] = Session("connection:" + v)
		}
		if v := m["application_session_id"]; usableID(v) {
			e.Fields["session"] = Session(v)
		}
		if m["engine"] == "Redis" && (m["cmd"] != "" || m["command"] != "") {
			e.Action = d.Clip(d.Safe(m["text"]), 80)
		}
	}
	e.Parsed = m["parse_warning"] == "" && (e.Time != "" || e.Action != "" || len(e.Hits) > 0 || m["method"] != "" || m["pid"] != "" || m["statement"] != "")
	if !mapped && mod == "database" && m["engine"] == "PostgreSQL" && e.Parsed && strings.HasPrefix(strings.TrimSpace(s), "{") {
		e.pgRecord(m, s)
	}
	return e
}
func usableID(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "-", "0", "null", "unknown", "undefined", "redacted", "[redacted]", "none", "default", "missing", "anonymous", "n/a":
		return false
	}
	return len(v) <= 512 && strings.Trim(v, "0- ") != "" && !strings.ContainsAny(v, "\n\r\x00")
}

func Session(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))[:24] }
