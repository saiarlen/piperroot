package authentication

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Login decisions require a supported source, producer and complete message.
// A quoted message in an application or a sudo command is not a login.
var sshSource = regexp.MustCompile(`^(?:auth\.log|secure|messages|syslog|sshd(?:\.log)?|(?:system[.-])?journal(?:ctl)?(?:\.log)?)(?:\.jsonl?|\.ndjson)?(?:[.-][0-9]+|[-.]\d{4}-\d{2}-\d{2})?$`)
var sshLine = regexp.MustCompile(`^(?:<[0-9]{1,3}>)?([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?|[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) (?:([a-zA-Z0-9_.:-]{1,253}) )?(sshd(?:-session|-auth)?)\[([1-9][0-9]{0,9})\]: (.+)$`)
var sshDecision = regexp.MustCompile(`^(Accepted|Failed) (publickey|password|none|keyboard-interactive(?:/pam)?|gssapi-with-mic|hostbased) for (invalid user )?([^\s\x00-\x1f\x7f]{1,128}) from ([0-9A-Fa-f.:]{2,45})(?: port ([0-9]{1,5}))?(?: ssh[12](?:: ([A-Z0-9_-]{2,32}) SHA256:([a-zA-Z0-9+/]{43}))?)?(?: \[preauth\])?$`)
var sshHost = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,253}$`)
var bootID = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

type SSHLogin struct {
	Timestamp, Action string
	Fields            map[string]string
}

type journalFields map[string]json.RawMessage

func (j journalFields) value(k string) string {
	var v string
	if json.Unmarshal(j[k], &v) != nil {
		return ""
	}
	return v
}
func daemon(s string) bool { return s == "sshd" || s == "sshd-session" || s == "sshd-auth" }
func number(s string, bits int) bool {
	n, err := strconv.ParseUint(s, 10, bits)
	return err == nil && n > 0 && s[0] != '0'
}

// ParseSSH runs after duplicate JSON keys have been rejected. Only fields
// in the supported envelope may supply the user, time or peer.
func ParseSSH(name, raw string) (SSHLogin, bool) {
	if !sshSource.MatchString(strings.TrimSuffix(path.Base(name), ".gz")) {
		return SSHLogin{}, false
	}
	bad := func() (SSHLogin, bool) {
		return SSHLogin{Action: "unparsed", Fields: map[string]string{"parse_warning": "invalid or unsupported SSH login record"}}, true
	}
	var stamp, host, boot, pid, producer, msg string
	format := "syslog"
	if strings.HasPrefix(strings.TrimSpace(raw), "{") {
		var row journalFields
		if json.Unmarshal([]byte(raw), &row) != nil {
			return SSHLogin{}, false
		}
		producer = row.value("_COMM")
		if !daemon(producer) && !daemon(row.value("SYSLOG_IDENTIFIER")) && !daemon(path.Base(row.value("_EXE"))) {
			return SSHLogin{}, false
		}
		msg = row.value("MESSAGE")
		if row["MESSAGE"] != nil && msg == "" {
			return bad()
		}
		if !decision(msg) {
			return SSHLogin{}, false
		}
		stamp, pid, host, boot = row.value("__REALTIME_TIMESTAMP"), row.value("_PID"), row.value("_HOSTNAME"), row.value("_BOOT_ID")
		exe := row.value("_EXE")
		if !daemon(producer) || !number(pid, 31) || !sshHost.MatchString(host) || len(stamp) != 16 || !number(stamp, 63) ||
			row["_BOOT_ID"] != nil && !bootID.MatchString(boot) ||
			row["_EXE"] != nil && (!strings.HasPrefix(exe, "/") || path.Base(exe) != producer) ||
			row["SYSLOG_PID"] != nil && row.value("SYSLOG_PID") != pid ||
			row["SYSLOG_IDENTIFIER"] != nil && !daemon(row.value("SYSLOG_IDENTIFIER")) {
			return bad()
		}
		format = "journal"
	} else {
		v := sshLine.FindStringSubmatch(raw)
		if v == nil {
			if strings.Contains(raw, "sshd") && (strings.Contains(raw, "]: Accepted ") || strings.Contains(raw, "]: Failed ")) {
				return bad()
			}
			return SSHLogin{}, false
		}
		stamp, host, producer, pid, msg = v[1], v[2], v[3], v[4], v[5]
		if !decision(msg) {
			return SSHLogin{}, false
		}
		if !number(pid, 31) {
			return bad()
		}
		if stamp[0] >= '0' && stamp[0] <= '9' {
			normalized := stamp[:10] + "T" + stamp[11:]
			if _, err := time.Parse(time.RFC3339Nano, normalized); err != nil {
				if _, err = time.Parse("2006-01-02T15:04:05", normalized); err != nil {
					return bad()
				}
			}
		}
	}
	parts := sshDecision.FindStringSubmatch(msg)
	if parts == nil {
		return bad()
	}
	addr, err := netip.ParseAddr(parts[5])
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() || parts[6] != "" && !number(parts[6], 16) {
		return bad()
	}
	if parts[1] == "Accepted" && (parts[3] != "" || strings.HasSuffix(msg, " [preauth]")) {
		return bad()
	}
	m := map[string]string{"user": parts[4], "ip": addr.Unmap().String(), "auth": parts[2], "pid": pid, "ssh_daemon": producer, "log_format": format}
	if host != "" {
		m["ssh_host"] = strings.ToLower(host)
	}
	if boot != "" {
		m["boot_id"] = strings.ToLower(boot)
	}
	if parts[6] != "" {
		m["client_port"] = parts[6]
	}
	if parts[3] != "" {
		m["invalid_user"] = "true"
	}
	if parts[8] != "" {
		if parts[2] != "publickey" {
			return bad()
		}
		b, err := base64.RawStdEncoding.Strict().DecodeString(parts[8])
		if err != nil || len(b) != sha256.Size {
			return bad()
		}
		// Retain a comparison token only, never the reported fingerprint.
		sum := sha256.Sum256(append([]byte("openssh-publickey\x00"), b...))
		m["ssh_key_id"], m["ssh_key_type"] = hex.EncodeToString(sum[:]), parts[7]
	}
	return SSHLogin{Timestamp: stamp, Action: "ssh." + strings.ToLower(parts[1]), Fields: m}, true
}
func decision(msg string) bool {
	return strings.HasPrefix(msg, "Accepted ") || strings.HasPrefix(msg, "Failed ")
}
