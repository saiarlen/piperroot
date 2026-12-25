package containers

import (
	"path"
	d "piperroot/internal/detection"
	"regexp"
	"strings"
)

var label = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

// Diff accepts one line from an independently exported Docker filesystem
// change listing. These paths are labels only. Never open the named files.
func Diff(source, line string) (string, map[string]string, []d.Rule) {
	id := strings.TrimSuffix(path.Base(strings.TrimSuffix(source, ".gz")), ".docker-diff")
	code, file, ok := strings.Cut(line, " ")
	action := map[string]string{"A": "container.added", "C": "container.changed", "D": "container.deleted"}[code]
	if !ok || !label.MatchString(id) || action == "" || !strings.HasPrefix(file, "/") || path.Clean(file) != file || d.Clean(file) != file || len(file) > 4096 {
		return "unparsed", map[string]string{"parse_warning": "invalid container change record"}, nil
	}
	m := map[string]string{"container": id, "file": d.Safe(file)}
	var hits []d.Rule
	for _, prefix := range []string{"/etc/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/root/.ssh/", "/lib/", "/var/spool/cron/"} {
		if strings.HasPrefix(file, prefix) {
			hits = append(hits, d.Signal("CTR.systemChange", "Container", "MEDIUM", "Medium", "Change listing includes a system or startup path", "Package updates, generated settings or normal initialization", "Check image digest, deployment policy and an independently collected layer comparison"))
			break
		}
	}
	if code == "D" && strings.HasPrefix(file, "/var/log/") {
		hits = append(hits, d.Signal("CTR.logRemoval", "Container", "LOW", "Low", "Container change listing records a removed log path", "Rotation, startup cleanup or short-lived workloads", "Compare runtime history, retention policy and forwarded logs"))
	}
	return action, m, hits
}
