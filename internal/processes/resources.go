package processes

import (
	d "piperroot/internal/detection"
	"strconv"
	"strings"
)

func Check(m map[string]string) []d.Rule {
	var out []d.Rule
	for _, t := range []struct {
		k string
		n int
	}{{"threads", 512}, {"fds", 2048}, {"sockets", 512}, {"vmrss", 4194304}, {"cpu_percent", 95}, {"children", 100}, {"forks_per_sec", 200}, {"zombies", 32}} {
		s, _, _ := strings.Cut(m[t.k], " ")
		n, _ := strconv.Atoi(s)
		if n >= t.n {
			out = append(out, d.Signal("RESOURCE."+t.k, "Process", "MEDIUM", "Medium", "High "+t.k+" observed ("+strconv.Itoa(n)+")", "Busy service, worker pool or software defect", "Check parent executable, cgroup and earlier resource samples"))
		}
	}
	if strings.HasPrefix(m["state"], "Z") {
		m["action"] = "zombie"
	}
	if m["pid"] != "" && m["pid"] == m["ppid"] {
		out = append(out, d.Signal("PROC.cycle", "Process", "HIGH", "Medium", "Self-parenting process identity", "Telemetry corruption or PID reuse", "Compare independent accounting data"))
	}
	return out
}
