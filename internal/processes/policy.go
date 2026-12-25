package processes

import (
	"piperroot/configs"
	d "piperroot/internal/detection"
	"strconv"
	"strings"
)

// Compare the exact cgroup v2 path and executable/UID pairs. Do not
// combine the UID from one approval with the executable from another.
func Workers(c configs.Config, m map[string]string) []d.Rule {
	if len(c.WorkerPolicies) == 0 || m["parse_warning"] != "" || m["pid"] == "" {
		return nil
	}
	group := ""
	for _, line := range strings.Split(m["cgroup"], "\n") {
		if value, ok := strings.CutPrefix(line, "0::"); ok {
			if group != "" {
				return nil
			}
			group = value
		}
	}
	for _, p := range c.WorkerPolicies {
		if p.Cgroup != group {
			continue
		}
		uid := strings.Fields(m["uid"])
		if len(uid) == 4 {
			uid = uid[1:2]
		}
		if len(uid) != 1 || !strings.HasPrefix(m["exe"], "/") {
			m["policy_status"] = "insufficient worker identity"
			return nil
		}
		n, err := strconv.ParseUint(uid[0], 10, 32)
		if err != nil {
			m["policy_status"] = "insufficient worker identity"
			return nil
		}
		for _, a := range p.Allowed {
			if a.Executable == m["exe"] && a.UID != nil && uint32(n) == *a.UID {
				m["policy_status"] = "approved worker pair"
				return nil
			}
		}
		m["policy_status"] = "unlisted worker pair"
		return []d.Rule{d.Signal("PROC.workerPolicy", "Process", "MEDIUM", "Medium", "Executable and effective UID pair outside the supplied worker inventory", "Deployment, helper process, deleted executable or outdated policy", "Verify service identity, release hash, owner and approved change before escalation")}
	}
	return nil
}
