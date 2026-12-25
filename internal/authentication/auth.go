package authentication

import (
	"net/netip"
	"piperroot/configs"
	d "piperroot/internal/detection"
	"regexp"
	"slices"
	"strings"
)

var session = regexp.MustCompile(`session (opened|closed) for user ([^ (]+)`)

func Parse(p, s string, m map[string]string) {
	if v := session.FindStringSubmatch(s); v != nil {
		m["action"] = "session." + v[1]
		m["user"] = v[2]
	}
	if strings.HasSuffix(p, "passwd") && !strings.HasPrefix(s, "root:") {
		m["nonroot"] = s
	}
	if strings.Contains(p, "authorized_keys") && !strings.HasPrefix(strings.TrimSpace(s), "#") {
		m["key"] = s
	}
}
func Group(s string, m map[string]string) []d.Rule {
	v := strings.SplitN(s, ":", 4)
	if len(v) != 4 {
		return nil
	}
	m["action"] = "group.inventory"
	m["group"] = v[0]
	if strings.TrimSpace(v[3]) == "" {
		return nil
	}
	switch v[0] {
	case "root", "sudo", "wheel", "docker", "lxd", "disk", "shadow", "adm":
		m["members"] = v[3]
		return []d.Rule{d.Signal("AUTH.group", "Authentication", "LOW", "High", "Explicit membership in a privileged or sensitive group", "Expected service or administration access", "Compare group membership and primary GIDs with the approved identity inventory")}
	}
	return nil
}
func Trusted(c configs.Config, m map[string]string, ts string) bool {
	if len(c.TrustedUsers)+len(c.TrustedIPs)+len(c.Maintenance) == 0 {
		return false
	}
	if len(c.TrustedUsers) > 0 && !slices.Contains(c.TrustedUsers, m["user"]) {
		return false
	}
	if len(c.TrustedIPs) > 0 {
		ip, e := netip.ParseAddr(m["ip"])
		if e != nil {
			return false
		}
		ok := false
		for _, s := range c.TrustedIPs {
			p, e := netip.ParsePrefix(s)
			if s == ip.String() || e == nil && p.Contains(ip) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.Maintenance) == 0 {
		return true
	}
	if len(ts) < 16 {
		return false
	}
	t := ts[11:16]
	for _, w := range c.Maintenance {
		if len(w) != 11 {
			continue
		}
		a, b := w[:5], w[6:]
		if a <= b && a <= t && t < b || a > b && (a <= t || t < b) {
			return true
		}
	}
	return false
}
