package database

import (
	"net/netip"
	"piperroot/configs"
	d "piperroot/internal/detection"
	"slices"
	"strings"
)

// A placeholder or competing identity cannot support either a positive or
// a negative account decision. SQL Server can have different session and
// effective principals. These require review or an explicit source mapping.
func policyActor(m map[string]string) bool {
	user := m["user"]
	if len(user) > 256 || strings.ContainsAny(user, "\x00\n\r") || user != strings.TrimSpace(user) {
		return false
	}
	switch strings.ToLower(user) {
	case "", "-", "unknown", "[redacted]", "redacted", "null", "undefined", "n/a", "anonymous", "missing":
		return false
	}
	for _, k := range []string{"username", "user_name", "account", "acct", "dbusername", "server_principal_name", "session_server_principal_name", "database_principal_name", "authenticateduser"} {
		if v := m[k]; v != "" && v != user {
			return false
		}
	}
	return true
}

// Policies apply only to explicit successful authentication, never as a
// mechanism for suppressing unrelated findings or guessing missing identity.
func CheckPolicy(c configs.Config, m map[string]string) []d.Rule {
	for _, p := range c.DatabasePolicies {
		if p.Database != m["database"] || p.Engine != m["engine"] {
			continue
		}
		missing := false
		mismatch := false
		if len(p.Users) > 0 {
			if !policyActor(m) {
				missing = true
			} else if !slices.Contains(p.Users, m["user"]) {
				mismatch = true
			}
		}
		if len(p.Networks) > 0 {
			addr, err := netip.ParseAddr(m["ip"])
			if err != nil {
				missing = true
			} else {
				permitted := false
				for _, n := range p.Networks {
					prefix, err := netip.ParsePrefix(n)
					if err == nil && prefix.Contains(addr.Unmap()) {
						permitted = true
						break
					}
				}
				if !permitted {
					mismatch = true
				}
			}
		}
		switch {
		case mismatch:
			m["policy_status"] = "outside configured policy"
			return []d.Rule{d.Signal("DB.accessPolicy", "Database", "MEDIUM", "Medium", "Reported login differs from the configured database account or client network policy", "New application account, proxy, NAT or outdated policy", "Confirm account, originating application, approved network and change record")}
		case missing:
			m["policy_status"] = "insufficient identity"
		default:
			m["policy_status"] = "matches configured policy"
		}
		return nil
	}
	return nil
}

// CheckObject requires explicit reported success and an exact, independently
// supplied object name agreeing with the parsed, simple SQL target.
func CheckObject(c configs.Config, m map[string]string, hits []d.Rule) []d.Rule {
	if len(c.DatabasePolicies) == 0 || m["parse_warning"] != "" || m["outcome"] != "success" || m["statement_count"] != "1" {
		return nil
	}
	target := m["sql_target"]
	if target == "" || target != m["object"] {
		return nil
	}
	for _, k := range []string{"table_name", "object_name"} {
		if m[k] != "" && target != m[k] {
			return nil
		}
	}
	for _, policy := range c.DatabasePolicies {
		if policy.Engine != m["engine"] || policy.Database != m["database"] {
			continue
		}
		for _, obj := range policy.Objects {
			if obj.Object != target {
				continue
			}
			var list []string
			var action string
			switch m["operation"] {
			case "UPDATE", "DELETE", "INSERT", "REPLACE":
				list, action = obj.Writers, "write"
			case "SELECT":
				list, action = obj.Readers, "read"
				for _, hit := range hits {
					if hit.ID == "DB.export" {
						list, action = obj.Exporters, "export"
					}
				}
			default:
				return nil
			}
			if list == nil {
				return nil
			}
			user := m["user"]
			if !policyActor(m) {
				m["object_policy"] = "insufficient identity"
				return nil
			}
			if slices.Contains(list, user) {
				m["object_policy"] = "listed " + action
				return nil
			}
			m["object_policy"] = "unlisted " + action
			return []d.Rule{d.Signal("DB.objectPolicy", "Database", "HIGH", "Medium", "Successful "+action+" reported for an account outside the supplied object policy", "Service accounts, approved maintenance or outdated policy", "Verify actor, target, grant path, change ticket and transaction outcome")}
		}
	}
	return nil
}
