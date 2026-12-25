package reporting

import (
	"piperroot/configs"
	"piperroot/internal/analysis"
	d "piperroot/internal/detection"
)

func masked(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = d.Safe(s)
	}
	return out
}
func sanitize(c configs.Config) configs.Config {
	c.WorkerPolicies = nil
	c.LogSources = nil
	c.SourceScopes = nil
	c.DatabasePolicies = nil // policy identities are local to the case
	c.Paths = masked(c.Paths)
	c.Exclude = masked(c.Exclude)
	c.TrustedUsers = masked(c.TrustedUsers)
	c.TrustedIPs = masked(c.TrustedIPs)
	c.Maintenance = masked(c.Maintenance)
	return c
}
func PublicSummary(s analysis.Summary) analysis.Summary {
	c := &s.Case
	c.ID = d.Safe(c.ID)
	c.Host = d.Safe(c.Host)
	c.Operator = d.Safe(c.Operator)
	c.Root = d.Safe(c.Root)
	c.Warnings = masked(c.Warnings)
	c.Scope = masked(c.Scope)
	c.Config = sanitize(c.Config)
	s.Baseline = d.Safe(s.Baseline)
	s.Warnings = masked(s.Warnings)
	s.Settings = sanitize(s.Settings)
	return s
}
