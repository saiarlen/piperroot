package analysis

import (
	"fmt"
	"piperroot/internal/nginx"
)

// One entry per scope and configured destination, bounded by discovery.
// Content can be incomplete. Coverage.Issue and parser counts still apply.
type NginxCoverage struct {
	Destinations, WithCurrentContent, RotationsOnly, WithoutContent, UnresolvedFormats int
}
type nginxKey struct{ scope, path string }
type nginxInventoryState struct {
	formats nginx.Formats
	content map[nginxKey]bool
}

func nginxInventory(formats nginx.Formats) nginxInventoryState {
	return nginxInventoryState{formats, map[nginxKey]bool{}}
}
func (s nginxInventoryState) observe(p, scope string) {
	if len(s.formats) == 0 {
		return
	}
	if base, _, ok := s.formats.Source(p, scope); ok {
		key := nginxKey{scope, base}
		s.content[key] = s.content[key] || base == p
	}
}
func (s nginxInventoryState) summarize(summary *Summary) {
	var c NginxCoverage
	for scope, bindings := range s.formats {
		for base, b := range bindings {
			c.Destinations++
			if b.Format == nil {
				c.UnresolvedFormats++
			}
			current, found := s.content[nginxKey{scope, base}]
			switch {
			case current:
				c.WithCurrentContent++
			case found:
				c.RotationsOnly++
			default:
				c.WithoutContent++
			}
		}
	}
	if c.Destinations == 0 {
		return
	}
	summary.Nginx = &c
	if c.WithoutContent+c.RotationsOnly != 0 {
		summary.Warnings = append(summary.Warnings, fmt.Sprintf("Of %d configured Nginx destinations, %d have only rotated content and %d have no captured content. Check scope, permissions and rotation.", c.Destinations, c.RotationsOnly, c.WithoutContent))
	}
}
