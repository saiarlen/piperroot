package antiforensics

import (
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strings"
)

func Gap(reason string) d.Rule {
	return d.Signal("AF.gap", "Anti-forensics", "LOW", "Low", reason, "Retention, rotation, low activity, clock adjustments or storage pressure", "Compare rotations, remote log collectors and service health")
}
func Inspect(a ev.Artifact) []d.Rule {
	if !strings.Contains(a.Path, ".log") && !strings.Contains(a.Path, "history") {
		return nil
	}
	if a.Kind == "symlink" {
		return []d.Rule{Gap("Log or history redirects through a link")}
	}
	if a.Kind == "file" && a.Size == 0 {
		return []d.Rule{Gap("Empty log or shell history")}
	}
	return nil
}
