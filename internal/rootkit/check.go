package rootkit

import (
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strings"
)

func Inspect(a ev.Artifact) []d.Rule {
	if a.Kind == "file" && (strings.HasSuffix(a.Path, ".ko") || strings.Contains(a.Path, ".so.")) && (a.Mode&2 != 0 || strings.Contains("/"+a.Path, "/tmp/")) {
		return []d.Rule{d.Signal("ROOT.library", "Rootkit", "HIGH", "Medium", "Module or shared object in unsafe location or mode", "Temporary installer staging", "Validate against independent signed packages")}
	}
	return nil
}
