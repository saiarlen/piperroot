package containers

import (
	"path"
	"strings"
)

func Identify(p string, m map[string]string) bool {
	if strings.Contains(p, "/containers/") {
		if m["container"] == "" {
			m["container"] = path.Base(path.Dir(p))
		}
		return true
	}
	return strings.Contains(p, "docker") || strings.Contains(p, "compose.y") || strings.Contains(p, "containerd") || m["container"] != ""
}
