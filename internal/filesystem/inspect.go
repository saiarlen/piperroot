package filesystem

import (
	"path"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"strings"
	"time"
)

func UploadPath(name string) bool {
	dir := "/" + strings.Trim(path.Dir(strings.ToLower(name)), "/") + "/"
	return strings.Contains(dir, "/upload/") || strings.Contains(dir, "/uploads/")
}

func Inspect(a ev.Artifact, head string, start time.Time) []d.Rule {
	var out []d.Rule
	add := func(id, level, why string) {
		out = append(out, d.Signal("FS."+id, "Filesystem", level, "Medium", why, "Deployment, package defaults or administrator action", "Verify owner, hash and deployment manifest offline"))
	}
	p := "/" + strings.ToLower(a.Path)
	base := path.Base(p)
	if a.Mode&0170000 == 0020000 || a.Mode&0170000 == 0060000 {
		add("device", "MEDIUM", "Device node outside excluded device tree. Content was not opened")
	}
	if a.Kind == "directory" && a.Mode&2 != 0 && a.Mode&01000 == 0 {
		add("directory", "MEDIUM", "World-writable directory without sticky bit")
	}
	if a.Kind == "symlink" {
		add("link", "LOW", "Symbolic link requires target review")
	}
	if strings.HasPrefix(base, ".") && base != "." {
		add("hidden", "INFORMATIONAL", "Hidden entry")
	}
	if a.Kind == "file" {
		elf := strings.HasPrefix(head, "\x7fELF")
		upload := UploadPath(p)
		lowerHead := strings.ToLower(head)
		php := strings.Contains(lowerHead, "<?php")
		if upload && path.Ext(p) == ".txt" {
			// A tag mentioned in ordinary uploaded text is not a script header.
			php = strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(lowerHead, "\ufeff")), "<?php")
		}
		script := strings.HasPrefix(head, "#!") || php
		completeHeader := a.Issue == "" && int64(len(head)) == a.Size
		if a.Mode&06000 != 0 {
			add("setid", "MEDIUM", "Set-ID permission present")
		}
		if a.Capability != "" {
			add("cap", "MEDIUM", "Linux file capabilities present")
		}
		if a.Mode&2 != 0 && (a.UID == 0 || strings.Contains(p, "/etc/") || a.Mode&0111 != 0) {
			add("writable", "HIGH", "World-writable privileged path or executable")
		}
		if a.Mod.After(start.Add(24 * time.Hour)) {
			add("future", "MEDIUM", "Modification time is in the future relative to collection")
		}
		webAssets := upload || strings.Contains(path.Dir(p)+"/", "/static/")
		transient := strings.Contains(p, "/tmp/") || strings.Contains(p, "/shm/")
		if (elf || script) && (webAssets || transient) && !(upload && base == "index.php" && completeHeader && silenceStub(head)) {
			add("payload", "HIGH", "Executable content in a writable or static location")
		} else if transient && !webAssets && a.Mode&0111 != 0 && !(base == ".htaccess" && completeHeader && denyAll(head)) {
			add("payload", "HIGH", "Execute permissions in a temporary location")
		}
		if (elf || script) && strings.Contains(" .png .jpg .gif .ico .css .pdf .jpeg ", " "+path.Ext(p)+" ") {
			add("mismatch", "HIGH", "Executable content under a document or asset extension")
		}
		if a.Size >= 256<<20 {
			add("large", "LOW", "Large file may contain staged data")
		}
		switch path.Ext(p) {
		case ".bak", ".dump", ".sql", ".backup", ".tar", ".zip", ".7z", ".tgz", ".rdb":
			add("archive", "LOW", "Archive, dump or backup candidate")
		}
		if strings.Contains(p, "/etc/") && a.Mod.After(start.Add(-72*time.Hour)) {
			add("config", "LOW", "Recent system configuration modification")
		}
	}
	return out
}

func silenceStub(data string) bool {
	open, comment, ok := strings.Cut(strings.TrimSpace(strings.ReplaceAll(data, "\r\n", "\n")), "\n")
	if !ok || !strings.EqualFold(strings.TrimSpace(open), "<?php") {
		return false
	}
	return strings.TrimSpace(strings.TrimSuffix(comment, "?>")) == "// Silence is golden."
}

func denyAll(data string) bool {
	switch strings.ToLower(strings.TrimSpace(data)) {
	case "deny from all", "require all denied":
		return true
	}
	return false
}
