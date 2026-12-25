package persistence

import (
	"strings"
)

func Identify(p string, m map[string]string) bool {
	for _, s := range []string{"ld.so", "ld-linux", "profile", "bashrc", "zshrc", "environment", "pam.d"} {
		if strings.Contains(p, s) {
			m["loader"] = m["text"]
			return true
		}
	}
	for _, s := range []string{"cron", "systemd/", ".service", ".timer", "rc.local", "init.d/", "autostart/", "grub", "modules-load", "auditd.conf", "rsyslog.conf", "nginx.conf"} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}
