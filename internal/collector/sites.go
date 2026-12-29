package collector

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"piperroot/discovery"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
)

type SiteScan struct {
	Dry, ReportOnly bool
	Preview         func([]*discovery.Site, []FileCheck)
}

var siteDatabaseLogs = []string{
	"var/log/mysql", "var/log/mariadb", "var/log/mysql.log", "var/log/mysqld.log", "var/log/mariadb.log",
}

func (a *acquisition) open(name string, directory bool) (*os.File, error) {
	if a.home != nil {
		if name == "home" {
			return ev.OpenBelow(a.home, ".", directory)
		}
		if local, ok := strings.CutPrefix(name, "home/"); ok {
			return ev.OpenBelow(a.home, local, directory)
		}
	}
	return ev.Open(a.Root, name, directory)
}

func webRoot(name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) >= 3 && parts[0] == "home" {
		return !strings.HasPrefix(parts[1], ".") && !strings.HasPrefix(parts[2], ".")
	}
	return strings.HasPrefix(name, "var/www/") || strings.HasPrefix(name, "srv/") ||
		strings.HasPrefix(name, "opt/") || within(name, "usr/share/nginx/html") || within(name, "usr/share/nginx/www")
}

func siteLogPath(name string) bool {
	base := discovery.LogBase(name)
	return autoLog(base) || webRoot(base) && strings.HasSuffix(base, ".log")
}

func (a *acquisition) checkSiteFile(name string) FileCheck {
	result := FileCheck{Path: name}
	if reason := a.restricted(name); reason != "" {
		result.Status = reason
		return result
	}
	f, err := a.open(name, false)
	if err != nil {
		result.Status = unavailable(err)
		return result
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !singleLink(info) {
		result.Status = "unsafe or unavailable"
		return result
	}
	result.Bytes = info.Size()
	switch {
	case result.Bytes == 0:
		result.Status = "empty"
	case result.Bytes > a.Config.MaxFile:
		result.Status = "file size limit"
	default:
		result.Status = "available"
	}
	return result
}

func (a *acquisition) collectSites() error {
	if err := a.captureSiteIncludes(); err != nil {
		return err
	}
	sites, warnings := discovery.NginxSites(&a.nginxTree, a.siteSnapshot)
	a.siteSnapshot = nil
	if len(warnings) > 0 {
		a.data.Partial = true
		a.data.Warnings = append(a.data.Warnings, warnings...)
	}
	if len(sites) == 0 {
		a.data.Warnings = append(a.data.Warnings, "No configured Nginx sites could be identified.")
		a.data.Partial = true
	}
	a.discovered = true
	var checks []FileCheck
	checked := make(map[string]bool)
	for _, site := range sites {
		for _, log := range site.Logs {
			name := strings.TrimPrefix(log, "/")
			if checked[name] {
				continue
			}
			checked[name] = true
			if !siteLogPath(name) {
				checks = append(checks, FileCheck{Path: name, Status: "outside site log locations"})
				continue
			}
			checks = append(checks, a.checkSiteFile(name))
		}
	}
	for _, name := range siteDatabaseLogs {
		if info, err := a.root.Lstat(name); err == nil {
			if info.IsDir() {
				status := "unavailable"
				if a.restricted(name) == "" {
					if f, err := a.open(name, true); err == nil {
						f.Close()
						status = "available"
					}
				}
				checks = append(checks, FileCheck{Path: name, Status: status})
			} else {
				checks = append(checks, a.checkSiteFile(name))
			}
		}
	}
	if a.Sites.Preview != nil {
		a.Sites.Preview(sites, checks)
	}

	// Read site configuration for database names in either mode. The dry scan
	// holds its catalog in temporary private storage and never copies request logs.
	for _, site := range sites {
		a.stage = "Checking " + site.Name
		if a.Progress != nil {
			a.Progress(a.stage, int64(a.data.Files), int64(a.data.Entries), a.data.Bytes)
		}
		for _, root := range site.Roots {
			name := strings.TrimPrefix(root, "/")
			if !webRoot(name) {
				continue
			}
			for _, folder := range []string{name, path.Dir(name)} {
				if !webRoot(folder) {
					continue
				}
				for _, hint := range []string{".env", "wp-config.php", "composer.json", "package.json", "requirements.txt", "artisan"} {
					p := path.Join(folder, hint)
					check := a.checkSiteFile(p)
					if check.Status == "available" && check.Bytes <= 1<<20 {
						if err := a.visit(p); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	if a.Sites.Dry {
		return nil
	}
	a.deferContent = a.Sites.ReportOnly
	for _, site := range sites {
		a.stage = "Checking " + site.Name
		for _, log := range site.Logs {
			name := strings.TrimPrefix(log, "/")
			if siteLogPath(name) {
				if err := a.siteLog(name); err != nil {
					return err
				}
			} else if !a.seen[name] {
				a.seen[name] = true
				if err := a.record(ev.Artifact{Path: name, Issue: "outside site log locations"}); err != nil {
					return err
				}
			}
		}
	}
	a.stage = "Checking database logs"
	for _, name := range siteDatabaseLogs {
		if _, err := a.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		a.data.Scope = append(a.data.Scope, name)
		if err := a.visit(name); err != nil {
			return err
		}
	}
	a.stage = "Checking site files"
	for _, site := range sites {
		for _, root := range site.Roots {
			name := strings.TrimPrefix(root, "/")
			if webRoot(name) {
				a.data.Scope = append(a.data.Scope, name)
				if err := a.visit(name); err != nil {
					return err
				}
			} else if !a.seen[name] {
				a.seen[name] = true
				if err := a.record(ev.Artifact{Path: name, Issue: "outside site file locations"}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Only active links and includes can extend the acquisition beyond /etc/nginx.
// The paths go through the same mount and no-symlink checks as other evidence.
func (a *acquisition) captureSiteIncludes() error {
	masksSeen := make(map[string]bool)
	added := 0
	for range 16 {
		_, _ = a.nginxTree.Resolve()
		targets, masks := a.nginxTree.Pending()
		limited := false
	masksLoop:
		for _, mask := range masks {
			if masksSeen[mask] {
				continue
			}
			masksSeen[mask] = true
			folder := path.Dir(mask)
			if a.restricted(folder) != "" {
				a.data.Partial = true
				a.data.Warnings = append(a.data.Warnings, "Nginx include directory could not be read: "+folder)
				continue
			}
			dir, err := a.open(folder, true)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					a.data.Partial = true
					a.data.Warnings = append(a.data.Warnings, "Nginx include directory could not be read: "+folder)
				}
				continue
			}
			names, err := dir.Readdirnames(nginx.MaxConfigFiles + 1)
			dir.Close()
			if len(names) > nginx.MaxConfigFiles || err != nil && !errors.Is(err, io.EOF) {
				a.data.Partial = true
				a.data.Warnings = append(a.data.Warnings, "Nginx include directory could not be enumerated within its limits: "+folder)
				continue
			}
			slices.Sort(names)
			for _, name := range names {
				p := path.Join(folder, name)
				if match, _ := nginx.MatchInclude(mask, p); match && nginx.IsHomeConfig(p) && !a.seen[p] && !slices.Contains(targets, p) {
					if len(targets)+added >= nginx.MaxConfigFiles {
						limited = true
						break masksLoop
					}
					targets = append(targets, p)
				}
			}
		}
		start := added
		for _, name := range targets {
			if a.seen[name] {
				continue
			}
			if added == nginx.MaxConfigFiles {
				limited = true
				break
			}
			a.data.Scope = append(a.data.Scope, name)
			if err := a.visitPath(name, true); err != nil {
				return err
			}
			added++
		}
		if limited {
			a.data.Partial = true
			a.data.Warnings = append(a.data.Warnings, "Nginx include file limit reached.")
			return nil
		}
		if added == start {
			return nil
		}
	}
	a.data.Partial = true
	a.data.Warnings = append(a.data.Warnings, "Nginx include depth limit reached.")
	return nil
}

func (a *acquisition) siteLog(name string) error {
	if a.seen[name] {
		return nil
	}
	a.data.Scope = append(a.data.Scope, name)
	if err := a.visitPath(name, true); err != nil {
		return err
	}
	folder, base := path.Dir(name), path.Base(name)
	if a.restricted(folder) != "" {
		return nil
	}
	dir, err := a.open(folder, true)
	if err != nil {
		return nil
	}
	defer dir.Close()
	var rotated []string
	for len(rotated) < 128 {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		names, err := dir.Readdirnames(128)
		for _, item := range names {
			suffix := strings.TrimSuffix(strings.TrimPrefix(item, base), ".gz")
			if !strings.HasPrefix(item, base) || suffix == "" || !strings.ContainsAny(suffix[:1], ".-") {
				continue
			}
			digits := strings.Trim(suffix, ".-")
			if digits != "" && strings.IndexFunc(digits, func(r rune) bool { return (r < '0' || r > '9') && r != '-' }) == -1 {
				rotated = append(rotated, path.Join(folder, item))
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("list rotated site logs: %w", err)
		}
	}
	if len(rotated) >= 128 {
		a.data.Warnings = append(a.data.Warnings, "Rotation limit reached for "+name)
		a.data.Partial = true
		rotated = rotated[:128]
	}
	slices.Sort(rotated)
	for _, p := range rotated {
		a.data.Scope = append(a.data.Scope, p)
		if err := a.visitPath(p, true); err != nil {
			return err
		}
	}
	return nil
}
