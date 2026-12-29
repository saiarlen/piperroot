// Package discovery derives an inventory from acquired files. Paths and
// upstreams in configuration are evidence, never instructions to contact a host.
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	tl "piperroot/internal/timeline"
)

type Site struct {
	Name, Config                                                        string
	Aliases, Roots, Logs, AccessLogs, Backends, Stacks, Databases, PIDs []string
	InheritedLogs, OfflineBackends, UnresolvedBackends                  []string
}
type Service struct {
	Name, PID, Executable, Directory, Unit string
	Listeners                              []string
	localSources                           bool
	logs                                   []string
}

// Database identifies a candidate by executable, never by a port alone.
func (p *Service) Database() string {
	if p.PID == "" {
		return ""
	}
	name := strings.TrimSuffix(path.Base(p.Executable), " (deleted)")
	if p.Executable == "" {
		name = p.Name
	}
	switch name {
	case "mysqld":
		return "MySQL"
	case "mariadbd":
		return "MariaDB"
	case "postgres", "postmaster":
		return "PostgreSQL"
	case "mongod", "mongos":
		return "MongoDB"
	case "sqlservr":
		return "SQL Server"
	case "oracle", "tnslsnr":
		return "Oracle"
	case "redis-server":
		return "Redis"
	}
	return ""
}

type processIdentity struct{ ticks, stamp string }

func (p processIdentity) matches(ticks, stamp string) bool {
	return p.ticks == ticks && (stamp == "" || p.stamp == "" || stamp == p.stamp)
}

type Inventory struct {
	identities                   map[string]processIdentity
	OS, Host                     string
	Sites                        []*Site
	Services                     []*Service
	Warnings                     []string
	paths, logs, databases, pids map[string]string
	logHosts                     map[string]map[string]string
}

func add(list *[]string, value string) {
	if value != "" && !slices.Contains(*list, value) {
		*list = append(*list, value)
	}
}

func claim(m map[string]string, key, site string) {
	if prev, ok := m[key]; ok && prev != site {
		m[key] = ""
	} else {
		m[key] = site
	}
}

var rotation = regexp.MustCompile(`(?:[.-]\d+(?:-\d\d-\d\d)?)?(?:\.gz)?$`)

func LogBase(p string) string { return rotation.ReplaceAllString(p, "") }

func (i *Inventory) SiteFor(e tl.Event) string {
	if e.Source == "@live/proc.jsonl" {
		pid := e.Fields["pid"]
		if e.Module == "network" && !i.identities[pid].matches(e.Fields["start_ticks"], "") {
			return ""
		}
		return i.pids[pid]
	}
	src := "/" + strings.TrimPrefix(e.Source, "/")
	log := src
	name, ok := i.logs[log]
	if !ok {
		log = LogBase(src)
		name, ok = i.logs[log]
	}
	if ok {
		if name == "" && e.Module == "web" && strings.HasPrefix(e.Fields["log_format"], "nginx.") {
			return i.logHosts[log][strings.ToLower(e.Fields["app"])]
		}
		return name
	}
	for dir := src; dir != "/"; dir = path.Dir(dir) {
		if name, ok := i.paths[dir]; ok {
			return name
		}
	}
	if e.Module == "database" && e.Fields["database"] != "" && e.Fields["engine"] != "" {
		return i.databases[e.Fields["engine"]+"/"+e.Fields["database"]]
	}
	return ""
}

// NginxSites uses the same vhost inventory rules during planning and analysis.
func NginxSites(tree *nginx.Tree, snapshot []byte) ([]*Site, []string) {
	s := newScan(&Inventory{pids: map[string]string{}})
	s.processesFrom(snapshot)
	warnings := tree.Sites(s.virtualHost)
	s.backendSources()
	slices.SortFunc(s.Sites, func(a, b *Site) int { return strings.Compare(a.Name, b.Name) })
	return s.Sites, warnings
}

type project struct {
	stack, db, engine string
	remote, conflict  bool
}
type scan struct {
	*Inventory
	byName    map[string]*Site
	projects  map[string]*project
	upstreams map[string][]string
	processes map[string]*Service
	sockets   map[string]string
	units     map[string]string
	listeners map[string][]string
	tables    map[string]bool
}

func newScan(inv *Inventory) *scan {
	return &scan{Inventory: inv, byName: map[string]*Site{}, projects: map[string]*project{},
		upstreams: map[string][]string{}, processes: map[string]*Service{}, sockets: map[string]string{},
		units: map[string]string{}, listeners: map[string][]string{}, tables: map[string]bool{}}
}

func Discover(ctx context.Context, dir string, c ev.Case) (*Inventory, error) {
	inv := &Inventory{Host: c.Host, paths: map[string]string{}, logs: map[string]string{}, pids: map[string]string{}, databases: map[string]string{}, logHosts: map[string]map[string]string{}}
	s := newScan(inv)
	var tree nginx.Tree
	apacheAvailable := map[string]string{}
	enabled := map[string]bool{}
	budget := int64(48 << 20)
	digest, err := ev.Walk(ctx, dir, func(a ev.Artifact) error {
		if nginx.IsConfig(a.Path) {
			return tree.Capture(ctx, dir, a, c.Config)
		}
		if a.Kind == "symlink" && path.Dir(a.Path) == "etc/apache2/sites-enabled" && strings.HasSuffix(a.Path, ".conf") {
			target := a.Link
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(a.Path), target)
			}
			target = strings.TrimPrefix(target, "/")
			if path.Dir(target) == "etc/apache2/sites-available" && path.Clean(target) == target && c.Config.SourceScopes[target] == c.Config.SourceScopes[a.Path] {
				enabled["/"+target] = true
			}
			return nil
		}
		if a.Object == "" || a.Collected != a.Size || a.Issue != "" && a.Path != "@live/proc.jsonl" {
			return nil
		}
		p := "/" + a.Path
		base := path.Base(p)
		unit := strings.HasSuffix(p, ".service") && strings.Contains(p, "/systemd/system/")
		apache := strings.HasSuffix(p, ".conf") && (strings.HasPrefix(p, "/etc/apache2/") || strings.HasPrefix(p, "/etc/httpd/"))
		marker, known := markers[base]
		if known && !strings.Contains(p, "/node_modules/") && !strings.Contains(p, "/vendor/") && !strings.Contains(p, "/.cache/") && !strings.HasPrefix(p, "/usr/lib/") {
			root := path.Dir(p)
			if len(s.projects) >= 4096 {
				add(&inv.Warnings, "Project discovery limit reached")
				return nil
			}
			if s.projects[root] == nil {
				s.projects[root] = &project{}
			}
			info := s.projects[root]
			if info.stack == "" || marker == "Laravel" || marker == "WordPress" || marker == "Django" || marker == "Next.js" {
				info.stack = marker
			}
			if base != "Gemfile" && base != "pom.xml" && base != "composer.json" && base != ".env" && base != "wp-config.php" && base != "package.json" && base != "go.mod" && base != "requirements.txt" {
				return nil
			}
		} else {
			known = false
		}
		osRelease := p == "/etc/os-release" || p == "/usr/lib/os-release"
		snapshot := p == "/@live/proc.jsonl"
		if !apache && !unit && !known && !osRelease && !snapshot {
			return nil
		}
		limit := int64(1 << 20)
		if snapshot {
			limit = 32 << 20
		}
		if a.Size > limit || a.Size > budget {
			add(&inv.Warnings, "Discovery byte limit reached. Some configuration or service records were skipped.")
			return nil
		}
		budget -= a.Size
		f, err := ev.Open(dir, a.Object, false)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(ev.Reader{Ctx: ctx, R: f}, a.Size+1))
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(b)) != a.SHA256 {
			return errors.New("discovery object digest mismatch")
		}
		switch {
		case snapshot:
			return s.processesFrom(b)
		case apache:
			if path.Dir(p) == "/etc/apache2/sites-available" {
				apacheAvailable[p] = string(b)
			} else {
				s.apache(p, string(b))
			}
		case osRelease:
			inv.OS = value(string(b), "PRETTY_NAME")
		case unit:
			if _, seen := s.units[base]; !seen || strings.HasPrefix(p, "/etc/systemd/system/") {
				s.units[base] = value(string(b), "WorkingDirectory")
			}
		case known:
			s.projects[path.Dir(p)].inspect(base, string(b))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if digest != c.ManifestSHA256 {
		return nil, errors.New("manifest changed during discovery")
	}
	for _, p := range slices.Sorted(maps.Keys(enabled)) {
		if data, ok := apacheAvailable[p]; ok {
			s.apache(p, data)
		} else {
			s.warn("Missing enabled Apache configuration " + p)
		}
	}
	tree.Sites(s.virtualHost)
	s.backendSources()
	s.connect()
	return inv, nil
}

func (s *scan) warn(msg string) {
	if len(s.Warnings) < 100 {
		add(&s.Warnings, d.Safe(msg))
	}
}

var markers = map[string]string{"artisan": "Laravel", "composer.json": "PHP", "wp-config.php": "WordPress", "manage.py": "Django", "requirements.txt": "Python", "pyproject.toml": "Python", "package.json": "Node.js", "next.config.js": "Next.js", "next.config.mjs": "Next.js", "go.mod": "Go", "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "JVM", "Cargo.toml": "Rust", "Gemfile": "Ruby", "mix.exs": "Elixir", "pubspec.yaml": "Dart", "deno.json": "Deno", "bun.lock": "Bun", "appsettings.json": ".NET", ".env": ""}

func value(data, key string) string {
	for line := range strings.SplitSeq(data, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), "\"'")
		}
	}
	return ""
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

var railsGem = regexp.MustCompile(`(?m)^[ \t]*gem[ \t]+['"]rails['"]`)
var wpDefine = regexp.MustCompile(`(?m)^[ \t]*define\s*\(\s*['"](DB_NAME|DB_HOST)['"]\s*,\s*['"]([^'"\r\n]+)['"]\s*\)\s*;`)
var engines = map[string]string{"mysql": "MySQL", "mariadb": "MariaDB", "pgsql": "PostgreSQL", "postgres": "PostgreSQL", "postgresql": "PostgreSQL", "sqlsrv": "SQL Server", "sqlserver": "SQL Server", "mongodb": "MongoDB", "mongodb+srv": "MongoDB", "sqlite": "SQLite"}

// Keep only engine and schema. Never copy a connection string into the inventory.
func (p *project) databaseHint(driver, db, host string) {
	engine := engines[strings.ToLower(driver)]
	if engine == "" || !identifier.MatchString(db) {
		return
	}
	if p.engine != "" && (p.engine != engine || p.db != db) {
		p.conflict = true
		return
	}
	p.engine, p.db = engine, db
	if host == "" || strings.EqualFold(host, "localhost") || literal(host) {
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		p.remote = true
	}
}

func (p *project) inspect(file, data string) {
	switch file {
	case ".env":
		p.databaseHint(value(data, "DB_CONNECTION"), value(data, "DB_DATABASE"), value(data, "DB_HOST"))
		if raw := value(data, "DATABASE_URL"); raw != "" {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || u.Query().Has("host") || u.Query().Has("hostaddr") {
				p.conflict = true
				return
			}
			p.databaseHint(u.Scheme, strings.TrimPrefix(u.Path, "/"), u.Hostname())
		}
	case "wp-config.php":
		entries := map[string]string{}
		for _, pair := range wpDefine.FindAllStringSubmatch(data, -1) {
			if prev := entries[pair[1]]; prev != "" && prev != pair[2] {
				p.conflict = true
			}
			entries[pair[1]] = pair[2]
		}
		if entries["DB_HOST"] != "" {
			p.databaseHint("mysql", entries["DB_NAME"], entries["DB_HOST"])
		}
	case "Gemfile":
		if railsGem.MatchString(data) {
			p.stack = "Ruby on Rails"
		}
	case "pom.xml":
		if strings.Contains(data, "<groupId>org.springframework.boot</groupId>") {
			p.stack = "Spring Boot"
		}
	case "composer.json":
		var pkg struct{ Require map[string]string }
		if json.Unmarshal([]byte(data), &pkg) == nil && p.stack == "PHP" {
			if pkg.Require["laravel/framework"] != "" {
				p.stack = "Laravel"
			} else if pkg.Require["symfony/framework-bundle"] != "" {
				p.stack = "Symfony"
			}
		}
	case "package.json":
		var pkg struct{ Dependencies map[string]string }
		if json.Unmarshal([]byte(data), &pkg) == nil && p.stack == "Node.js" {
			for _, item := range [][2]string{{"next", "Next.js"}, {"express", "Express"}, {"react", "React"}} {
				if pkg.Dependencies[item[0]] != "" {
					p.stack = item[1]
					break
				}
			}
		}
	case "go.mod":
		if strings.Contains(data, "github.com/gofiber/fiber") {
			p.stack = "Go Fiber"
		}
	case "requirements.txt":
		for _, framework := range []string{"Django", "FastAPI", "Flask"} {
			if p.stack == "Python" && strings.Contains(strings.ToLower(data), strings.ToLower(framework)) {
				p.stack = framework
				break
			}
		}
	}
}

func (s *scan) processesFrom(b []byte) error {
	s.identities = make(map[string]processIdentity)
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 256<<10)
	for sc.Scan() {
		var rec struct {
			PID, Name, Exe, Cwd, Cgroup, Local, Kthread, Timestamp, Source, Protocol string
			Owners, Logs                                                             []string
			SiteLocal                                                                bool   `json:"site_local"`
			StartTicks                                                               string `json:"start_ticks"`
			State                                                                    string `json:"socket_state"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			s.warn("Malformed process record")
			continue
		}
		if rec.Source == "listener_table" {
			s.tables[rec.Protocol] = true
			continue
		}
		if _, err := strconv.ParseUint(rec.PID, 10, 32); err != nil {
			if rec.State == "" {
				continue
			}
			rec.PID = ""
		}
		if rec.State != "" {
			if rec.State == "0A" {
				addr := ""
				if x, err := netip.ParseAddrPort(rec.Local); err == nil {
					addr = netip.AddrPortFrom(x.Addr().Unmap(), x.Port()).String()
				} else if strings.HasPrefix(rec.Local, "unix:") && literal(strings.TrimPrefix(rec.Local, "unix:")) {
					addr = rec.Local
				}
				if addr != "" {
					if proc := s.processes[rec.PID]; proc != nil && s.identities[rec.PID].matches(rec.StartTicks, rec.Timestamp) {
						add(&proc.Listeners, addr)
					} else {
						if rec.PID != "" {
							s.warn("Unverified listener owner for " + addr)
						}
						rec.PID = ""
					}
					claim(s.sockets, addr, rec.PID)
					owners := rec.Owners
					if rec.PID != "" {
						owners = []string{rec.PID}
					}
					if _, duplicate := s.listeners[addr]; duplicate {
						owners = nil
					}
					s.listeners[addr] = owners
				}
			}
			continue
		}
		if rec.Kthread == "1" || rec.Name == "" && rec.Exe == "" {
			continue
		}
		if prev, seen := s.processes[rec.PID]; seen {
			if prev != nil {
				prev.Listeners = nil
			}
			s.processes[rec.PID] = nil
			s.pids[rec.PID] = ""
			s.warn("Ambiguous process ID " + rec.PID)
			continue
		}
		if rec.StartTicks != "" {
			if _, err := strconv.ParseUint(rec.StartTicks, 10, 64); err != nil {
				s.warn("Invalid process start time for " + rec.PID)
				continue
			}
		}
		s.identities[rec.PID] = processIdentity{rec.StartTicks, rec.Timestamp}
		unit := ""
		for group := range strings.SplitSeq(rec.Cgroup, "\n") {
			_, location, ok := strings.Cut(group, ":/")
			if !ok {
				location = group
			}
			for part := range strings.SplitSeq(location, "/") {
				if strings.HasSuffix(part, ".service") {
					unit = part
					break
				}
			}
			if unit != "" {
				break
			}
		}
		svc := &Service{Name: rec.Name, PID: rec.PID, Executable: rec.Exe, Directory: rec.Cwd, Unit: unit,
			localSources: rec.SiteLocal, logs: rec.Logs}
		if svc.Name == "" {
			svc.Name = path.Base(rec.Exe)
		}
		s.processes[rec.PID] = svc
		s.Services = append(s.Services, svc)
	}
	if sc.Err() != nil {
		s.warn("Incomplete process inventory. Oversized record encountered.")
	}
	return nil
}

func localEndpoint(addr string) string {
	raw := strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	if sock, ok := strings.CutPrefix(raw, "unix:"); ok {
		sock, _, _ = strings.Cut(sock, ":")
		if literal(sock) {
			return "unix:" + sock
		}
		return ""
	}
	explicitScheme := strings.Contains(addr, "://")
	if !explicitScheme {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.User != nil {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return ""
	}
	portText := u.Port()
	if portText == "" && explicitScheme {
		switch u.Scheme {
		case "http":
			portText = "80"
		case "https":
			portText = "443"
		}
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return ""
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
}
