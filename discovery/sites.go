package discovery

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
)

var domain = regexp.MustCompile(`^(?:\*\.)?[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}$`)

func literal(p string) bool {
	return len(p) > 1 && len(p) <= 1024 && strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "$*?{}\x00\r\n") && path.Clean(p) == p
}
func (s *scan) site(name, config string) *Site {
	if existing := s.byName[name]; existing != nil {
		return existing
	}
	if len(s.Sites) >= 2048 {
		s.warn("Application inventory limited to 2048 entries")
		return nil
	}
	a := &Site{Name: name, Config: config}
	s.Sites = append(s.Sites, a)
	s.byName[name] = a
	return a
}

func (s *scan) virtualHost(p string, block, inherited [][]string) {
	header := block[0]
	if header[0] == "upstream" && len(header) == 2 {
		for _, v := range block[1:] {
			if v[0] == "server" && !slices.Contains(v[2:], "down") {
				if addr := localEndpoint(v[1]); addr != "" {
					s.upstreams[header[1]] = append(s.upstreams[header[1]], addr)
				}
			}
		}
		return
	}
	var names []string
	for _, v := range block[1:] {
		if v[0] == "server_name" {
			for _, name := range v[1:] {
				if domain.MatchString(name) {
					add(&names, strings.ToLower(name))
				}
			}
		}
	}
	if len(names) == 0 {
		return
	}
	a := s.site(names[0], p)
	if a == nil {
		return
	}
	for _, name := range names[1:] {
		add(&a.Aliases, name)
	}
	for _, v := range block[1:] {
		arg := strings.TrimSuffix(v[1], "/")
		switch v[0] {
		case "root", "alias":
			if literal(arg) {
				add(&a.Roots, arg)
			} else {
				s.warn("Unresolved document root in " + p)
			}
		case "access_log", "error_log":
			s.siteLog(a, v, false)
		case "fastcgi_pass", "proxy_pass", "uwsgi_pass", "grpc_pass":
			if v[0] == "fastcgi_pass" && strings.Contains(arg, "php") {
				add(&a.Stacks, "PHP-FPM")
			}
			if addr := localEndpoint(arg); addr != "" {
				add(&a.Backends, addr)
				continue
			}
			_, host, ok := strings.Cut(arg, "://")
			if !ok {
				host = arg
			}
			host, _, _ = strings.Cut(host, "/")
			if identifier.MatchString(host) {
				add(&a.Backends, host)
			}
		}
	}
	for _, log := range inherited {
		s.siteLog(a, log, true)
	}
}

func (s *scan) siteLog(site *Site, args []string, inherited bool) {
	name := args[1]
	access := args[0] == "access_log"
	if access && len(args) > 2 && args[2] == "bytes" && strings.HasSuffix(name, ".bytes") {
		return
	}
	if !literal(name) {
		if name != "off" {
			s.warn("Unresolved log path in " + site.Config)
		}
		return
	}
	add(&site.Logs, name)
	if access {
		add(&site.AccessLogs, name)
	}
	if inherited {
		add(&site.InheritedLogs, name)
	}
}

func (s *scan) apache(p, raw string) {
	var block [][]string
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		key := strings.ToLower(f[0])
		if key == "<virtualhost" {
			block = [][]string{{"server"}}
			continue
		}
		if block == nil {
			continue
		}
		if key == "</virtualhost>" {
			s.virtualHost(p, block, nil)
			block = nil
			continue
		}
		if len(f) < 2 {
			continue
		}
		switch key {
		case "servername", "serveralias":
			block = append(block, append([]string{"server_name"}, f[1:]...))
		case "documentroot":
			block = append(block, []string{"root", strings.Trim(f[1], "\"")})
		case "customlog":
			log := []string{"access_log", strings.Trim(f[1], "\"")}
			if len(f) > 2 {
				log = append(log, strings.Trim(f[2], "\""))
			}
			block = append(block, log)
		case "errorlog":
			block = append(block, []string{"error_log", strings.Trim(f[1], "\"")})
		case "proxypass":
			if len(f) > 2 {
				block = append(block, []string{"proxy_pass", f[2]})
			}
		}
	}
}

func (s *scan) attach(a *Site, root string) {
	claim(s.paths, root, a.Name)
	info := s.projects[root]
	if info == nil {
		return
	}
	add(&a.Stacks, info.stack)
	if info.conflict {
		s.warn("Unresolved database configuration for " + a.Name)
		return
	}
	if info.engine != "" && info.db != "" {
		key := info.engine + "/" + info.db
		if info.remote {
			add(&a.Databases, key+" (external or unresolved host)")
			return
		}
		claim(s.databases, key, a.Name)
		add(&a.Databases, key)
	}
}

func (s *scan) backendTargets(backend string) []string {
	if targets := s.upstreams[backend]; len(targets) != 0 {
		return targets
	}
	return []string{backend}
}

// A shared listener can identify an app directory when its workers agree on
// the local directory. It still cannot establish ownership by a single PID.
func (s *scan) backendSources() {
	for _, site := range s.Sites {
		for _, backend := range site.Backends {
			for _, target := range s.backendTargets(backend) {
				owners, listening := s.listeners[target]
				complete := s.tables["unix"]
				if addr, err := netip.ParseAddrPort(target); err == nil {
					all := netip.IPv6Unspecified()
					complete = s.tables["tcp6"]
					if addr.Addr().Is4() {
						all = netip.IPv4Unspecified()
						complete = complete && s.tables["tcp"]
					}
					if !listening {
						owners, listening = s.listeners[netip.AddrPortFrom(all, addr.Port()).String()]
					}
					if !listening && addr.Addr().Is4() {
						// The socket table cannot settle dual-stack wildcard
						// behavior or which address localhost resolved to.
						for _, ip := range []netip.Addr{netip.IPv6Unspecified(), netip.IPv6Loopback()} {
							if _, possible := s.listeners[netip.AddrPortFrom(ip, addr.Port()).String()]; possible {
								complete = false
							}
						}
					}
				} else if !strings.HasPrefix(target, "unix:") {
					continue
				}
				if !listening && complete {
					add(&site.OfflineBackends, target)
					continue
				}
				if !s.attachBackend(site, owners) {
					add(&site.UnresolvedBackends, target)
				}
			}
		}
	}
}

func (s *scan) attachBackend(site *Site, owners []string) bool {
	if len(owners) == 0 {
		return false
	}
	var dir string
	for i, pid := range owners {
		proc := s.processes[pid]
		if proc == nil || !proc.localSources || i > 0 && proc.Directory != dir {
			return false
		}
		dir = proc.Directory
	}
	folderKnown := literal(dir)
	if folderKnown {
		add(&site.Roots, dir)
	}
	for _, pid := range owners {
		for _, log := range s.processes[pid].logs {
			if literal(log) && len(site.Logs) < 128 {
				add(&site.Logs, log)
			}
		}
	}
	return folderKnown
}

func (s *scan) connect() {
	seenUnits := map[string]bool{}
	for _, svc := range s.Services {
		if svc.Unit != "" {
			seenUnits[svc.Unit] = true
		}
		if svc.Directory == "" {
			svc.Directory = s.units[svc.Unit]
		}
	}
	for unit, root := range s.units {
		if !seenUnits[unit] {
			s.Services = append(s.Services, &Service{Unit: unit, Name: unit, Directory: root})
		}
	}
	for _, a := range s.Sites {
		for _, log := range a.Logs {
			claim(s.logs, log, a.Name)
			if slices.Contains(a.InheritedLogs, log) {
				s.logs[log] = ""
			}
		}
		for _, root := range a.Roots {
			s.attach(a, root)
			// A site account may host multiple domains. A shared log directory
			// loses its owner on the second claim. Exact paths take precedence.
			if home, _, ok := strings.Cut(root, "/htdocs/"); ok && strings.HasPrefix(home, "/home/") && path.Dir(home) == "/home" {
				claim(s.paths, home+"/logs", a.Name)
			}
			if path.Base(root) == "public" || path.Base(root) == "dist" || path.Base(root) == "build" {
				parent := path.Dir(root)
				if s.projects[parent] != nil {
					s.attach(a, parent)
				}
			}
		}
		for _, backend := range a.Backends {
			for _, target := range s.backendTargets(backend) {
				pid, ok := s.sockets[target]
				if !ok && !strings.HasPrefix(target, "unix:") {
					addr, err := netip.ParseAddrPort(target)
					if err != nil {
						continue
					}
					all := netip.IPv4Unspecified()
					if addr.Addr().Is6() {
						all = netip.IPv6Unspecified()
					}
					pid = s.sockets[netip.AddrPortFrom(all, addr.Port()).String()]
				}
				if pid == "" {
					s.warn("Missing or shared listener for " + a.Name + " (" + target + ")")
				}
				if proc := s.processes[pid]; proc != nil {
					claim(s.pids, pid, a.Name)
					if s.projects[proc.Directory] != nil {
						add(&a.Roots, proc.Directory)
						s.attach(a, proc.Directory)
					}
					switch proc.Name {
					case "node":
						add(&a.Stacks, "Node.js")
					case "python", "python3", "gunicorn", "uvicorn":
						add(&a.Stacks, "Python")
					case "ruby", "puma", "unicorn":
						add(&a.Stacks, "Ruby")
					case "java":
						add(&a.Stacks, "Java")
					case "dotnet":
						add(&a.Stacks, ".NET")
					}
				}
			}
		}
	}
	var roots []string
	for root, proj := range s.projects {
		if _, ok := s.paths[root]; !ok && proj.stack != "" && literal(root) {
			roots = append(roots, root)
		}
	}
	slices.Sort(roots)
	for _, root := range roots {
		a := s.site(root, "project files")
		if a == nil {
			break
		}
		add(&a.Roots, root)
		s.attach(a, root)
	}
	for _, p := range s.Services {
		if p.PID != "" && s.paths[p.Directory] != "" {
			claim(s.pids, p.PID, s.paths[p.Directory])
		}
	}
	for pid, name := range s.pids {
		if name != "" {
			add(&s.byName[name].PIDs, pid)
		}
	}
	for _, a := range s.Sites {
		slices.Sort(a.PIDs)
		if len(a.Stacks) == 0 {
			s.warn("Application stack unresolved for " + a.Name)
		}
		slices.Sort(a.Roots)
		slices.Sort(a.Stacks)
		for _, log := range a.Logs {
			if s.logs[log] == "" {
				if s.logHosts[log] == nil {
					s.logHosts[log] = make(map[string]string)
					s.warn("Shared log " + log)
				}
				claim(s.logHosts[log], a.Name, a.Name)
				for _, alias := range a.Aliases {
					claim(s.logHosts[log], alias, a.Name)
				}
			}
		}
	}
	slices.SortFunc(s.Sites, func(a, b *Site) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(s.Services, func(a, b *Service) int { return strings.Compare(a.Name+a.PID, b.Name+b.PID) })
}
