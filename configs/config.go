package configs

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"piperroot/internal/jsoncheck"
	"strings"
	"time"
	_ "time/tzdata"
)

//go:embed default.json
var defaults []byte

type ObjectPolicy struct {
	Object                      string
	Readers, Writers, Exporters []string
}
type DatabasePolicy struct {
	Objects          []ObjectPolicy `json:",omitempty"`
	Engine, Database string
	Users, Networks  []string
}
type WorkerIdentity struct {
	Executable string
	UID        *uint32
}
type WorkerPolicy struct {
	Cgroup  string
	Allowed []WorkerIdentity
}
type Config struct {
	SourceScopes                                                                                       map[string]string    `json:",omitempty"`
	ExactFiles                                                                                         bool                 `json:",omitempty"`
	LogSources                                                                                         map[string]LogSource `json:",omitempty"`
	DatabaseBurstPerMinute                                                                             int                  `json:",omitempty"`
	WorkerPolicies                                                                                     []WorkerPolicy       `json:",omitempty"`
	LiveFilesOnly                                                                                      bool                 `json:",omitempty"`
	LiveSeconds                                                                                        int                  `json:",omitempty"`
	LiveEntriesPerSecond                                                                               int                  `json:",omitempty"`
	DatabasePolicies                                                                                   []DatabasePolicy     `json:",omitempty"`
	MaxIndex                                                                                           int64
	Mode, Timezone                                                                                     string
	Workers, CPU, MemoryMiB, MaxLine, MaxEntries, WindowSeconds, FailureCount, Burst, Fanout, GapHours int
	MaxFile, MaxTotal, MaxExpanded, Reserve, RateMiB, LargeTransfer                                    int64
	TrustedUsers, TrustedIPs, Maintenance, Exclude, Paths                                              []string
	Metadata                                                                                           bool
}

func Default() Config {
	var c Config
	if err := json.Unmarshal(defaults, &c); err != nil {
		panic(err)
	}
	return c
}
func (c *Config) Load(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20))
	if e != nil {
		return e
	}
	if len(b) >= 1<<20 {
		return errors.New("config too large")
	}
	if e = jsoncheck.Check(b); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(c); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid configuration")
	}
	return nil
}

// Exclusions apply to the selected path and every parent, including when a
// file is explicitly selected or is a member of an archived evidence source.
func (c Config) Excluded(name string) bool {
	name = strings.TrimPrefix(name, "/")
	for _, pattern := range c.Exclude {
		pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, "/"), "/")
		for p := name; p != "." && p != "/" && p != ""; p = path.Dir(p) {
			if match, _ := path.Match(pattern, p); match {
				return true
			}
		}
	}
	return false
}

func (c Config) Check() error {
	if err := c.checkLogs(); err != nil {
		return err
	}
	switch c.Mode {
	case "quick", "standard", "deep", "full", "offline", "compare":
	case "targeted":
		if len(c.Paths) == 0 {
			return errors.New("targeted mode requires --path")
		}
	default:
		return errors.New("unknown mode")
	}
	if c.LiveSeconds < 0 || c.LiveSeconds > 86400 || c.LiveEntriesPerSecond < 0 || c.LiveEntriesPerSecond > 100000 {
		return errors.New("invalid live duration or entry rate")
	}
	if c.MaxIndex < 1<<20 || c.MaxIndex > 1<<46 {
		return errors.New("MaxIndex must be between 1 MiB and 64 TiB")
	}
	if c.Workers < 1 || c.Workers > 32 || c.CPU < 1 || c.CPU > 128 || c.MemoryMiB < 64 || c.MemoryMiB > 65536 || c.MaxLine < 256 || c.MaxLine > 4<<20 || c.MaxEntries < 1 || c.MaxEntries > 10000000 || c.MaxFile < 1 || c.MaxTotal < 1 || c.MaxExpanded < 1 || c.MaxExpanded > 1<<50 || c.Reserve < 0 || c.Reserve > 1<<60 || c.RateMiB < 0 || c.RateMiB > 10000 || c.WindowSeconds < 1 || c.WindowSeconds > 31536000 || c.FailureCount < 1 || c.FailureCount > 100000 || c.Fanout < 1 || c.Burst < 1 || c.LargeTransfer < 1 || c.GapHours < 1 {
		return errors.New("invalid resource or detection limit")
	}
	if c.DatabaseBurstPerMinute != 0 && (c.DatabaseBurstPerMinute < 2 || c.DatabaseBurstPerMinute > 100000) {
		return errors.New("DatabaseBurstPerMinute requires zero or 2 to 100000")
	}
	if len(c.WorkerPolicies) > 128 {
		return errors.New("too many worker policies")
	}
	groups := map[string]bool{}
	absolute := func(p string) bool {
		return path.IsAbs(p) && p != "/" && path.Clean(p) == p && len(p) <= 4096 && !strings.ContainsAny(p, "\x00\r\n")
	}
	for _, w := range c.WorkerPolicies {
		if !absolute(w.Cgroup) || groups[w.Cgroup] || len(w.Allowed) < 1 || len(w.Allowed) > 256 {
			return errors.New("invalid, duplicate or empty worker policy")
		}
		groups[w.Cgroup] = true
		for _, a := range w.Allowed {
			if !absolute(a.Executable) || a.UID == nil {
				return errors.New("worker policies need an exact executable and UID")
			}
		}
	}
	if len(c.DatabasePolicies) > 128 {
		return errors.New("too many database policies")
	}
	seen := map[[2]string]bool{}
	for _, policy := range c.DatabasePolicies {
		switch policy.Engine {
		case "SQL Server", "PostgreSQL", "MySQL", "MariaDB", "MongoDB", "Redis", "Oracle", "SQLite":
		default:
			mapped := false
			for _, source := range c.LogSources {
				if source.Module == "database" && source.Engine == policy.Engine {
					mapped = true
					break
				}
			}
			if !mapped {
				return errors.New("use a recognized or explicitly mapped database engine name")
			}
		}
		key := [2]string{policy.Engine, policy.Database}
		if seen[key] || policy.Database == "" || len(policy.Users)+len(policy.Networks)+len(policy.Objects) == 0 || len(policy.Users)+len(policy.Networks) > 256 {
			return errors.New("duplicate, empty or oversized database policy")
		}
		seen[key] = true
		if len(policy.Objects) > 128 {
			return errors.New("too many object policies")
		}
		names := map[string]bool{}
		for _, obj := range policy.Objects {
			if names[obj.Object] || len(obj.Object) > 256 || strings.TrimSpace(obj.Object) == "" || strings.ContainsAny(obj.Object, "\r\n\x00") || obj.Readers == nil && obj.Writers == nil && obj.Exporters == nil {
				return errors.New("duplicate or incomplete database object policy")
			}
			names[obj.Object] = true
			for _, list := range [][]string{obj.Readers, obj.Writers, obj.Exporters} {
				if len(list) > 256 {
					return errors.New("object policy account limit")
				}
				for _, account := range list {
					if account == "" || strings.TrimSpace(account) != account || len(account) > 256 {
						return errors.New("invalid object account")
					}
				}
			}
		}
		for _, u := range policy.Users {
			if u == "" {
				return errors.New("empty database policy account")
			}
		}
		for _, n := range policy.Networks {
			if _, err := netip.ParsePrefix(n); err != nil {
				return errors.New("expected database policy CIDR prefix")
			}
		}
	}
	for _, s := range c.TrustedIPs {
		if _, e := netip.ParsePrefix(s); e != nil {
			if _, e = netip.ParseAddr(s); e != nil {
				return e
			}
		}
	}
	for _, s := range c.Exclude {
		if _, e := path.Match(s, ""); e != nil {
			return e
		}
	}
	for _, s := range c.Maintenance {
		if _, e := time.Parse("15:04-15:04", s); e != nil || len(s) != 11 {
			return fmt.Errorf("expected UTC HH:MM-HH:MM")
		}
	}
	_, e := time.LoadLocation(c.Timezone)
	return e
}
