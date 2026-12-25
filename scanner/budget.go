package scanner

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"

	"github.com/prometheus/procfs"
	"piperroot/configs"
)

func liveBudget(c *configs.Config) error {
	proc, err := procfs.NewDefaultFS()
	if err != nil {
		return err
	}
	m, err := proc.Meminfo()
	if err != nil || m.MemAvailableBytes == nil {
		return errors.New("cannot verify available memory for a live scan")
	}
	available := memoryHeadroom(os.DirFS("/"), *m.MemAvailableBytes)
	load, err := proc.LoadAvg()
	busy := err != nil || load.Load1 >= float64(runtime.NumCPU())
	return limitBudget(c, available, runtime.GOMAXPROCS(0), busy)
}

// Host MemAvailable can greatly exceed the scanner's own memory allowance.
// Check each visible cgroup v2 ancestor and retain the tightest limit.
func memoryHeadroom(root fs.FS, available uint64) uint64 {
	groups, _ := fs.ReadFile(root, "proc/self/cgroup")
	for line := range strings.SplitSeq(string(groups), "\n") {
		rel, ok := strings.CutPrefix(line, "0::/")
		if !ok {
			continue
		}
		if rel == "" || !fs.ValidPath(rel) {
			rel = "."
		}
		for ; ; rel = path.Dir(rel) {
			dir := path.Join("sys/fs/cgroup", rel)
			maximum, err := fs.ReadFile(root, dir+"/memory.max")
			if err == nil && strings.TrimSpace(string(maximum)) != "max" {
				current, err := fs.ReadFile(root, dir+"/memory.current")
				limit, e1 := strconv.ParseUint(strings.TrimSpace(string(maximum)), 10, 64)
				used, e2 := strconv.ParseUint(strings.TrimSpace(string(current)), 10, 64)
				if err != nil || e1 != nil || e2 != nil || used >= limit {
					return 0
				}
				available = min(available, limit-used)
			}
			if rel == "." {
				break
			}
		}
		break
	}
	return available
}

func limitBudget(c *configs.Config, available uint64, cpus int, busy bool) error {
	if available < 256<<20 {
		return errors.New("less than 256 MiB available for live acquisition")
	}
	c.MemoryMiB = min(c.MemoryMiB, int(available>>22))
	c.CPU = min(c.CPU, cpus)
	if busy || available < 1<<30 {
		c.CPU = 1
		c.RateMiB = min(c.RateMiB, 4)
		c.LiveEntriesPerSecond = min(c.LiveEntriesPerSecond, 64)
	}
	c.Workers = min(c.Workers, c.CPU)
	return nil
}
