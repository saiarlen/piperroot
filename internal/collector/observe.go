package collector

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	ev "piperroot/internal/evidence"
	"slices"
	"strconv"
	"strings"
	"time"
)

func endpoint(s string) string {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return ""
	}
	b, e := hex.DecodeString(h)
	if e != nil || len(b) != 4 && len(b) != 16 {
		return ""
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	ip, _ := netip.AddrFromSlice(b)
	port, _ := strconv.ParseUint(p, 16, 16)
	return netip.AddrPortFrom(ip, uint16(port)).String()
}
func (a *acquisition) observe(proc string) error {
	stamp := time.Now().UTC()
	x := ev.Artifact{Path: "@live/proc.jsonl", Kind: "snapshot", Mod: stamp}
	var b bytes.Buffer
	limit := min(int64(32<<20), a.Config.MaxFile, a.Config.MaxTotal-a.data.Bytes)
	emit := func(m map[string]any) {
		m["timestamp"] = stamp
		line, _ := json.Marshal(m)
		if int64(b.Len()+len(line)+1) > limit {
			x.Issue = "snapshot size limit"
			return
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	failures := 0
	read := func(p string) string {
		f, e := os.Open(filepath.Join(proc, p))
		if e != nil {
			failures++
			return ""
		}
		defer f.Close()
		v, e := io.ReadAll(io.LimitReader(f, 16385))
		if e != nil || len(v) > 16384 {
			failures++
		}
		return strings.TrimSpace(string(v))
	}
	for _, p := range []string{"version", "uptime", "modules", "stat", "loadavg", "sys/kernel/random/boot_id", "self/mountinfo"} {
		emit(map[string]any{"source": p, "value": read(p)})
	}
	owners := map[string]string{}
	starts := map[string]string{}
	sharedOwners := map[string][]string{}
	var siteMount string
	var siteRoot os.FileInfo
	if a.Sites != nil {
		siteMount, _ = os.Readlink(filepath.Join(proc, "self/ns/mnt"))
		siteRoot, _ = os.Stat(filepath.Join(proc, "self/root"))
	}
	d, e := os.Open(proc)
	if e != nil {
		return e
	}
	defer d.Close()
	names, e := d.Readdirnames(32768)
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) == 32768 {
		failures++
	}
	statFields := func(pid string) []string {
		stat := read(pid + "/stat")
		if i := strings.LastIndexByte(stat, ')'); i >= 0 {
			fields := strings.Fields(stat[i+1:])
			if len(fields) > 19 {
				return fields
			}
		}
		return nil
	}
	for _, pid := range names {
		if a.ctx.Err() != nil {
			return a.ctx.Err()
		}
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		if x.Issue != "" {
			break
		}
		before := statFields(pid)
		var fallback os.FileInfo
		if before == nil {
			// A restricted snapshot may still expose status and descriptors.
			// Retain the gap and require the same PID directory at both ends.
			failures++
			fallback, e = os.Stat(filepath.Join(proc, pid))
			if e != nil {
				continue
			}
		}
		var inodes, deleted, logs []string
		m := map[string]any{"pid": pid, "cmd": strings.ReplaceAll(read(pid+"/cmdline"), "\x00", " "), "cgroup": read(pid + "/cgroup")}
		for l := range strings.SplitSeq(read(pid+"/status"), "\n") {
			k, v, _ := strings.Cut(l, ":")
			switch k {
			case "PPid", "State", "Name", "Threads", "Uid", "VmRSS", "CapEff", "Kthread":
				m[strings.ToLower(k)] = strings.TrimSpace(v)
			}
		}
		exe, err := os.Readlink(filepath.Join(proc, pid, "exe"))
		if err == nil {
			m["exe"] = exe
		} else if m["cmd"] != "" {
			failures++
		}
		// A kernel worker can share PID 1's working directory. It has no
		// userspace executable or command line and cannot own that application.
		if m["kthread"] != "1" && (exe != "" || m["cmd"] != "") {
			if cwd, err := os.Readlink(filepath.Join(proc, pid, "cwd")); err == nil && cwd != "/" {
				m["cwd"] = cwd
			}
		}
		local := false
		if siteRoot != nil && siteMount != "" && before != nil && m["kthread"] != "1" {
			namespace, err := os.Readlink(filepath.Join(proc, pid, "ns/mnt"))
			if err == nil && namespace == siteMount {
				root, err := os.Stat(filepath.Join(proc, pid, "root"))
				local = err == nil && os.SameFile(siteRoot, root)
			}
		}
		fd := filepath.Join(proc, pid, "fd")
		dir, err := os.Open(fd)
		if err == nil {
			fds, err := dir.Readdirnames(4096)
			// Keep this descriptor alive until its own /proc/self/fd link has
			// been resolved. Closing early makes every live collection look raced.
			if len(fds) == 4096 || err != nil && err != io.EOF {
				failures++
			}
			m["fds"] = len(fds)
			sockets := 0
			for _, n := range fds {
				if err := a.ctx.Err(); err != nil {
					dir.Close()
					return err
				}
				link, err := os.Readlink(filepath.Join(fd, n))
				if err != nil {
					failures++
					continue
				}
				if strings.HasPrefix(link, "socket:[") {
					sockets++
					inodes = append(inodes, strings.TrimSuffix(link[8:], "]"))
				}
				if strings.HasSuffix(link, " (deleted)") {
					deleted = append(deleted, link)
				}
				if local && len(logs) < 32 && strings.HasPrefix(link, "/") &&
					siteLogPath(strings.TrimPrefix(link, "/")) && !slices.Contains(logs, link) {
					for line := range strings.SplitSeq(read(pid+"/fdinfo/"+n), "\n") {
						if flags, ok := strings.CutPrefix(line, "flags:"); ok {
							mode, err := strconv.ParseUint(strings.TrimSpace(flags), 8, 64)
							if err == nil && mode&3 != 0 {
								logs = append(logs, link)
							}
							break
						}
					}
				}
			}
			dir.Close()
			m["sockets"] = sockets
		} else {
			failures++
		}
		// Publish ownership only after ruling out PID reuse during the fd walk.
		after := statFields(pid)
		if before == nil {
			current, err := os.Stat(filepath.Join(proc, pid))
			if after != nil || err != nil || !os.SameFile(fallback, current) {
				continue
			}
		} else {
			if after == nil || before[19] != after[19] {
				failures++
				continue
			}
			m["start_ticks"], starts[pid] = before[19], before[19]
			m["user_ticks"], m["system_ticks"] = before[11], before[12]
		}
		if local {
			m["site_local"] = true
			if len(logs) != 0 {
				slices.Sort(logs)
				m["logs"] = logs
			}
		}
		for _, key := range inodes {
			if other, seen := owners[key]; seen && other != pid {
				if a.Sites != nil {
					if other != "" {
						sharedOwners[key] = []string{other, pid}
					} else if group := sharedOwners[key]; len(group) > 0 && !slices.Contains(group, pid) {
						if len(group) < 32 {
							sharedOwners[key] = append(group, pid)
						} else {
							delete(sharedOwners, key)
						}
					}
				}
				owners[key] = ""
				failures++
			} else if len(owners) < 65536 {
				owners[key] = pid
			} else {
				failures++
			}
		}
		emit(m)
		for _, link := range deleted {
			emit(map[string]any{"pid": pid, "deleted_fd": link})
		}
	}
	emitSocket := func(inode string, m map[string]any) {
		if group := sharedOwners[inode]; len(group) != 0 {
			m["owners"] = group
		}
		emit(m)
	}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, e := os.Open(filepath.Join(proc, "net", proto))
		if e != nil {
			failures++
			continue
		}
		s := bufio.NewScanner(f)
		complete := s.Scan()
		for s.Scan() {
			if x.Issue != "" || a.ctx.Err() != nil {
				break
			}
			v := strings.Fields(s.Text())
			if len(v) < 10 {
				complete = false
				failures++
				continue
			}
			emitSocket(v[9], map[string]any{"pid": owners[v[9]], "start_ticks": starts[owners[v[9]]], "protocol": proto, "local": endpoint(v[1]), "destination": endpoint(v[2]), "socket_state": v[3], "inode": v[9]})
		}
		if s.Err() != nil {
			failures++
		} else if a.Sites != nil && complete && x.Issue == "" && a.ctx.Err() == nil && strings.HasPrefix(proto, "tcp") {
			emit(map[string]any{"source": "listener_table", "protocol": proto})
		}
		f.Close()
	}
	// Linux exports pathname listeners separately from TCP. Only a unique
	// owner from this same snapshot can support a process association.
	if file, err := os.Open(filepath.Join(proc, "net/unix")); err == nil {
		defer file.Close()
		rows := bufio.NewScanner(file)
		complete := false
		for rows.Scan() && x.Issue == "" && a.ctx.Err() == nil {
			fields := strings.Fields(rows.Text())
			if len(fields) > 0 && fields[0] == "Num" {
				complete = true
				continue
			}
			if len(fields) < 8 || fields[3] != "00010000" || fields[4] != "0001" || fields[5] != "01" || !strings.HasPrefix(fields[7], "/") {
				continue
			}
			inode := fields[6]
			pid := owners[inode]
			socketPath := rows.Text()[strings.IndexByte(rows.Text(), '/'):]
			emitSocket(inode, map[string]any{"pid": pid, "start_ticks": starts[pid], "protocol": "unix", "local": "unix:" + socketPath, "socket_state": "0A", "inode": inode})
		}
		if rows.Err() != nil {
			failures++
		} else if a.Sites != nil && complete && x.Issue == "" && a.ctx.Err() == nil {
			emit(map[string]any{"source": "listener_table", "protocol": "unix"})
		}
	} else {
		failures++
	}
	if failures > 0 {
		x.Issue += fmt.Sprintf(" %d missing, raced or capped proc observations", failures)
	}
	x.Size = int64(b.Len())
	if a.Sites != nil {
		a.siteSnapshot = b.Bytes()
	}
	if e = a.copy(&x, &b); e != nil {
		return e
	}
	return a.record(x)
}
