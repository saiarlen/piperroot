package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"piperroot/configs"
	"piperroot/internal/containers"
	"piperroot/internal/database"
	ev "piperroot/internal/evidence"
	"piperroot/internal/nginx"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Options struct {
	// PrivateOutput is the parent of all automatic runs. Exclude earlier cases
	// as well as the current case from a recursive live walk.
	PrivateOutput                        string
	StagedStorage                        bool
	DB                                   database.Local
	Root, Output, Host, Operator, Docker string
	Live                                 bool
	Config                               configs.Config
	Progress                             ev.Progress
	Sites                                *SiteScan
}
type acquisition struct {
	Options
	ctx             context.Context
	data            ev.Case
	manifest        *os.File
	broken          bool
	root            *os.Root
	dev             uint64
	mount           map[string]bool
	seen            map[string]bool
	queue           []string
	nginxTree       nginx.Tree
	siteSnapshot    []byte
	siteConfigBytes int64
	siteHintBytes   int64
	deferredBytes   int64
	deferContent    bool
	discovered      bool
	pace, nextBatch time.Time
	home            *os.File
	stage           string
}

func Plan(c configs.Config, live bool) []string {
	if len(c.Paths) > 0 {
		return append([]string{}, c.Paths...)
	}
	if !live {
		return []string{"."}
	}
	paths := []string{"etc/passwd", "etc/group", "etc/ssh", "etc/sudoers", "etc/sudoers.d", "etc/cron.d", "etc/crontab", "etc/systemd/system", "etc/ld.so.preload", "var/spool/cron", "root/.ssh/authorized_keys", "var/log/auth.log", "var/log/secure", "etc/nginx", "var/log/nginx", "var/log/apache2", "var/log/httpd"}
	if c.Mode != "quick" {
		paths = []string{"etc", "var/log", "var/spool/cron", "root/.ssh/authorized_keys", "root/.bash_history", "var/opt/mssql/log", "var/www", "srv", "opt", "usr/local", "var/lib/dpkg/status"}
	}
	if c.Mode == "deep" || c.Mode == "full" {
		// Prioritize application trees and service evidence before package files.
		paths = slices.Insert(paths, 6, "home")
		paths = append(paths, "tmp", "var/tmp", "usr/lib/systemd", "var/lib/docker/containers", "boot", "usr/bin", "usr/sbin", "var/lib/dpkg/info")
	}
	if c.Mode == "full" {
		paths = append(paths, "usr/lib", "usr/share/keyrings", "var/backups", "var/lib/systemd", "var/cache/apt/archives")
	}
	return paths
}
func Collect(ctx context.Context, o Options) (ev.Case, error) {
	var c ev.Case
	if e := o.Config.Check(); e != nil {
		return c, e
	}
	if len(o.Config.LogSources) > 0 && !o.Config.ExactFiles {
		return c, errors.New("collect with mapped logs requires ExactFiles")
	}
	if o.Config.ExactFiles && o.StagedStorage {
		return c, errors.New("ExactFiles forbids storage overrides")
	}
	if o.Output == "" || o.Live == (o.Root != "") {
		return c, errors.New("use --output and exactly one of --root or --live")
	}
	if o.Config.Mode == "offline" && o.Live || o.Config.Mode == "compare" {
		return c, errors.New("offline is for staged evidence only and comparison requires analyze or compare")
	}
	if o.Live && o.StagedStorage {
		return c, errors.New("--staged-storage is only valid for separately staged --root imports")
	}
	if o.DB.Enabled() {
		if !o.Live || o.Config.Metadata {
			return c, errors.New("database metadata requires explicit live content acquisition")
		}
		if e := o.DB.Check(); e != nil {
			return c, e
		}
	}
	if o.Docker != "" && (!o.Live || o.Config.Metadata) {
		return c, errors.New("--docker-socket requires live acquisition with content")
	}
	if o.Sites != nil && !o.Live {
		return c, errors.New("site scan requires live Linux collection")
	}
	if o.Live {
		if runtime.GOOS != "linux" {
			return c, errors.New("live collection requires Linux")
		}
		if o.Config.LiveFilesOnly && (o.DB.Enabled() || o.Docker != "" || len(o.Config.Paths) == 0) {
			return c, errors.New("LiveFilesOnly requires explicit paths and forbids service connections")
		}
		if o.Config.LiveSeconds == 0 || o.Config.LiveEntriesPerSecond == 0 || o.Config.RateMiB == 0 || o.Config.Reserve == 0 {
			return c, errors.New("live collection requires a positive time limit, entry rate, copy rate and disk reserve")
		}
		for _, path := range o.Config.Paths {
			p := strings.TrimPrefix(path, "/")
			if !fs.ValidPath(p) || p == "." {
				return c, errors.New("invalid or root-wide live scope")
			}
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(o.Config.LiveSeconds)*time.Second)
		defer cancel()
		o.Root = "/"
	}
	root, e := ev.Dir(o.Root)
	if e != nil {
		return c, e
	}
	if !o.Live && root == "/" {
		return c, errors.New("use --live for /")
	}
	o.Root = root
	parent, e := ev.Dir(filepath.Dir(o.Output))
	if e != nil {
		return c, e
	}
	out := filepath.Join(parent, filepath.Base(o.Output))
	if !o.Live && (out == root || strings.HasPrefix(out, root+"/")) {
		return c, errors.New("output must be outside source tree")
	}
	scope := Plan(o.Config, o.Live)
	if o.Sites != nil {
		scope = []string{"etc/nginx", "etc/os-release"}
		if target, err := os.Readlink(filepath.Join(root, "etc/os-release")); err == nil &&
			(target == "../usr/lib/os-release" || target == "/usr/lib/os-release") {
			scope[1] = "usr/lib/os-release"
		}
	}
	if o.Live {
		if o.PrivateOutput != "" && (o.PrivateOutput != filepath.Dir(parent) || filepath.Base(out) != "raw" || o.PrivateOutput == "/") {
			return c, errors.New("invalid private evidence directory")
		}
		for _, p := range scope {
			if o.PrivateOutput != "" && within(o.PrivateOutput, filepath.Join("/", p)) {
				continue
			}
			if within(out, filepath.Join("/", p)) || within(filepath.Join("/", p), out) {
				return c, errors.New("live destination overlaps acquisition scope")
			}
		}
	}
	o.Output = out
	r, e := os.OpenRoot(root)
	if e != nil {
		return c, e
	}
	defer r.Close()
	i, e := r.Stat(".")
	if e != nil {
		return c, e
	}
	if e = ev.Space(parent, o.Config.Reserve); e != nil {
		return c, e
	}
	if o.Operator == "" {
		o.Operator = fmt.Sprintf("uid=%d", os.Getuid())
	}
	if o.Host == "" {
		if o.Live {
			o.Host, e = os.Hostname()
			if e != nil {
				return c, e
			}
		} else {
			o.Host = "unknown (import)"
		}
	}
	exe, e := os.Executable()
	if e != nil {
		return c, e
	}
	f, e := os.Open(exe)
	if e != nil {
		return c, e
	}
	digest, e := ev.Hash(f)
	f.Close()
	if e != nil {
		return c, e
	}
	c = ev.Case{Scope: scope, Live: o.Live, StagedStorage: o.StagedStorage, ID: filepath.Base(out), CollectionID: rand.Text(), Root: root, Version: ev.Version, ExecutableSHA256: digest, Host: o.Host, Operator: o.Operator, Start: time.Now().UTC(), Config: o.Config}
	c.ReportOnly = o.Sites != nil && o.Sites.ReportOnly
	c.Warnings = []string{"Selected paths only. Acquisition is non-atomic. Access times may change. No memory acquisition. Services require a separate opt-in."}
	if o.Live {
		c.Warnings = append(c.Warnings, fmt.Sprintf("Live limits: %d seconds, %d entries/s in bounded batches, %d MiB/s content, %d bytes reserved", o.Config.LiveSeconds, o.Config.LiveEntriesPerSecond, o.Config.RateMiB, o.Config.Reserve))
		if o.Config.LiveFilesOnly {
			c.Warnings = append(c.Warnings, "LiveFilesOnly: no volatile process, socket or service snapshots")
		}
	}
	if err := ctx.Err(); err != nil {
		return c, err
	}
	a := &acquisition{Options: o, ctx: ctx, data: c, root: r, dev: ev.Meta(".", i).Device, mount: map[string]bool{}, seen: map[string]bool{}, queue: scope, stage: "Acquire"}
	if runtime.GOOS == "linux" {
		if e = a.mounts(); e != nil {
			return c, e
		}
	}
	if o.Sites != nil && a.mount["/home"] {
		if f, err := openSiteHome(); err == nil {
			a.home = f
			defer f.Close()
		} else {
			a.data.Warnings = append(a.data.Warnings, "The /home filesystem could not be selected safely. Site paths on it may be unavailable.")
		}
	}
	if e = os.Mkdir(out, 0700); e != nil {
		return c, e
	}
	for _, s := range []string{"evidence", "manifests"} {
		if e = os.Mkdir(filepath.Join(out, s), 0700); e != nil {
			return c, e
		}
	}
	if e = ev.Save(filepath.Join(out, "started.json"), c); e != nil {
		return c, e
	}
	a.manifest, e = ev.New(filepath.Join(out, ev.Manifest))
	if e != nil {
		return c, e
	}
	err := a.run()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		a.data.Partial = true
		a.data.Warnings = append(a.data.Warnings, err.Error())
	}
	e = a.manifest.Sync()
	ce := a.manifest.Close()
	if a.broken || e != nil || ce != nil {
		return a.data, errors.Join(e, ce, err)
	}
	// A partially written object or manifest must remain recoverable. Never publish a broken seal.
	if err != nil {
		if _, e = os.Lstat(filepath.Join(out, fmt.Sprintf("evidence/%09d", a.data.Entries+1))); !errors.Is(e, os.ErrNotExist) {
			return a.data, errors.Join(err, errors.New("unsealed case, recover on a working copy"))
		}
	}
	a.data.End = time.Now().UTC()
	a.data.ManifestSHA256, e = ev.Digest(out, ev.Manifest)
	if e != nil {
		return a.data, e
	}
	return a.data, errors.Join(err, ev.Save(filepath.Join(out, "case.json"), a.data))
}
func (a *acquisition) mounts() error {
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		v := strings.Fields(s.Text())
		if len(v) < 7 {
			return errors.New("invalid mountinfo")
		}
		p, e := strconv.Unquote("\"" + strings.ReplaceAll(v[4], "\"", "\\\"") + "\"")
		if e != nil {
			return e
		}
		if p != "/" {
			a.mount[p] = true
		}
		for j, t := range v {
			if t == "-" && j+1 < len(v) && within(a.Root, p) {
				switch v[j+1] {
				case "nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "autofs", "fuse.sshfs", "proc", "sysfs", "devtmpfs":
					return errors.New("unsafe source mount")
				}
			}
		}
	}
	return s.Err()
}
func within(p, base string) bool { return p == base || strings.HasPrefix(p, base+"/") }
func (a *acquisition) run() error {
	a.pace = time.Now()
	if a.Live && a.Config.Metadata {
		a.data.Warnings = append(a.data.Warnings, "Process and socket snapshots skipped in metadata-only mode")
	}
	if a.Live && !a.Config.Metadata && !a.Config.LiveFilesOnly {
		if a.DB.Enabled() && a.Config.Excluded("@live/"+a.DB.Engine+".jsonl") {
			a.data.Warnings = append(a.data.Warnings, "Database snapshot excluded by configuration")
		} else if a.DB.Enabled() {
			a.data.Warnings = append(a.data.Warnings, "Requested "+a.DB.Engine+" metadata as "+a.DB.User+" on "+a.DB.Socket+" for "+a.DB.Name)
			x := ev.Artifact{Path: "@live/" + a.DB.Engine + ".jsonl", Kind: "snapshot", Mod: time.Now().UTC()}
			data, err := a.DB.Snapshot(a.ctx, min(a.Config.MaxFile, a.Config.MaxTotal))
			if err != nil {
				x.Issue = err.Error()
			}
			if len(data) > 0 || err == nil {
				x.Size = int64(len(data))
				if err = a.copy(&x, bytes.NewReader(data)); err != nil {
					return err
				}
			}
			if err = a.record(x); err != nil {
				return err
			}
		} else {
			a.data.Warnings = append(a.data.Warnings, "Database metadata inspection not authorized")
		}
		if a.Docker != "" && a.Config.Excluded("@live/docker.json") {
			a.data.Warnings = append(a.data.Warnings, "Docker snapshot excluded by configuration")
		} else if a.Docker != "" {
			if a.data.Entries >= a.Config.MaxEntries {
				return errors.New("entry limit reached before Docker snapshot")
			}
			x := ev.Artifact{Path: "@live/docker.json", Kind: "snapshot", Mod: time.Now().UTC()}
			a.data.Warnings = append(a.data.Warnings, "Requested Docker inventory via approved Unix socket "+a.Docker)
			data, err := containers.Snapshot(a.ctx, a.Docker, min(a.Config.MaxFile, a.Config.MaxTotal-a.data.Bytes))
			if err != nil {
				x.Issue = err.Error()
			} else {
				x.Size = int64(len(data))
				if err = a.copy(&x, bytes.NewReader(data)); err != nil {
					return err
				}
			}
			if err = a.record(x); err != nil {
				return err
			}
		} else {
			a.data.Warnings = append(a.data.Warnings, "Docker runtime socket inventory not authorized")
		}
		if a.data.Entries >= a.Config.MaxEntries {
			return errors.New("entry limit reached before process snapshot")
		}
		if a.Config.Excluded("@live/proc.jsonl") {
			a.data.Warnings = append(a.data.Warnings, "Process and socket snapshot excluded by configuration")
		} else if e := a.snapshot(); e != nil {
			if a.ctx.Err() != nil {
				return a.ctx.Err()
			}
			a.data.Partial = true
			return fmt.Errorf("process snapshot incomplete: %w", e)
		}
	}
	for j := 0; j < len(a.queue); j++ {
		p := strings.TrimPrefix(a.queue[j], "/")
		if !fs.ValidPath(p) {
			return fmt.Errorf("invalid source path %q", p)
		}
		if e := a.visit(p); e != nil {
			return e
		}
	}
	if a.Sites != nil {
		return a.collectSites()
	}
	if a.Live && len(a.Config.Paths) == 0 && a.Config.Mode != "targeted" {
		byScope, warnings := a.nginxTree.Resolve()
		formats := byScope[""]
		a.data.Warnings = append(a.data.Warnings, warnings...)
		a.discovered = true
		skipped := 0
		for _, p := range slices.Sorted(maps.Keys(formats)) {
			if a.seen[p] {
				continue
			}
			if formats[p].Format == nil || !autoLog(p) || a.Config.Excluded(p) {
				skipped++
				continue
			}
			if err := a.visit(p); err != nil {
				return err
			}
		}
		if skipped > 0 {
			a.data.Partial = true
			a.data.Warnings = append(a.data.Warnings, fmt.Sprintf("%d configured Nginx log paths not automatically selected. Check exclusions, location and format.", skipped))
		}
	}
	return nil
}
func (a *acquisition) record(x ev.Artifact) error {
	if x.Issue != "" {
		a.data.Issues++
		a.data.Partial = true
	}
	if e := json.NewEncoder(a.manifest).Encode(x); e != nil {
		a.broken = true
		return e
	}
	a.data.Entries++
	if x.Object != "" {
		a.data.Files++
		a.data.Bytes += x.Collected
	}
	if a.Progress != nil {
		a.Progress(a.stage, int64(a.data.Files), int64(a.data.Entries), a.data.Bytes)
	}
	if a.data.Entries%128 == 0 {
		if e := a.manifest.Sync(); e != nil {
			return e
		}
		return ev.Space(a.Output, a.Config.Reserve)
	}
	return nil
}

// Automatic discovery never traverses site trees. Only direct log
// files beneath a standard log directory can extend a default live plan.
func autoLog(p string) bool {
	if !fs.ValidPath(p) || !strings.HasSuffix(p, ".log") {
		return false
	}
	parts := strings.Split(p, "/")
	return len(parts) >= 3 && parts[0] == "var" && parts[1] == "log" ||
		len(parts) >= 4 && parts[0] == "home" && parts[2] == "logs"
}

func (a *acquisition) visit(p string) error {
	return a.visitPath(p, false)
}

func (a *acquisition) visitPath(p string, fileOnly bool) error {
	if e := a.ctx.Err(); e != nil {
		return e
	}
	if a.seen[p] {
		return nil
	}
	if a.data.Entries >= a.Config.MaxEntries {
		return errors.New("entry limit reached")
	}
	if a.Live {
		// Do not accumulate unused credit while processing slow files.
		batch := min(a.Config.LiveEntriesPerSecond, 16)
		if a.data.Entries%batch == 0 {
			if delay := time.Until(a.nextBatch); delay > 0 {
				select {
				case <-a.ctx.Done():
					return a.ctx.Err()
				case <-time.After(delay):
				}
			}
			a.nextBatch = time.Now().Add(time.Second * time.Duration(batch) / time.Duration(a.Config.LiveEntriesPerSecond))
		}
	}
	a.seen[p] = true
	x := ev.Artifact{Path: p}
	siteConfig := a.Sites != nil && !a.discovered && nginx.IsConfig(p)
	skip := func(s string) error {
		x.Issue = s
		if siteConfig {
			if err := a.nginxTree.Capture(a.ctx, a.Output, x, a.Config); err != nil {
				return err
			}
		}
		return a.record(x)
	}
	failed := func(e error) error { x.SkipReason = unavailable(e); return skip(e.Error()) }
	if !utf8.ValidString(p) {
		x.Path = fmt.Sprintf("invalid-utf8-%x", p)
		return skip("invalid filename encoded in hex")
	}
	if len(p) > 8192 || strings.Count(p, "/") > 96 {
		return skip("path depth or length limit")
	}
	if a.Live && a.PrivateOutput != "" && within(filepath.Join(a.Root, p), a.PrivateOutput) {
		return skip("private investigations excluded")
	}
	if within(filepath.Join(a.Root, p), a.Output) {
		return skip("case destination excluded")
	}
	if reason := a.restricted(p); reason != "" {
		if reason == "excluded" {
			return skip("virtual, runtime or database storage excluded")
		}
		return skip(reason)
	}
	if p != "." {
		parent, e := a.open(filepath.Dir(p), true)
		if e != nil {
			return failed(e)
		}
		parent.Close()
	}
	i, e := a.root.Lstat(p)
	if e != nil {
		return failed(e)
	}
	x = ev.Meta(p, i)
	if x.Device != a.dev && !(a.home != nil && strings.HasPrefix(p, "home/")) {
		return skip("device boundary")
	}
	if a.Sites != nil && within(p, "etc/nginx") && !i.IsDir() && !nginx.IsConfig(p) {
		return nil
	}
	if x.Kind == "symlink" {
		x.Link, e = a.root.Readlink(p)
		if e != nil {
			return skip(e.Error())
		}
		if a.Sites != nil && nginx.IsConfig(p) {
			if _, ok := nginx.ConfigLinkTarget(p, x.Link); ok {
				current, err := a.root.Lstat(p)
				if x.UID != 0 || err != nil || !os.SameFile(i, current) || ev.Meta(p, current).Change != x.Change {
					x.Link = ""
					return skip("untrusted or changed Nginx configuration link")
				}
				if err := a.nginxTree.Capture(a.ctx, a.Output, x, a.Config); err != nil {
					return err
				}
				return a.record(x)
			}
		}
		if !siteConfig && a.Live && len(a.Config.Paths) == 0 && !a.discovered {
			if e = a.nginxTree.Capture(a.ctx, a.Output, x, a.Config); e != nil {
				return e
			}
		}
		return skip("symlink recorded without following")
	}
	if i.IsDir() {
		if fileOnly {
			return skip("configured log path is a directory")
		}
		if a.Config.ExactFiles {
			return skip("directory rejected by ExactFiles")
		}
		if a.Live && strings.HasSuffix(p, ".log") && len(a.Config.Paths) == 0 {
			return skip("log path is a directory")
		}
		d, e := a.open(p, true)
		if e != nil {
			return skip(e.Error())
		}
		defer d.Close()
		if e = a.record(x); e != nil {
			return e
		}
		for {
			names, err := d.Readdirnames(128)
			for _, name := range names {
				if e = a.visit(filepath.Join(p, name)); e != nil {
					return e
				}
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	if !i.Mode().IsRegular() {
		return skip("special file excluded")
	}
	strict := a.discovered || a.Config.ExactFiles || siteConfig
	if a.discovered && !singleLink(i) {
		return skip("multiple hard links on discovered log")
	}
	if a.Config.ExactFiles && !singleLink(i) {
		return skip("multiple hard links rejected by ExactFiles")
	}
	if siteConfig && !singleLink(i) {
		return skip("multiple hard links on Nginx configuration")
	}
	if siteConfig && (x.Size > nginx.MaxConfigFileBytes || x.Size > nginx.MaxConfigBytes-a.siteConfigBytes) {
		x.SkipReason = "size limit"
		return skip("Nginx configuration size limit")
	}
	siteHint := a.Sites != nil && a.Sites.ReportOnly && a.discovered && !a.deferContent
	if siteHint && (x.Size > 1<<20 || x.Size > 8<<20-a.siteHintBytes) {
		x.SkipReason = "size limit"
		return skip("site inventory size limit")
	}
	if !a.Config.Metadata && (x.Size > a.Config.MaxFile || x.Size > a.Config.MaxTotal-a.data.Bytes-a.deferredBytes) {
		x.SkipReason = "size limit"
		return skip("file or acquisition size limit")
	}
	f, e := a.open(p, false)
	if e != nil {
		return failed(e)
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !os.SameFile(i, st) || i.Size() != st.Size() || strict && !singleLink(st) {
		return skip("changed before acquisition")
	}
	platformMeta(f, &x)
	if a.Config.Metadata {
		x.SkipReason = "metadata only"
		return skip("metadata only")
	}
	if a.deferContent {
		x.Deferred = true
		a.deferredBytes += x.Size
		return a.record(x)
	}
	if e = a.copy(&x, io.LimitReader(f, x.Size)); e != nil {
		return e
	}
	if siteConfig {
		a.siteConfigBytes += x.Collected
	}
	if siteHint {
		a.siteHintBytes += x.Collected
	}
	st, e = f.Stat()
	post, pe := a.root.Lstat(p)
	if e != nil || pe != nil || !os.SameFile(i, post) || strict && (!singleLink(st) || !singleLink(post)) || st.Size() != x.Size || !x.Mod.Equal(st.ModTime()) || ev.Meta(p, st).Change != x.Change || x.Size != x.Collected {
		x.Issue += " changed or incomplete during acquisition"
	}
	if a.Live && !a.discovered && a.Config.Mode != "targeted" && len(a.Config.Paths) == 0 {
		if err := a.nginxTree.Capture(a.ctx, a.Output, x, a.Config); err != nil {
			return err
		}
	}
	return a.record(x)
}
func (a *acquisition) copy(x *ev.Artifact, r io.Reader) (copyErr error) {
	if e := ev.Space(a.Output, a.Config.Reserve); e != nil {
		return e
	}
	x.Object = fmt.Sprintf("evidence/%09d", a.data.Entries+1)
	f, e := ev.New(filepath.Join(a.Output, x.Object))
	if e != nil {
		return e
	}
	defer func() { copyErr = errors.Join(copyErr, f.Close()) }()
	if err := a.copyContents(x, r, f); err != nil {
		return err
	}
	return f.Sync()
}

func (a *acquisition) copyContents(x *ev.Artifact, r io.Reader, dst io.Writer) error {
	h := sha256.New()
	w := io.MultiWriter(dst, h)
	var checkedThrough int64
	buf := make([]byte, 65536)
	for {
		if e := a.ctx.Err(); e != nil {
			x.Issue = e.Error()
			break
		}
		n, err := r.Read(buf)
		if n > 0 {
			if x.Collected+int64(n) > checkedThrough {
				budget := max(int64(n), min(int64(4<<20), x.Size-x.Collected))
				checkedThrough = x.Collected + budget
				if e := ev.Space(a.Output, a.Config.Reserve+budget); e != nil {
					return e
				}
			}
			if _, e := w.Write(buf[:n]); e != nil {
				return e
			}
			x.Collected += int64(n)
			if rate := a.Config.RateMiB; rate > 0 {
				if a.pace.Before(time.Now()) {
					a.pace = time.Now()
				}
				a.pace = a.pace.Add(time.Duration(n) * time.Second / time.Duration(rate<<20))
				select {
				case <-a.ctx.Done():
				case <-time.After(time.Until(a.pace)):
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			x.Issue = err.Error()
			break
		}
	}
	x.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	return nil
}

func (a *acquisition) restricted(p string) string {
	if a.Config.Excluded(p) {
		return "excluded by configuration"
	}
	for _, v := range []string{"proc", "dev", "sys", "run", "var/run", "var/lib/mysql", "var/lib/mariadb", "var/lib/postgresql", "var/lib/mongodb", "var/lib/redis", "var/opt/mssql/data", "opt/oracle/oradata", "var/lib/docker/overlay2", "var/lib/containerd"} {
		staged := a.StagedStorage && !a.Live && v != "proc" && v != "sys" && v != "dev" && v != "run" && v != "var/run"
		if (!staged && within(p, v)) || within(strings.TrimPrefix(filepath.Join(a.Root, p), "/"), v) {
			return "excluded"
		}
	}
	for t := filepath.Join(a.Root, p); t != a.Root && t != "/"; t = filepath.Dir(t) {
		if a.mount[t] && !(a.home != nil && t == "/home") {
			return "mount boundary"
		}
	}
	return ""
}
