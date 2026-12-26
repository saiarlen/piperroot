package collector

import (
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	ev "piperroot/internal/evidence"
	"time"
)

func platformMeta(f *os.File, x *ev.Artifact) {
	fd := int(f.Fd())
	b := make([]byte, 128)
	if n, e := unix.Fgetxattr(fd, "security.capability", b); e == nil && n > 0 {
		x.Capability = hex.EncodeToString(b[:n])
	} else if e != nil && e != unix.ENODATA && e != unix.ENOTSUP {
		x.Issue = fmt.Sprint("capabilities unavailable ", e)
	}
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &st) == nil && st.Mask&unix.STATX_BTIME != 0 {
		t := time.Unix(st.Btime.Sec, int64(st.Btime.Nsec)).UTC()
		x.Birth = &t
	}
}
func (a *acquisition) snapshot() error { return a.observe("/proc") }

func openSiteHome() (*os.File, error) {
	f, err := ev.Open("/home", ".", true)
	if err != nil {
		return nil, err
	}
	var info unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &info); err == nil {
		switch info.Type {
		case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC:
			return f, nil
		}
	}
	f.Close()
	return nil, errors.New("unsupported /home filesystem")
}
