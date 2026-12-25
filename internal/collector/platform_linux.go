package collector

import (
	"encoding/hex"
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
