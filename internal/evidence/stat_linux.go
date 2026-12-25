package evidence

import (
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Refuse bind mounts and symlinks even if the mount table changes mid-walk.
func openComponent(fd int, p string, flags int) (int, error) {
	n, err := unix.Openat2(fd, p, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH})
	if err == unix.ENOSYS {
		return legacyComponent(fd, p, flags)
	}
	return n, err
}

// Older kernels and some instruction translators lack openat2. Device
// numbers alone cannot distinguish same-filesystem bind mounts. Pin the
// object without opening it for I/O, then require matching mount identities.
func legacyComponent(parent int, name string, flags int) (int, error) {
	descriptor, err := unix.Openat(parent, name, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(descriptor)
	var info unix.Stat_t
	if err = unix.Fstat(descriptor, &info); err != nil {
		return -1, err
	}
	kind := uint32(unix.S_IFREG)
	if flags&unix.O_DIRECTORY != 0 {
		kind = unix.S_IFDIR
	}
	if info.Mode&unix.S_IFMT != kind {
		return -1, unix.EINVAL
	}
	a, err := mountID(parent)
	if err != nil {
		return -1, err
	}
	b, err := mountID(descriptor)
	if err != nil {
		return -1, err
	}
	if a != b {
		return -1, unix.EXDEV
	}
	// Follow only the kernel reference to our pinned descriptor, never the input pathname.
	handle, err := unix.Open("/proc/self/fd/"+strconv.Itoa(descriptor), flags&^unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var after unix.Stat_t
	if unix.Fstat(handle, &after) != nil || info.Dev != after.Dev || info.Ino != after.Ino || info.Mode&unix.S_IFMT != after.Mode&unix.S_IFMT {
		unix.Close(handle)
		return -1, unix.ESTALE
	}
	return handle, nil
}

func mountID(fd int) (uint64, error) {
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st) == nil && st.Mask&unix.STATX_MNT_ID != 0 && st.Mnt_id != 0 {
		return st.Mnt_id, nil
	}
	f, err := os.Open("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		}
	}
	return 0, unix.ENOTSUP
}

func times(a *Artifact, s *syscall.Stat_t) {
	a.Change = time.Unix(s.Ctim.Sec, s.Ctim.Nsec).UTC()
	a.Access = time.Unix(s.Atim.Sec, s.Atim.Nsec).UTC()
}
