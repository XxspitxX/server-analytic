//go:build !windows

package cli

import "golang.org/x/sys/unix"

func writableDir(dir string) bool { return unix.Access(dir, unix.W_OK) == nil }

func freeBytes(dir string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, false
	}
	if st.Bsize <= 0 {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true // #nosec G115 -- Bsize validado > 0
}
