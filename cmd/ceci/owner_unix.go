//go:build !windows

package main

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// foreignOwner returns the owner of path when this program runs as root but
// the file belongs to someone else. Opening the database as root then could
// leave root-owned files behind that the real owner cannot open.
func foreignOwner(path string) string {
	if os.Geteuid() != 0 {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return ""
	}
	id := strconv.FormatUint(uint64(sys.Uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}
