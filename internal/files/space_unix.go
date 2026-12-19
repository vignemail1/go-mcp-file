//go:build !windows

package files

import (
	"syscall"
)

func checkFreeSpace(path string, needed int64) error {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return err
	}
	if int64(s.Bavail)*int64(s.Bsize) < needed {
		return ErrInsufficientSpace
	}
	return nil
}
