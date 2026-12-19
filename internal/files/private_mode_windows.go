//go:build windows

package files

import "io/fs"

// Windows does not expose POSIX permission bits; file access is governed by ACLs.
func privateFileMode(mode fs.FileMode) bool {
	return mode.IsRegular()
}
