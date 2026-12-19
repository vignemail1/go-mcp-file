//go:build !windows

package files

import "io/fs"

func privateFileMode(mode fs.FileMode) bool {
	return mode.Perm()&0077 == 0
}
