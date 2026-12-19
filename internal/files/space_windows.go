//go:build windows

package files

import "golang.org/x/sys/windows"

func checkFreeSpace(path string, needed int64) error {
	var available uint64
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err = windows.GetDiskFreeSpaceEx(p, &available, nil, nil); err != nil {
		return err
	}
	if available < uint64(needed) {
		return ErrInsufficientSpace
	}
	return nil
}
