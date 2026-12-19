//go:build !linux && !darwin && !windows

package sandbox

import "fmt"

func reexec(root string) error { return fmt.Errorf("native sandbox is unavailable on this platform") }
func ReexecRoots(roots []string) error { return fmt.Errorf("native sandbox is unavailable on this platform") }
