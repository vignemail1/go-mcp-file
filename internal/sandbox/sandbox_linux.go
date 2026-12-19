//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/vignemail1/go-mcp-file/internal/config"
	"golang.org/x/sys/unix"
)

func Apply(c config.Config) (bool, error) {
	if os.Getenv(marker) == "1" { return false, restrict(c.BaseDir) }
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Env = append(os.Environ(), marker+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil { return true, fmt.Errorf("sandboxed server: %w", err) }
	return true, nil
}

func restrict(root string) error {
	runtime.LockOSThread()
	abi, err := unix.LandlockCreateRuleset(nil, unix.LANDLOCK_CREATE_RULESET_VERSION, 0)
	if err != nil || abi < 2 { return fmt.Errorf("Landlock ABI v2+ is required (Linux 5.19+): %v", err) }
	const access = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil { return err }
	fd, err := unix.LandlockCreateRuleset(&unix.RulesetAttr{HandledAccessFS: access}, 0, 0)
	if err != nil { return fmt.Errorf("create Landlock ruleset: %w", err) }
	defer unix.Close(fd)
	dir, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil { return err }; defer unix.Close(dir)
	if err := unix.LandlockAddRule(fd, unix.LANDLOCK_RULE_PATH_BENEATH, &unix.PathAttr{AllowedAccess: access, ParentFD: int32(dir)}, 0); err != nil { return fmt.Errorf("add Landlock root: %w", err) }
	if err := unix.LandlockRestrictSelf(fd, 0); err != nil { return fmt.Errorf("enforce Landlock: %w", err) }
	return nil
}
