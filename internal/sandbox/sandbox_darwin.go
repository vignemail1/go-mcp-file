//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/vignemail1/go-mcp-file/internal/config"
)

func Apply(c config.Config) (bool, error) {
	if os.Getenv(marker) == "1" {
		return false, nil
	}
	profile := `(version 1)(deny default)(allow network*)(allow sysctl-read)(allow mach-lookup)(allow signal (target same-sandbox))` +
		`(allow file-read* (subpath "/System")(subpath "/usr/lib")(subpath "/usr/share")(subpath "/private/etc"))`
	for _, root := range c.Roots {
		perms := *c.Permissions
		if root.Access != nil {
			perms.Read = perms.Read && root.Access.Read
			perms.List = perms.List && root.Access.List
			perms.Write = perms.Write && root.Access.Write
			perms.Delete = perms.Delete && root.Access.Delete
		}
		path := `(subpath ` + strconv.Quote(root.Path) + `)`
		if perms.Read || perms.List {
			profile += `(allow file-read* ` + path + `)`
		}
		if perms.Write || perms.Delete {
			profile += `(allow file-write* ` + path + `)`
		}
	}
	profile += `(allow file-write* (regex #"^/dev/(null|stdout|stderr)$"))`
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", profile, os.Args[0])
	cmd.Args = append(cmd.Args, os.Args[1:]...)
	cmd.Env = append(os.Environ(), marker+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return true, fmt.Errorf("Seatbelt sandbox: %w", err)
	}
	return true, nil
}
