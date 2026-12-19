//go:build !linux && !darwin && !windows

package sandbox

import (
	"errors"
	"github.com/vignemail1/go-mcp-file/internal/config"
)

func Apply(config.Config) (bool, error) {
	return true, errors.New("no native sandbox is supported on this operating system")
}
