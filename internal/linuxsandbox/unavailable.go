//go:build !linux || (!arm64 && !amd64)

package linuxsandbox

import (
	"context"
	"errors"
)

func run(context.Context, Config) (Result, error) {
	return Result{}, errors.New("Linux sandbox requires Linux arm64 or amd64 with user namespaces, Bubblewrap and seccomp")
}
