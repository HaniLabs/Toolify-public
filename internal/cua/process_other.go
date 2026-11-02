//go:build !darwin && !linux

package cua

import "errors"

func processIdentity(pid int) (string, bool, error) {
	return "", false, errors.New("graceful owned-profile shutdown is validated only on macOS")
}
