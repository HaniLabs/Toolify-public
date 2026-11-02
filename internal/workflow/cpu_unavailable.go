//go:build !darwin || !cgo

package workflow

import (
	"errors"
)

func processUsage(int) (resourceUsage, error) {
	return resourceUsage{}, errors.New("requires macOS service built with cgo and libproc")
}
