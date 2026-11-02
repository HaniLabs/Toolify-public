//go:build !darwin || !cgo

package collector

import (
	"errors"
	"time"
)

func MacLogAvailable() bool { return false }
func macLogSnapshot(int, time.Time, time.Time) ([]byte, error) {
	return nil, errors.New("macOS unified logs require a macOS service built with cgo and OSLog")
}
