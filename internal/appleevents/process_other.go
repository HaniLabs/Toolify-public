//go:build !darwin

package appleevents

import "errors"

func WorkerIdentity(int) (string, bool, error) {
	return "", false, errors.New("Apple Event worker identity requires macOS")
}
