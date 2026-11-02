//go:build !darwin

package collector

import "errors"

func ProcessTreeAvailable() bool { return false }
func processInventory(int, string) ([]processRow, error) {
	return nil, errors.New("host process collector is validated only on macOS")
}
