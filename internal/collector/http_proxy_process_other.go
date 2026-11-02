//go:build !darwin

package collector

import (
	"context"
	"errors"
)

func ObserveHTTPProxyProcess(int) (HTTPProxyProcess, error) {
	return HTTPProxyProcess{}, errors.New("HTTP collector process verification requires macOS")
}
func HTTPProxyOriginalAbsent(context.Context, HTTPProxyProcess) error {
	return errors.New("HTTP collector process verification requires macOS")
}
func VerifyHTTPProxyProcessAbsent(context.Context, HTTPProxyProcess) error {
	return errors.New("HTTP collector process verification requires macOS")
}
