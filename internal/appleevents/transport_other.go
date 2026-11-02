//go:build !darwin || !cgo

package appleevents

import (
	"context"
	"errors"
)

func Available() bool { return false }
func platformInvoke(context.Context, Target, Method, string, bool, bool) (platformResult, error) {
	return platformResult{}, errors.New("Apple Events unavailable on this build")
}
