//go:build !darwin

package cua

import (
	"context"
	"errors"
)

func nativeSocketPeer(context.Context, string) (OwnedProcess, error) {
	return OwnedProcess{}, errors.New("native daemon identity requires macOS")
}

func verifyNativeProxyExit(o NativeOwnership) error {
	return errors.New("native proxy identity requires macOS")
}
