//go:build !darwin || !cgo

package main

import (
	"context"
	"errors"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
)

func verifyWorker(context.Context, appleevents.Target, appleevents.Method, map[string]any) error {
	return errors.New("Apple Event worker verifier requires macOS and cgo")
}
