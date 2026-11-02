//go:build !darwin || !cgo

package collector

import (
	"context"
	"testing"
)

func TestMacLogUnavailableRefusesStart(t *testing.T) {
	if MacLogAvailable() {
		t.Fatal("unsupported collector advertised")
	}
	c := MacLog{}
	if c.Start(context.Background()) == nil {
		t.Fatal("unsupported collector admitted")
	}
}
