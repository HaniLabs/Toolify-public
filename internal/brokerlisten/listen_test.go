package brokerlisten

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateSocketOwnershipAndCleanup(t *testing.T) {
	a, err := Open(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(true)
	if err != nil {
		a.Close()
		a.Remove()
		t.Fatal(err)
	}
	defer b.Close()
	defer b.Remove()
	for _, e := range []*Endpoint{a, b} {
		dir, err := os.Stat(filepath.Dir(e.Socket))
		if err != nil || dir.Mode().Perm() != 0700 {
			t.Fatalf("directory permissions: %v %v", dir, err)
		}
		sock, err := os.Stat(e.Socket)
		if err != nil || sock.Mode().Perm() != 0600 || sock.Mode()&os.ModeSocket == 0 {
			t.Fatalf("socket permissions: %v %v", sock, err)
		}
	}
	if a.Socket == b.Socket {
		t.Fatal("execution endpoints shared")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a.Remove()
	if _, err := os.Stat(filepath.Dir(a.Socket)); !os.IsNotExist(err) {
		t.Fatal("owned directory retained", err)
	}
	connection, err := net.Dial("unix", b.Socket)
	if err != nil {
		t.Fatal("closing another execution removed live endpoint", err)
	}
	connection.Close()
}
