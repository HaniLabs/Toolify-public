package main

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
)

// Private crash probe; the outer verifier owns Cua and this exact fixture.
func workerParentProbe() int {
	var r struct {
		Target appleevents.Target `json:"target"`
		Method appleevents.Method `json:"method"`
	}
	if json.NewDecoder(io.LimitReader(os.Stdin, 32768)).Decode(&r) != nil {
		return 65
	}
	if r.Target.BundleID != "org.workflow.NativeAppleEventFixture" {
		return 65
	}
	binary, e := os.Executable()
	if e != nil {
		return 65
	}
	s := appleevents.Supervisor{Executable: binary, Started: func(pid int) error { return json.NewEncoder(os.Stdout).Encode(map[string]int{"worker_pid": pid}) }}
	_, e = s.Call(context.Background(), r.Target, r.Method, "blue")
	if e != nil {
		return 1
	}
	return 0
}
