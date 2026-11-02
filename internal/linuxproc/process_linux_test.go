//go:build linux

package linuxproc

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestKernelObservationAndIdentityValidation(t *testing.T) {
	p, err := Read(os.Getpid(), true, true)
	if err != nil || p.PID != os.Getpid() || p.UID != uint32(os.Getuid()) || !p.Live || len(p.Command) == 0 {
		t.Fatal(p, err)
	}
	id, live, err := Identity(p.PID)
	if err != nil || !live || !ValidIdentity(p.PID, id) {
		t.Fatal(id, live, err)
	}
	for _, bad := range []string{id + ":1", strings.ToUpper(id), "1:wrong:1", strings.TrimSuffix(id, ":"+p.Start) + ":01"} {
		if ValidIdentity(p.PID, bad) {
			t.Fatal("malformed identity accepted", bad)
		}
	}
	if ValidIdentity(p.PID+1, id) {
		t.Fatal("foreign PID accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Inventory(ctx, true); err == nil {
		t.Fatal("canceled inventory accepted")
	}
	for _, group := range []int{-1, 0, 1} {
		if GroupAbsent(group) == nil {
			t.Fatal("unsafe group accepted")
		}
	}
}
