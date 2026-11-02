//go:build darwin

package cua

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The connected Unix peer is established by the kernel, not a pid-file or a
// daemon response. processIdentity also verifies that it belongs to this user.
func nativeSocketPeer(ctx context.Context, socket string) (OwnedProcess, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "unix", socket)
	if err != nil {
		return OwnedProcess{}, err
	}
	defer conn.Close()
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return OwnedProcess{}, err
	}
	var pid int
	var peerErr error
	err = raw.Control(func(fd uintptr) { pid, peerErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) })
	if err != nil || peerErr != nil || pid <= 1 {
		return OwnedProcess{}, errors.New("native daemon socket peer unavailable")
	}
	id, live, err := processIdentity(pid)
	if err != nil || !live {
		return OwnedProcess{}, errors.New("native daemon kernel identity unavailable")
	}
	return OwnedProcess{PID: pid, Identity: id}, nil
}

func verifyNativeProxyExit(o NativeOwnership) error {
	_, live, err := processIdentity(o.Client.PID)
	if err != nil {
		return err
	}
	if live {
		return errors.New("native proxy still running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "pgid=,stat=").Output()
	if err != nil || len(raw) > 2<<20 {
		return errors.New("native proxy group inventory unavailable")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return errors.New("invalid process group inventory")
		}
		group, e := strconv.Atoi(fields[0])
		if e != nil {
			return e
		}
		if group == o.ProcessGroup && !strings.HasPrefix(fields[1], "Z") {
			return errors.New("native proxy process group still running")
		}
	}
	return nil
}
