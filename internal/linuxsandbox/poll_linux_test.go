//go:build linux && (arm64 || amd64)

package linuxsandbox

import (
	"errors"
	"golang.org/x/sys/unix"
	"testing"
	"time"
)

func TestInterruptedPollStillObservesChildExit(t *testing.T) {
	fds := []unix.PollFd{{Fd: 123, Events: unix.POLLIN}}
	calls := 0
	n, err := pollInterrupted(fds, 0, func(got []unix.PollFd, timeout int) (int, error) {
		calls++
		if got[0].Fd != 123 || timeout != 0 {
			t.Fatal("observation authority changed")
		}
		if calls == 1 {
			return 0, unix.EINTR
		}
		got[0].Revents = unix.POLLIN
		return 1, nil
	})
	if err != nil || n != 1 || calls != 2 || fds[0].Revents != unix.POLLIN {
		t.Fatal(n, err, calls)
	}
}
func TestInterruptedPollRetainsDeadlineAndFailsOtherErrors(t *testing.T) {
	calls := 0
	n, err := pollInterrupted(nil, 1, func(_ []unix.PollFd, timeout int) (int, error) {
		calls++
		if timeout > 1 {
			t.Fatal("deadline extended")
		}
		time.Sleep(2 * time.Millisecond)
		return 0, unix.EINTR
	})
	if err != nil || n != 0 || calls != 1 {
		t.Fatal(n, err, calls)
	}
	calls = 0
	_, err = pollInterrupted(nil, 0, func([]unix.PollFd, int) (int, error) { calls++; return 0, unix.EBADF })
	if !errors.Is(err, unix.EBADF) || calls != 1 {
		t.Fatal("real observation error retried", err, calls)
	}
	calls = 0
	_, err = pollInterrupted(nil, 0, func([]unix.PollFd, int) (int, error) { calls++; return 0, unix.EINTR })
	if !errors.Is(err, unix.EINTR) || calls != 128 {
		t.Fatal("unbounded interruptions", err, calls)
	}
}
