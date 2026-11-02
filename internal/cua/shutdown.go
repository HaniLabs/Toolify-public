package cua

import (
	"context"
	"errors"
	"github.com/gorilla/websocket"
	"net"
	"net/url"
	"time"
)

// ProfileShutdown reports all owned browser shutdowns, including disposable
// profiles. It proves lifecycle behavior only, not authentication validity or
// that every browser storage type has been persisted. It contains no profile path.
type ProfileShutdown struct {
	Requested    bool   `json:"requested"`
	Method       string `json:"method"`
	GracefulExit bool   `json:"graceful_exit"`
	Fallback     bool   `json:"fallback"`
	Reason       string `json:"reason,omitempty"`
}

func closeOwnedProfile(ctx context.Context, expected, endpoint string, pid int, identity func(int) (string, bool, error), resolve func(context.Context, int) (string, error)) error {
	if expected == "" || endpoint == "" || pid <= 0 {
		return errors.New("owned browser identity or endpoint was not established")
	}
	current, running, err := identity(pid)
	if err != nil {
		return err
	}
	if !running {
		return errors.New("owned browser exited before graceful close")
	}
	if current != expected {
		return errors.New("owned browser process identity changed")
	}
	fresh, err := resolve(ctx, pid)
	if err != nil || fresh != endpoint {
		return errors.New("owned browser endpoint could not be reproved")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "ws" || u.User != nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return errors.New("owned browser endpoint is not literal loopback")
	}
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, endpoint, nil)
	if err != nil {
		return errors.New("owned browser close connection unavailable")
	}
	defer conn.Close()
	// Recheck after dialing, immediately before the only permitted command.
	current, running, err = identity(pid)
	if err != nil || !running || current != expected {
		return errors.New("owned browser identity changed before close")
	}
	deadline, _ := ctx.Deadline()
	conn.SetWriteDeadline(deadline)
	if conn.WriteJSON(map[string]any{"id": 1, "method": "Browser.close", "params": map[string]any{}}) != nil {
		return errors.New("graceful browser close could not be sent")
	}
	// Socket EOF or command acknowledgement is not process-exit proof. Poll the
	// kernel identity, keeping the wait bounded; no cookies are copied/injected.
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		current, running, err = identity(pid)
		if err != nil {
			return err
		}
		if !running {
			return nil
		}
		if current != expected {
			return errors.New("owned browser identity changed during close")
		}
		select {
		case <-ctx.Done():
			return errors.New("graceful browser close timed out")
		case <-ticker.C:
		}
	}
}
func (b *Browser) closeProfile() {
	b.Shutdown = &ProfileShutdown{Requested: true, Method: "owned CDP Browser.close before Cua end_session"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := closeOwnedProfile(ctx, b.processIdentity, b.CDPEndpoint, b.PID, processIdentity, ownedEndpoint)
	if err != nil {
		b.Shutdown.Fallback = true
		b.Shutdown.Reason = err.Error()
	} else {
		b.Shutdown.GracefulExit = true
	}
}
