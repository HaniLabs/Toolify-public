package android

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const remoteControlProtocol = "workflow-android-control-v1"
const RemoteCleanupMethod = "remote-android-host-control-release-v1"

var remoteDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var remoteSessionID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// RemoteOwnership must be durably saved before the restricted control command.
// It identifies an authenticated host session, never a local OS process.
type RemoteOwnership struct {
	HostID        string `json:"host_id"`
	HostKeySHA256 string `json:"host_key_sha256"`
	Address       string `json:"address"`
	User          string `json:"user"`
	DeviceID      string `json:"device_id"`
	SessionID     string `json:"session_id"`
}

type RemoteControl struct {
	Binding       map[string]any
	ownership     RemoteOwnership
	nonce         string
	conn          net.Conn
	client        *ssh.Client
	session       *ssh.Session
	in            io.WriteCloser
	out           *bufio.Scanner
	done          chan struct{}
	waitErr       error
	mu            sync.Mutex
	seq           uint64
	failed        bool
	cleanup       bool
	committed     bool
	heartbeatStop chan struct{}
	closeOnce     sync.Once
	closeErr      error
}

func StartRemoteControl(ctx context.Context, cfg *RemoteHostConfig, device, session string, record func(RemoteOwnership) error) (*RemoteControl, error) {
	if record == nil {
		return nil, errors.New("durable remote ownership checkpoint required")
	}
	return openRemoteControl(ctx, cfg, RemoteOwnership{DeviceID: device, SessionID: session}, false, record)
}
func VerifyRemoteControlCleanup(ctx context.Context, cfg *RemoteHostConfig, owned RemoteOwnership) (*RemoteControl, error) {
	if cfg == nil || owned.HostID != cfg.HostID || owned.HostKeySHA256 != cfg.HostKeySHA256 || owned.Address != cfg.Address || owned.User != cfg.User {
		return nil, errors.New("matching remote host authority required for cleanup")
	}
	return openRemoteControl(ctx, cfg, owned, true, nil)
}
func openRemoteControl(ctx context.Context, cfg *RemoteHostConfig, owned RemoteOwnership, cleanup bool, record func(RemoteOwnership) error) (*RemoteControl, error) {
	if cfg == nil || cfg.validate() != nil || cfg.signer == nil || !remoteDeviceID.MatchString(owned.DeviceID) || !remoteSessionID.MatchString(owned.SessionID) {
		return nil, errors.New("valid configured remote host and exact device/session required")
	}
	owned.HostID, owned.HostKeySHA256, owned.Address, owned.User = cfg.HostID, cfg.HostKeySHA256, cfg.Address, cfg.User
	bootstrap, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(bootstrap, "tcp", cfg.Address)
	if err != nil {
		return nil, errors.New("remote host unreachable")
	}
	keep := false
	defer func() {
		if !keep {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(bootstrap, func() { conn.Close() })
	defer stop()
	deadline, _ := bootstrap.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return nil, errors.New("remote channel deadline unavailable")
	}
	sshCfg := &ssh.ClientConfig{User: cfg.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(cfg.signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(cfg.HostKeySHA256)) != 1 {
			return errors.New("host key mismatch")
		}
		return nil
	}}
	connection, chans, requests, err := ssh.NewClientConn(conn, cfg.Address, sshCfg)
	if err != nil {
		return nil, errors.New("remote SSH authentication failed")
	}
	client := ssh.NewClient(connection, chans, requests)
	channel, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, errors.New("remote session unavailable")
	}
	in, err := channel.StdinPipe()
	if err != nil {
		client.Close()
		return nil, errors.New("remote input unavailable")
	}
	out, err := channel.StdoutPipe()
	if err != nil {
		client.Close()
		return nil, errors.New("remote output unavailable")
	}
	channel.Stderr = io.Discard
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		client.Close()
		return nil, errors.New("remote nonce unavailable")
	}
	c := &RemoteControl{ownership: owned, nonce: hex.EncodeToString(nonce), conn: conn, client: client, session: channel, in: in, out: bufio.NewScanner(out), done: make(chan struct{}), cleanup: cleanup, heartbeatStop: make(chan struct{})}
	c.out.Buffer(make([]byte, 4096), 8<<20)
	if record != nil {
		if err = record(owned); err != nil {
			client.Close()
			return nil, err
		}
	}
	if bootstrap.Err() != nil {
		client.Close()
		return nil, bootstrap.Err()
	}
	verb := "control"
	if cleanup {
		verb = "cleanup"
	}
	if channel.Start(RemoteHostProtocol+" "+verb) != nil {
		client.Close()
		return nil, &CleanupError{errors.New("remote command dispatch unverified")}
	}
	go func() { c.waitErr = channel.Wait(); close(c.done) }()
	request, _ := json.Marshal(map[string]string{"protocol": remoteControlProtocol, "nonce": c.nonce, "host_id": cfg.HostID, "device_id": owned.DeviceID, "session_id": owned.SessionID})
	if _, err = in.Write(append(request, '\n')); err != nil {
		client.Close()
		return nil, &CleanupError{errors.New("remote admission write unverified")}
	}
	result, refused, err := c.readReply(0)
	if err != nil || bootstrap.Err() != nil {
		client.Close()
		return nil, &CleanupError{errors.New("remote admission response unverified")}
	}
	if refused != "" {
		client.Close()
		return nil, errors.New("remote host refused admission: " + refused)
	}
	owner, ok := result["remote_owner"].(map[string]any)
	if !ok || owner["host_id"] != owned.HostID || owner["device_id"] != owned.DeviceID || owner["session_id"] != owned.SessionID || result["device_lease_held"] != true {
		client.Close()
		return nil, &CleanupError{errors.New("remote ownership binding unverified")}
	}
	if cleanup {
		if result["method"] != RemoteCleanupMethod || result["device_commands_issued"] != false {
			client.Close()
			return nil, &CleanupError{errors.New("remote cleanup proof unverified")}
		}
	} else if result["runtime"] != "remote-usb" || result["cua_version"] != "0.9.1" || result["device_and_server_owned"] != false {
		client.Close()
		return nil, &CleanupError{errors.New("remote device binding unverified")}
	}
	c.Binding = result
	// Stop the bootstrap cancellation hook before returning a separately owned
	// lifetime. A cancellation that already started cannot become a ready session.
	if !stop() || bootstrap.Err() != nil {
		client.Close()
		return nil, &CleanupError{errors.New("remote admission canceled")}
	}
	if conn.SetDeadline(time.Time{}) != nil {
		client.Close()
		return nil, &CleanupError{errors.New("remote lifetime unavailable")}
	}
	keep = true
	go c.heartbeat()
	return c, nil
}
func (c *RemoteControl) Done() <-chan struct{} { return c.done }
func (c *RemoteControl) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}
func (c *RemoteControl) Ownership() RemoteOwnership { return c.ownership }
func (c *RemoteControl) readReply(seq uint64) (map[string]any, string, error) {
	if !c.out.Scan() {
		return nil, "", errors.New("remote reply unavailable")
	}
	var reply struct {
		Protocol  string         `json:"protocol"`
		Nonce     string         `json:"nonce"`
		HostID    string         `json:"host_id"`
		DeviceID  string         `json:"device_id"`
		SessionID string         `json:"session_id"`
		Seq       uint64         `json:"seq"`
		Result    map[string]any `json:"result"`
		Refused   string         `json:"refused"`
		Error     string         `json:"error"`
	}
	d := json.NewDecoder(bytes.NewReader(c.out.Bytes()))
	d.DisallowUnknownFields()
	if d.Decode(&reply) != nil || d.Decode(new(any)) != io.EOF || reply.Protocol != remoteControlProtocol || reply.Nonce != c.nonce || reply.HostID != c.ownership.HostID || reply.DeviceID != c.ownership.DeviceID || reply.SessionID != c.ownership.SessionID || reply.Seq != seq {
		return nil, "", errors.New("remote response identity or sequence invalid")
	}
	if reply.Refused != "" && seq == 0 && reply.Result == nil && reply.Error == "" {
		switch reply.Refused {
		case "device_busy", "device_not_authorized", "cua_version_unverified", "matching_remote_ownership_required", "prior_device_outcome_unresolved", "session_id_already_used":
			return nil, reply.Refused, nil
		}
	}
	if reply.Error != "" || reply.Refused != "" || reply.Result == nil {
		return nil, "", errors.New("remote control failed; outcome unknown")
	}
	return reply.Result, "", nil
}
func (c *RemoteControl) exchange(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	if c.failed {
		return nil, &CleanupError{errors.New("remote control fenced")}
	}
	data, err := json.Marshal(map[string]any{"session_id": c.ownership.SessionID, "seq": c.seq + 1, "ack": c.seq, "tool": tool, "arguments": args})
	if err != nil || len(data) > 32000 {
		return nil, errors.New("remote request invalid or exceeds limit")
	}
	bounded, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	deadline, _ := bounded.Deadline()
	if c.conn.SetDeadline(deadline) != nil {
		return nil, c.fail()
	}
	stop := context.AfterFunc(bounded, func() { c.conn.Close() })
	defer stop()
	c.seq++
	if _, err = c.in.Write(append(data, '\n')); err != nil {
		return nil, c.fail()
	}
	result, _, err := c.readReply(c.seq)
	if err != nil || bounded.Err() != nil || !stop() {
		return nil, c.fail()
	}
	// A valid release reply is followed by normal host exit; that exit may
	// close the socket before resetting its deadline. Close still requires
	// the verified reply and successful SSH exit status.
	if tool != "remote_release" && c.conn.SetDeadline(time.Time{}) != nil {
		return nil, c.fail()
	}
	return result, nil
}
func (c *RemoteControl) fail() error {
	c.failed = true
	c.conn.Close()
	return &CleanupError{errors.New("remote control outcome or release unverified")}
}
func (c *RemoteControl) Call(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cleanup {
		return nil, errors.New("cleanup guard cannot command a device")
	}
	switch tool {
	case "android_launch", "android_snapshot", "android_tap", "android_back", "android_type", "android_key", "android_scroll", "android_logcat", "android_battery":
	default:
		return nil, errors.New("unsupported remote device tool")
	}
	if args == nil {
		args = map[string]any{}
	}
	return c.exchange(ctx, tool, args)
}
func (c *RemoteControl) Commit(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cleanup || c.committed {
		return errors.New("uncommitted remote cleanup guard required")
	}
	r, err := c.exchange(ctx, "remote_cleanup_commit", map[string]any{})
	if err != nil {
		return err
	}
	if r["committed"] != true {
		return c.fail()
	}
	c.committed = true
	return nil
}
func (c *RemoteControl) heartbeat() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.heartbeatStop:
			return
		case <-c.done:
			return
		case <-ticker.C:
			c.mu.Lock()
			select {
			case <-c.heartbeatStop:
				c.mu.Unlock()
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			r, err := c.exchange(ctx, "remote_ping", map[string]any{})
			cancel()
			if err == nil && r["alive"] != true {
				err = c.fail()
			}
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}
}
func (c *RemoteControl) Close() error {
	c.closeOnce.Do(func() {
		close(c.heartbeatStop)
		locked := make(chan struct{})
		go func() { c.mu.Lock(); close(locked) }()
		select {
		case <-locked:
		case <-time.After(2 * time.Second):
			c.conn.Close()
			<-locked
			c.failed = true
		}
		defer c.mu.Unlock()
		defer c.client.Close()
		defer c.conn.Close()
		if c.failed {
			c.closeErr = &CleanupError{errors.New("remote control outcome or release unverified")}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if !c.cleanup {
			r, err := c.exchange(ctx, "remote_release", map[string]any{})
			if err != nil {
				c.closeErr = err
				return
			}
			if r["released"] != true || r["device_and_server_retained"] != true {
				c.closeErr = c.fail()
				return
			}
		}
		c.in.Close()
		select {
		case <-c.done:
			if c.waitErr != nil {
				c.closeErr = &CleanupError{errors.New("remote command exit unverified")}
			}
		case <-ctx.Done():
			c.closeErr = c.fail()
		}
	})
	return c.closeErr
}
