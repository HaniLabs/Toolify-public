package android

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func controlSSHFixture(t *testing.T, mode string) (*RemoteHostConfig, *atomic.Int32) {
	t.Helper()
	host, _ := remoteSigner(t)
	user, _ := remoteSigner(t)
	calls := &atomic.Int32{}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "tester" || !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errors.New("denied")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(6 * time.Second))
				server, chans, requests, e := ssh.NewServerConn(conn, cfg)
				if e != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range chans {
					if incoming.ChannelType() != "session" {
						incoming.Reject(ssh.Prohibited, "session only")
						continue
					}
					ch, requests, e := incoming.Accept()
					if e != nil {
						return
					}
					defer ch.Close()
					for req := range requests {
						var command struct{ Command string }
						if req.Type != "exec" || ssh.Unmarshal(req.Payload, &command) != nil {
							req.Reply(false, nil)
							continue
						}
						if command.Command != RemoteHostProtocol+" control" && command.Command != RemoteHostProtocol+" cleanup" {
							req.Reply(false, nil)
							continue
						}
						calls.Add(1)
						req.Reply(true, nil)
						decoder := json.NewDecoder(ch)
						var initial map[string]string
						if decoder.Decode(&initial) != nil {
							return
						}
						identity := map[string]any{}
						for k, v := range initial {
							identity[k] = v
						}
						send := func(seq uint64, result map[string]any) {
							identity["seq"] = seq
							identity["result"] = result
							if mode == "nonce" {
								identity["nonce"] = "wrong"
							}
							json.NewEncoder(ch).Encode(identity)
						}
						exit := func(code uint32) { ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code})) }
						if mode == "refused" {
							identity["seq"] = 0
							identity["refused"] = "device_busy"
							json.NewEncoder(ch).Encode(identity)
							exit(75)
							return
						}
						owner := map[string]any{"host_id": initial["host_id"], "device_id": initial["device_id"], "session_id": initial["session_id"], "package": "com.android.settings"}
						cleanup := strings.HasSuffix(command.Command, "cleanup")
						if cleanup {
							send(0, map[string]any{"remote_owner": owner, "device_lease_held": true, "method": RemoteCleanupMethod, "device_commands_issued": false})
						} else {
							send(0, map[string]any{"remote_owner": owner, "device_lease_held": true, "runtime": "remote-usb", "cua_version": "0.9.1", "device_and_server_owned": false})
						}
						seq := uint64(0)
						for {
							var request struct {
								Seq       uint64         `json:"seq"`
								Ack       uint64         `json:"ack"`
								Session   string         `json:"session_id"`
								Tool      string         `json:"tool"`
								Arguments map[string]any `json:"arguments"`
							}
							if decoder.Decode(&request) != nil {
								exit(0)
								return
							}
							if request.Seq != seq+1 || request.Ack != seq || request.Session != initial["session_id"] {
								exit(1)
								return
							}
							seq++
							switch request.Tool {
							case "remote_release":
								send(seq, map[string]any{"released": true, "device_and_server_retained": true})
								exit(0)
								return
							case "remote_ping":
								send(seq, map[string]any{"alive": true})
							case "remote_cleanup_commit":
								send(seq, map[string]any{"committed": true})
							default:
								if mode == "hang" {
									io.Copy(io.Discard, ch)
									return
								}
								send(seq, map[string]any{"fixture": true})
							}
						}
					}
				}
			}()
		}
	}()
	return &RemoteHostConfig{Address: listener.Addr().String(), User: "tester", HostID: "12345678-1234-1234-1234-123456789abc", HostKeySHA256: ssh.FingerprintSHA256(host.PublicKey()), signer: user}, calls
}
func TestRemoteControlCheckpointSequenceAndRelease(t *testing.T) {
	cfg, calls := controlSSHFixture(t, "valid")
	recorded := false
	client, err := StartRemoteControl(context.Background(), cfg, "phone", strings.Repeat("a", 32), func(o RemoteOwnership) error {
		if calls.Load() != 0 {
			t.Fatal("command preceded ownership checkpoint")
		}
		recorded = true
		return nil
	})
	if err != nil || !recorded {
		t.Fatal(err)
	}
	if _, err = client.Call(context.Background(), "shell", nil); err == nil {
		t.Fatal("arbitrary tool accepted")
	}
	if _, err = client.Call(context.Background(), "android_type", map[string]any{"text": strings.Repeat("x", 32001)}); err == nil {
		t.Fatal("oversized request")
	}
	result, err := client.Call(context.Background(), "android_battery", nil)
	if err != nil || result["fixture"] != true {
		t.Fatal(result, err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestRemoteControlNoDispatchAfterCheckpointFailure(t *testing.T) {
	cfg, calls := controlSSHFixture(t, "valid")
	sentinel := errors.New("checkpoint failed")
	_, err := StartRemoteControl(context.Background(), cfg, "phone", strings.Repeat("b", 32), func(RemoteOwnership) error { return sentinel })
	if !errors.Is(err, sentinel) || calls.Load() != 0 {
		t.Fatal(err, calls.Load())
	}
}
func TestRemoteControlRefusalAndUncertainResponseDiffer(t *testing.T) {
	for _, mode := range []string{"refused", "nonce"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := controlSSHFixture(t, mode)
			_, err := StartRemoteControl(context.Background(), cfg, "phone", strings.Repeat("c", 32), func(RemoteOwnership) error { return nil })
			var uncertain *CleanupError
			if err == nil || errors.As(err, &uncertain) != (mode == "nonce") {
				t.Fatal(err)
			}
		})
	}
}
func TestRemoteControlCanceledCallFencesClose(t *testing.T) {
	cfg, _ := controlSSHFixture(t, "hang")
	c, err := StartRemoteControl(context.Background(), cfg, "phone", strings.Repeat("d", 32), func(RemoteOwnership) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err = c.Call(ctx, "android_battery", nil)
	var uncertain *CleanupError
	if !errors.As(err, &uncertain) {
		t.Fatal(err)
	}
	if c.Close() == nil {
		t.Fatal("lost channel reported clean")
	}
}
func TestRemoteControlCleanupCommitAndAbort(t *testing.T) {
	cfg, _ := controlSSHFixture(t, "valid")
	owned := RemoteOwnership{HostID: cfg.HostID, HostKeySHA256: cfg.HostKeySHA256, Address: cfg.Address, User: cfg.User, DeviceID: "phone", SessionID: strings.Repeat("e", 32)}
	for _, commit := range []bool{false, true} {
		guard, err := VerifyRemoteControlCleanup(context.Background(), cfg, owned)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = guard.Call(context.Background(), "android_battery", nil); err == nil {
			t.Fatal("cleanup sent device action")
		}
		if commit {
			if err = guard.Commit(context.Background()); err != nil {
				t.Fatal(err)
			}
			if guard.Commit(context.Background()) == nil {
				t.Fatal("duplicate commit")
			}
		}
		if err = guard.Close(); err != nil {
			t.Fatal(err)
		}
	}
	owned.HostID = "87654321-1234-1234-1234-123456789abc"
	if _, err := VerifyRemoteControlCleanup(context.Background(), cfg, owned); err == nil {
		t.Fatal("changed host authority accepted")
	}
}

// The product facade must use SSH lifecycle methods, even though Client also
// supports local subprocess helpers. In particular it must never signal a PID.
func TestRemoteClientFacade(t *testing.T) {
	cfg, _ := controlSSHFixture(t, "normal")
	remote, err := StartRemoteControl(context.Background(), cfg, "phone", strings.Repeat("a", 32), func(RemoteOwnership) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	client := RemoteClient(remote)
	if client == nil || !client.Alive() || client.Done() != remote.Done() || client.Binding["runtime"] != "remote-usb" {
		t.Fatal("remote facade lost binding or lifetime")
	}
	if _, err := client.Call(context.Background(), "android_battery", nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if client.Alive() {
		t.Fatal("remote client remained live")
	}
	if err := client.Close(); err != nil {
		t.Fatal("close not idempotent", err)
	}
}
