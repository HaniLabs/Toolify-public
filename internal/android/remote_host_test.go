package android

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func remoteSigner(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}
func remoteServer(t *testing.T, mode string) (*RemoteHostConfig, *atomic.Int32) {
	t.Helper()
	host, _ := remoteSigner(t)
	user, _ := remoteSigner(t)
	commands := &atomic.Int32{}
	server := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "tester" || !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errors.New("refused")
		}
		return nil, nil
	}}
	server.AddHostKey(host)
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
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				c, chans, requests, e := ssh.NewServerConn(conn, server)
				if e != nil {
					return
				}
				defer c.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range chans {
					if incoming.ChannelType() != "session" {
						incoming.Reject(ssh.Prohibited, "session only")
						continue
					}
					ch, reqs, e := incoming.Accept()
					if e != nil {
						return
					}
					defer ch.Close()
					for req := range reqs {
						var exec struct{ Command string }
						if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil || exec.Command != RemoteInventoryCommand {
							req.Reply(false, nil)
							continue
						}
						commands.Add(1)
						req.Reply(true, nil)
						if mode == "hang" {
							io.Copy(io.Discard, ch)
							time.Sleep(time.Second)
							return
						}
						var request map[string]string
						if json.NewDecoder(io.LimitReader(ch, 4096)).Decode(&request) != nil {
							return
						}
						reply := map[string]string{"protocol": RemoteHostProtocol, "nonce": request["nonce"], "host_id": "12345678-1234-1234-1234-123456789abc", "cua_version": "0.9.1", "server_version": "0029", "inventory": "phone device usb:1-2 model:Test transport_id:7\n"}
						switch mode {
						case "nonce":
							reply["nonce"] = "old"
						case "host":
							reply["host_id"] = "87654321-1234-1234-1234-123456789abc"
						case "version":
							reply["cua_version"] = "unknown"
						case "adb":
							reply["server_version"] = "0028"
						case "inventory":
							reply["inventory"] += reply["inventory"]
						case "oversized":
							reply["inventory"] = strings.Repeat("x", 300000)
						}
						json.NewEncoder(ch).Encode(reply)
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						return
					}
				}
			}()
		}
	}()
	return &RemoteHostConfig{Address: listener.Addr().String(), User: "tester", HostID: "12345678-1234-1234-1234-123456789abc", HostKeySHA256: ssh.FingerprintSHA256(host.PublicKey()), signer: user}, commands
}
func TestRemoteHostAuthenticatedInventoryAndRefusals(t *testing.T) {
	for _, mode := range []string{"valid", "nonce", "host", "version", "adb", "inventory", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			cfg, commands := remoteServer(t, mode)
			r := CheckRemoteHost(context.Background(), cfg)
			if commands.Load() != 1 || !r.SSHAuthenticated {
				t.Fatal("SSH session not established", r)
			}
			if mode == "valid" {
				if r.Status != "observed" || len(r.Devices) != 1 || !r.Devices[0].USBCandidate || r.ServerVersion != 41 {
					t.Fatal(r)
				}
			} else if r.Status != "unavailable" || len(r.Devices) != 0 || r.HostID != "" {
				t.Fatal("unverified metadata escaped", r)
			}
		})
	}
	for _, mode := range []string{"host-key", "client-key"} {
		t.Run(mode, func(t *testing.T) {
			cfg, commands := remoteServer(t, "valid")
			other, _ := remoteSigner(t)
			if mode == "host-key" {
				cfg.HostKeySHA256 = ssh.FingerprintSHA256(other.PublicKey())
			} else {
				cfg.signer = other
			}
			r := CheckRemoteHost(context.Background(), cfg)
			if r.SSHAuthenticated || r.Status != "unavailable" || commands.Load() != 0 {
				t.Fatal("authentication failure sent inventory", r)
			}
		})
	}
}
func TestRemoteHostCancellation(t *testing.T) {
	cfg, _ := remoteServer(t, "hang")
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := CheckRemoteHost(ctx, cfg)
	if r.Status != "unavailable" || time.Since(start) > time.Second {
		t.Fatal(r)
	}
}
func TestRemoteHostPrivateConfiguration(t *testing.T) {
	root := t.TempDir()
	_, key := remoteSigner(t)
	host, _ := remoteSigner(t)
	keyfile := filepath.Join(root, "key")
	os.WriteFile(keyfile, key, 0600)
	cfg := RemoteHostConfig{Address: "127.0.0.1:2222", User: "tester", HostID: "12345678-1234-1234-1234-123456789abc", HostKeySHA256: ssh.FingerprintSHA256(host.PublicKey()), IdentityFile: keyfile}
	path := filepath.Join(root, "config.json")
	write := func(c RemoteHostConfig) { b, _ := json.Marshal(c); os.WriteFile(path, b, 0600) }
	write(cfg)
	loaded, err := LoadRemoteHostConfig(path)
	if err != nil || loaded.signer == nil {
		t.Fatal(err)
	}
	for _, address := range []string{"host.example:22", "0.0.0.0:22", "224.0.0.1:22", "127.0.0.1:022", "127.0.0.1:0"} {
		bad := cfg
		bad.Address = address
		write(bad)
		if _, e := LoadRemoteHostConfig(path); e == nil {
			t.Fatal("bad address accepted", address)
		}
	}
	write(cfg)
	os.Chmod(keyfile, 0644)
	if _, e := LoadRemoteHostConfig(path); e == nil {
		t.Fatal("public identity file accepted")
	}
	os.Chmod(keyfile, 0600)
	link := filepath.Join(root, "link")
	os.Symlink(keyfile, link)
	bad := cfg
	bad.IdentityFile = link
	write(bad)
	if _, e := LoadRemoteHostConfig(path); e == nil {
		t.Fatal("symlink accepted")
	}
	write(cfg)
	os.Chmod(path, 0644)
	if _, e := LoadRemoteHostConfig(path); e == nil {
		t.Fatal("public config accepted")
	}
	if r := CheckRemoteHost(context.Background(), nil); r.Status != "unconfigured" || len(r.Devices) != 0 {
		t.Fatal(r)
	}
}
