package android

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const RemoteHostProtocol = "workflow-android-host-v1"
const RemoteInventoryCommand = RemoteHostProtocol + " inventory"

var hostIDPattern = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var sshUserPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// RemoteHostConfig is startup-only authority. Its signer is never serialized.
// There is deliberately no caller-supplied remote command or ADB endpoint.
type RemoteHostConfig struct {
	Address       string `json:"address"`
	User          string `json:"user"`
	HostID        string `json:"host_id"`
	HostKeySHA256 string `json:"host_key_sha256"`
	IdentityFile  string `json:"identity_file"`
	signer        ssh.Signer
}

func privateRemoteFile(path string, limit int64) ([]byte, error) {
	if runtime.GOOS == "windows" || !filepath.IsAbs(path) {
		return nil, errors.New("private remote-host files require absolute paths and validated Unix permissions")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("remote-host input must be a private regular file without symlinks")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("remote-host input unavailable")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0077 != 0 {
		return nil, errors.New("remote-host input changed during open")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("remote-host input exceeds limit or cannot be read")
	}
	return b, nil
}

func LoadRemoteHostConfig(path string) (*RemoteHostConfig, error) {
	if path == "" {
		return nil, nil
	}
	b, err := privateRemoteFile(path, 16384)
	if err != nil {
		return nil, err
	}
	var cfg RemoteHostConfig
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid remote-host configuration")
	}
	if err = cfg.validate(); err != nil {
		return nil, err
	}
	key, err := privateRemoteFile(cfg.IdentityFile, 65536)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	cfg.signer, err = ssh.ParsePrivateKey(key)
	if err != nil || cfg.signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("remote host requires an unencrypted private Ed25519 test/service key")
	}
	return &cfg, nil
}

func (cfg *RemoteHostConfig) validate() error {
	host, port, err := net.SplitHostPort(cfg.Address)
	ip := net.ParseIP(host)
	n, pe := strconv.ParseUint(port, 10, 16)
	fp, fe := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(cfg.HostKeySHA256, "SHA256:"))
	if err != nil || ip == nil || ip.IsUnspecified() || ip.IsMulticast() || pe != nil || n == 0 || strconv.FormatUint(n, 10) != port || !sshUserPattern.MatchString(cfg.User) || !hostIDPattern.MatchString(cfg.HostID) || !strings.HasPrefix(cfg.HostKeySHA256, "SHA256:") || fe != nil || len(fp) != 32 {
		return errors.New("remote host requires literal IP:port, fixed SSH user, host UUID and SHA256 host-key fingerprint")
	}
	return nil
}

type RemoteHostReport struct {
	CheckedAt        time.Time    `json:"checked_at"`
	Status           string       `json:"status"`
	Reason           string       `json:"reason,omitempty"`
	HostID           string       `json:"host_id,omitempty"`
	SSHAuthenticated bool         `json:"ssh_authenticated"`
	Protocol         string       `json:"protocol,omitempty"`
	CUAVersion       string       `json:"cua_version,omitempty"`
	ServerVersion    uint64       `json:"server_version,omitempty"`
	Devices          []HostDevice `json:"devices"`
	Scope            string       `json:"scope"`
}

type remoteOutput struct {
	data  []byte
	limit int
}

func (b *remoteOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		return 0, errors.New("remote reply exceeds bound")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func CheckRemoteHost(ctx context.Context, cfg *RemoteHostConfig) RemoteHostReport {
	r := RemoteHostReport{CheckedAt: time.Now().UTC(), Status: "unconfigured", Devices: []HostDevice{}, Scope: "Authenticated SSH host inventory only. Pinned host key and explicit client key; host UUID and nonce checked. ADB metadata and Cua version are host assertions, not physical-device identity, account isolation, app readiness or remote capture. No ADB forwarding, daemon startup, device command or attachment."}
	if cfg == nil {
		return r
	}
	r.Status = "unavailable"
	if cfg.validate() != nil || cfg.signer == nil {
		r.Reason = "invalid_configuration"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		r.Reason = "host_unreachable"
		return r
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		r.Reason = "channel_deadline_failed"
		return r
	}
	sshCfg := &ssh.ClientConfig{User: cfg.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(cfg.signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if subtle.ConstantTimeCompare([]byte(ssh.FingerprintSHA256(key)), []byte(cfg.HostKeySHA256)) != 1 {
			return errors.New("host key mismatch")
		}
		return nil
	}}
	c, chans, requests, err := ssh.NewClientConn(conn, cfg.Address, sshCfg)
	if err != nil {
		r.Reason = "ssh_authentication_failed"
		return r
	}
	client := ssh.NewClient(c, chans, requests)
	defer client.Close()
	r.SSHAuthenticated = true
	session, err := client.NewSession()
	if err != nil {
		r.Reason = "host_session_failed"
		return r
	}
	defer session.Close()
	nonceBytes := make([]byte, 32)
	if _, err = rand.Read(nonceBytes); err != nil {
		r.Reason = "nonce_unavailable"
		return r
	}
	nonce := hex.EncodeToString(nonceBytes)
	request, _ := json.Marshal(map[string]string{"protocol": RemoteHostProtocol, "nonce": nonce})
	session.Stdin = bytes.NewReader(append(request, '\n'))
	out := &remoteOutput{limit: 256 << 10}
	session.Stdout = out
	session.Stderr = io.Discard
	if session.Run(RemoteInventoryCommand) != nil || ctx.Err() != nil {
		r.Reason = "host_inventory_command_failed"
		return r
	}
	var reply struct {
		Protocol      string `json:"protocol"`
		Nonce         string `json:"nonce"`
		HostID        string `json:"host_id"`
		CUAVersion    string `json:"cua_version"`
		ServerVersion string `json:"server_version"`
		Inventory     string `json:"inventory"`
	}
	d := json.NewDecoder(bytes.NewReader(out.data))
	d.DisallowUnknownFields()
	if d.Decode(&reply) != nil || d.Decode(new(any)) != io.EOF || reply.Protocol != RemoteHostProtocol || reply.Nonce != nonce || reply.HostID != cfg.HostID || reply.CUAVersion != "0.9.1" {
		r.Reason = "host_contract_mismatch"
		return r
	}
	v, err := parseHex(reply.ServerVersion)
	if err != nil || len(reply.ServerVersion) != 4 || v != 41 {
		r.Reason = "adb_version_unverified"
		return r
	}
	devices, err := parseDevices(reply.Inventory)
	if err != nil {
		r.Reason = "invalid_host_inventory"
		return r
	}
	r.Status, r.HostID, r.Protocol, r.CUAVersion, r.ServerVersion, r.Devices = "observed", reply.HostID, reply.Protocol, reply.CUAVersion, v, devices
	return r
}
