package android

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"
)

type APKInfo struct {
	SHA256      string   `json:"sha256"`
	Package     string   `json:"package"`
	VersionCode string   `json:"version_code"`
	Signers     []string `json:"signer_sha256"`
	Size        int64    `json:"size_bytes"`
	Inspection  string   `json:"inspection"`
}
type cappedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if w.Len()+n > 65536 {
		w.exceeded = true
		return n, nil
	}
	_, err := w.Buffer.Write(p)
	return n, err
}
func InspectAPK(ctx context.Context, python, script, path string) (APKInfo, error) {
	var info APKInfo
	ctx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, script, path)
	configureProcess(cmd)
	cmd.Cancel = func() error { forceProcess(cmd); return nil }
	cmd.WaitDelay = 2 * time.Second
	var out cappedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.exceeded {
		return info, errors.New("bounded APK signature/manifest inspection failed")
	}
	if json.Unmarshal(out.Bytes(), &info) != nil {
		return info, errors.New("invalid APK inspection response")
	}
	return info, nil
}

func StartProvisioned(ctx context.Context, python, bridge, state, pkg, apk, digest string) (*Client, error) {
	return start(ctx, python, bridge, state, pkg, apk, digest)
}
