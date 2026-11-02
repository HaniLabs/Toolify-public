package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/storage"
)

var apkDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

const maxAPKBytes int64 = 256 << 20

func (s *Service) androidApp(digest, pkg string) (android.APKInfo, string, error) {
	var info android.APKInfo
	if !apkDigest.MatchString(digest) {
		return info, "", errors.New("invalid APK digest")
	}
	base := filepath.Join(s.root, "android-apps", digest)
	raw, e := os.ReadFile(base + ".json")
	if e != nil || json.Unmarshal(raw, &info) != nil || info.SHA256 != digest || info.Package != pkg || info.Size < 1 || info.Size > maxAPKBytes || len(info.Signers) == 0 {
		return info, "", errors.New("imported APK metadata unavailable or package mismatch")
	}
	return info, base + ".apk", nil
}

func (s *Service) importAndroidApp(ctx context.Context, principal string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || s.AndroidPython == "" || s.AndroidBridge == "" {
		return nil, errors.New("configured measured Android runtime required")
	}
	for k := range args {
		if !contains([]string{"source_path", "sha256", "package"}, k) {
			return nil, errors.New("unsupported APK import field")
		}
	}
	source, digest, pkg := stringArg(args, "source_path"), stringArg(args, "sha256"), stringArg(args, "package")
	if !filepath.IsAbs(source) || !apkDigest.MatchString(digest) || !androidPackage.MatchString(pkg) || len(pkg) > 200 {
		return nil, errors.New("absolute local source_path, exact sha256 and package required")
	}
	s.androidAppsMu.Lock()
	defer s.androidAppsMu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	// Snapshot only a regular file. Lstat rejects a final symlink; SameFile
	// rechecks the opened identity. No directory/network source or URL is accepted.
	before, e := os.Lstat(source)
	if e != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maxAPKBytes {
		return nil, errors.New("bounded regular APK file required")
	}
	f, e := android.OpenAPKSource(source)
	if e != nil {
		return nil, errors.New("APK source unavailable")
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, errors.New("APK source identity changed")
	}
	dir := filepath.Join(s.root, "android-apps")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	snapshot, e := os.CreateTemp(dir, ".import-*.apk")
	if e != nil {
		return nil, e
	}
	defer os.Remove(snapshot.Name())
	defer snapshot.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(snapshot, h), io.LimitReader(f, maxAPKBytes+1))
	if e != nil || n < 1 || n > maxAPKBytes || hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, errors.New("APK bytes do not match expected digest or size")
	}
	if e = snapshot.Sync(); e != nil {
		return nil, e
	}
	if e = snapshot.Close(); e != nil {
		return nil, e
	}
	info, e := android.InspectAPK(ctx, s.AndroidPython, filepath.Join(filepath.Dir(s.AndroidBridge), "apk.py"), snapshot.Name())
	if e != nil {
		return nil, e
	}
	if info.SHA256 != digest || info.Package != pkg || info.Size != n || len(info.Signers) == 0 || len(info.Signers) > 16 {
		return nil, errors.New("APK inspection does not match owner selection")
	}
	for _, signer := range info.Signers {
		if !apkDigest.MatchString(signer) {
			return nil, errors.New("APK signer observation invalid")
		}
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	destination := filepath.Join(dir, digest+".apk")
	// Replacement is byte-identical by the expected digest. Metadata is
	// committed last; an orphan APK after a crash is not an admitted environment.
	if e = os.Rename(snapshot.Name(), destination); e != nil {
		return nil, e
	}
	if e = storage.WriteJSON(filepath.Join(dir, digest+".json"), info); e != nil {
		return nil, e
	}
	return info, nil
}
