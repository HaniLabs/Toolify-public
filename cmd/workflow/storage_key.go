package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Filesystem ownership is the authority for offline maintenance, as for serve.
// No HTTP token is read and no scheduler, browser or workflow is started.
func maintainStorageKey(ctx context.Context, root, expected string, rotate bool) (any, error) {
	if rotate && expected == "" {
		return nil, errors.New("storage-key-rotate requires --expected-key-id; inspect storage-key-status first")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(filepath.Join(abs, "evidence"))
	if err != nil || !info.IsDir() {
		return nil, errors.New("existing evidence store required")
	}
	lock := flock.New(filepath.Join(abs, "service.lock"), flock.SetPermissions(0600))
	defer lock.Close()
	locked, err := lock.TryLock()
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, errors.New("stop the service before storage key maintenance; state directory is already owned")
	}
	store, err := evidence.New(filepath.Join(abs, "evidence"))
	if err != nil {
		return nil, err
	}
	if !rotate {
		return store.KeyStatus(), nil
	}
	// Establish a durable attempt record before any key change, even if the
	// process is killed before a completion record can be written.
	id := evidence.ID()
	writeAudit := func(phase string, result any, operationErr error) error {
		row := map[string]any{"at": time.Now().UTC(), "principal": "local-owner", "operation": "storage.key.rotate", "maintenance_id": id, "phase": phase, "expected_key_id": expected, "result": result}
		if operationErr != nil {
			row["error"] = operationErr.Error()
		}
		f, e := os.OpenFile(filepath.Join(abs, "audit.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(row); e != nil {
			return e
		}
		return f.Sync()
	}
	if err = writeAudit("started", store.KeyStatus(), nil); err != nil {
		return nil, err
	}
	report, err := store.RotateKey(ctx, expected)
	return report, errors.Join(err, writeAudit("finished", report, err))
}
