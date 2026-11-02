package collector

import (
	"context"
	"encoding/json"
	"errors"
)

// DOMSnapshot observes the already-bound page target without running page
// JavaScript. Its contents are untrusted page data, not evidence of an action
// or of a particular visible result. Callers must separately prove target,
// document, visibility, completeness and policy binding before using it.
// This low-level primitive is not exposed as a workflow operation.
func (c *CDP) DOMSnapshot(ctx context.Context) (json.RawMessage, error) {
	if c.parent != nil || c.TargetID == "" || c.TargetType != "page" {
		return nil, errors.New("DOM snapshot requires an attested page target")
	}
	c.mu.Lock()
	ready := c.conn != nil && !c.stopping
	c.mu.Unlock()
	if !ready {
		return nil, errors.New("DOM snapshot requires an active observer")
	}
	raw, err := c.call(ctx, "DOMSnapshot.captureSnapshot", map[string]any{"computedStyles": []string{"display", "visibility"}, "includeDOMRects": true})
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 4<<20 || !json.Valid(raw) {
		return nil, errors.New("DOM snapshot exceeds the bounded observation contract")
	}
	return raw, nil
}
