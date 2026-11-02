package service

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Predicates describe exact labels/roles in the captured window. They do not
// establish application-wide completeness, authentication, or business effects.
func matchMacUI(raw []byte, expected DesktopExpectation, snapshot string, binding cua.NativeBinding) bool {
	if len(raw) > 2<<20 {
		return false
	}
	var tree cua.NativeSnapshot
	if json.Unmarshal(raw, &tree) != nil || tree.ID == "" || tree.ID != snapshot || tree.Truncated || !tree.ScreenshotValid || tree.PID != binding.PID || tree.WindowID != binding.WindowID || tree.WindowTitle != binding.WindowTitle || len(tree.Nodes) > 500 {
		return false
	}
	b := tree.WindowBounds
	finite := func(values ...float64) bool {
		for _, v := range values {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return false
			}
		}
		return true
	}
	if !finite(b.X, b.Y, b.Width, b.Height) || b.Width <= 0 || b.Height <= 0 {
		return false
	}
	counts := make([]int, len(expected.DesktopUI.Nodes))
	values := make([]bool, len(counts))
	seen := map[string]bool{}
	for _, node := range tree.Nodes {
		if node.Token == "" || seen[node.Token] {
			return false
		}
		seen[node.Token] = true
		f := node.Frame
		if !finite(f.X, f.Y, f.W, f.H) || f.W <= 0 || f.H <= 0 || f.X < b.X || f.Y < b.Y || f.X+f.W > b.X+b.Width || f.Y+f.H > b.Y+b.Height {
			continue
		}
		for i, want := range expected.DesktopUI.Nodes {
			if node.Label == want.Name && node.Role == want.Role {
				counts[i]++
				value, ok := node.Value.(string)
				values[i] = want.Value == nil || ok && value == *want.Value
			}
		}
	}
	for i, count := range counts {
		if count != 1 || !values[i] {
			return false
		}
	}
	return true
}

// Caller holds capture.mu. Only the latest protected observation from this
// exact task/session/process/window can establish completion.
func (s *Service) macOutcome(t Task, c *Capture, end evidence.Event) bool {
	if c.MacOS == nil || c.TaskID != t.ID || t.RunID != c.Scope.RunID || t.AccountID != c.Scope.AccountID {
		return false
	}
	b := c.MacOS.Binding
	expected, err := parseDesktopExpectation(t.Expected, b.WindowTitle)
	if err != nil {
		return false
	}
	if end.AccountID != t.AccountID || end.RunID != t.RunID || end.Kind != "action.end" || c.LastSnapshot == "" || c.LastSnapshot != stringArg(end.Data, "snapshot_id") || end.Data["tool"] != "desktop_snapshot" || end.Data["succeeded"] != true || end.EnvironmentID != c.Scope.EnvironmentID || end.TargetID != strconv.Itoa(b.WindowID) || end.SessionID != c.MacOS.Ownership.Session || end.ProcessID != b.PID || end.TargetType != "macos-window" {
		return false
	}
	age := time.Since(end.Received)
	if age < 0 || age > 30*time.Second {
		return false
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil || len(refs) != 1 {
		return false
	}
	run, id, ok := strings.Cut(refs[0], "/")
	if !ok || run != t.RunID {
		return false
	}
	artifact, found := s.findEvent(t.AccountID, run, id)
	if !found || artifact.Kind != "desktop.ui" || artifact.Artifact == "" || artifact.EnvironmentID != end.EnvironmentID || artifact.TargetID != end.TargetID || artifact.SessionID != end.SessionID || artifact.ProcessID != end.ProcessID || artifact.TargetType != end.TargetType || artifact.Sequence >= end.Sequence || len(artifact.Links) != 1 || len(end.Links) != 1 || artifact.Links[0].ActionID == "" || artifact.Links[0].ActionID != end.Links[0].ActionID {
		return false
	}
	raw, err := s.Evidence.Raw(t.AccountID, run, artifact.Artifact)
	return err == nil && matchMacUI(raw, expected, c.LastSnapshot, b)
}
