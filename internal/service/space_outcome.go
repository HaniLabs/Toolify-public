package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

type DesktopNodeExpectation struct {
	Name  string  `json:"name"`
	Role  string  `json:"role"`
	Value *string `json:"value,omitempty"`
}
type DesktopExpectation struct {
	DesktopUI struct {
		WindowTitle string                   `json:"window_title"`
		Nodes       []DesktopNodeExpectation `json:"nodes"`
	} `json:"desktop_ui"`
}

func parseDesktopExpectation(raw []byte, title string) (DesktopExpectation, error) {
	var result DesktopExpectation
	bad := errors.New("desktop_ui requires the configured window_title and 1..16 distinct exact name/role predicates with optional value")
	if len(raw) > 16384 {
		return result, bad
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil {
		return result, bad
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return result, bad
	}
	if title == "" || result.DesktopUI.WindowTitle != title || len(result.DesktopUI.Nodes) == 0 || len(result.DesktopUI.Nodes) > 16 {
		return result, bad
	}
	seen := map[string]bool{}
	for _, n := range result.DesktopUI.Nodes {
		if strings.TrimSpace(n.Name) == "" || len(n.Name) > 512 || strings.TrimSpace(n.Role) == "" || len(n.Role) > 64 || (n.Value != nil && len(*n.Value) > 4096) {
			return result, bad
		}
		key := n.Name + "\x00" + n.Role
		if strings.ContainsRune(n.Name, 0) || strings.ContainsRune(n.Role, 0) || seen[key] {
			return result, bad
		}
		seen[key] = true
	}
	return result, nil
}
func matchDesktopUI(raw []byte, expected DesktopExpectation, snapshot string) bool {
	if len(raw) > 2<<20 {
		return false
	}
	var tree spaces.Snapshot
	if json.Unmarshal(raw, &tree) != nil || tree.ID == "" || tree.ID != snapshot || tree.Truncated || len(tree.Nodes) > 2048 {
		return false
	}
	counts := make([]int, len(expected.DesktopUI.Nodes))
	values := make([]bool, len(expected.DesktopUI.Nodes))
	ids := map[string]bool{}
	for _, node := range tree.Nodes {
		if node.ID == "" || ids[node.ID] {
			return false
		}
		ids[node.ID] = true
		if len(node.Bounds) != 4 || node.Bounds[2] <= 0 || node.Bounds[3] <= 0 {
			continue
		}
		finite := true
		for _, v := range node.Bounds {
			finite = finite && !math.IsNaN(v) && !math.IsInf(v, 0)
		}
		if !finite {
			continue
		}
		for i, want := range expected.DesktopUI.Nodes {
			if node.Name == want.Name && node.Role == want.Role {
				counts[i]++
				values[i] = want.Value == nil || *want.Value == node.Value
			}
		}
	}
	for i, n := range counts {
		if n != 1 || !values[i] {
			return false
		}
	}
	return true
}
func (s *Service) desktopOutcome(t Task, c *Capture, end evidence.Event) bool {
	if c.TaskID != t.ID || t.RunID != c.Scope.RunID {
		return false
	}
	expected, err := parseDesktopExpectation(t.Expected, c.Desktop.Binding.WindowTitle)
	if err != nil {
		return false
	}
	raw, err := s.protectedDesktopSnapshot(t.AccountID, c, end)
	return err == nil && matchDesktopUI(raw, expected, c.LastSnapshot)
}

// Caller holds capture.mu. Both tasks and saved workflows require this exact
// current successful action and its protected, identically bound UI artifact.
func (s *Service) protectedDesktopSnapshot(account string, c *Capture, end evidence.Event) ([]byte, error) {
	bad := errors.New("current protected desktop observation unavailable")
	if c.Desktop == nil || c.Scope.AccountID != account {
		return nil, bad
	}
	binding := c.Desktop.Binding
	if end.AccountID != account || end.RunID != c.Scope.RunID || end.Kind != "action.end" || c.LastSnapshot == "" || c.LastSnapshot != stringArg(end.Data, "snapshot_id") || end.Data["tool"] != "desktop_snapshot" || end.Data["succeeded"] != true || end.EnvironmentID != c.Scope.EnvironmentID || end.TargetID != binding.WindowID || end.SessionID != binding.BootID || end.ProcessID != binding.ProcessID {
		return nil, bad
	}
	age := time.Since(end.Received)
	if age < 0 || age > 30*time.Second {
		return nil, bad
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil || len(refs) != 1 {
		return nil, bad
	}
	run, id, ok := strings.Cut(refs[0], "/")
	if !ok || run != c.Scope.RunID {
		return nil, bad
	}
	artifact, found := s.findEvent(account, run, id)
	if !found || artifact.Kind != "desktop.ui" || artifact.Artifact == "" || artifact.EnvironmentID != end.EnvironmentID || artifact.TargetID != end.TargetID || artifact.SessionID != end.SessionID || artifact.ProcessID != end.ProcessID || artifact.Sequence >= end.Sequence || len(artifact.Links) != 1 || len(end.Links) != 1 || artifact.Links[0].ActionID == "" || artifact.Links[0].ActionID != end.Links[0].ActionID {
		return nil, bad
	}
	raw, err := s.Evidence.Raw(account, run, artifact.Artifact)
	if err != nil || len(raw) > 2<<20 {
		return nil, bad
	}
	return raw, nil
}
