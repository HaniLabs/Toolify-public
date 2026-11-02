package service

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

type AndroidNodeExpectation struct {
	ResourceID  string `json:"resource_id,omitempty"`
	Class       string `json:"class,omitempty"`
	Text        string `json:"text,omitempty"`
	Description string `json:"content_description,omitempty"`
	Checked     *bool  `json:"checked,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Selected    *bool  `json:"selected,omitempty"`
}
type AndroidExpectation struct {
	AndroidUI struct {
		Package string                   `json:"package"`
		Nodes   []AndroidNodeExpectation `json:"nodes"`
	} `json:"android_ui"`
}

func parseAndroidExpectation(raw []byte, pkg string) (AndroidExpectation, error) {
	var expected AndroidExpectation
	bad := errors.New("Android expected outcome requires android_ui with the configured package and 1..16 exact visible node predicates")
	if len(raw) > 16384 {
		return expected, bad
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&expected) != nil {
		return expected, bad
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return expected, bad
	}
	if expected.AndroidUI.Package != pkg || pkg == "" || len(expected.AndroidUI.Nodes) < 1 || len(expected.AndroidUI.Nodes) > 16 {
		return expected, bad
	}
	for _, n := range expected.AndroidUI.Nodes {
		if n.ResourceID == "" && n.Class == "" && n.Text == "" && n.Description == "" {
			return expected, bad
		}
		for _, v := range []string{n.ResourceID, n.Class, n.Text, n.Description} {
			if len(v) > 512 {
				return expected, bad
			}
		}
	}
	return expected, nil
}
func matchAndroidUI(raw []byte, expected AndroidExpectation, width, height int) bool {
	if len(raw) > 2<<20 || width < 1 || height < 1 || width > 10000 || height > 10000 {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	counts := make([]int, len(expected.AndroidUI.Nodes))
	depth, nodes, roots := 0, 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch token := token.(type) {
		case xml.StartElement:
			depth++
			if depth > 128 {
				return false
			}
			if depth == 1 {
				roots++
				if token.Name.Local != "hierarchy" || roots != 1 {
					return false
				}
			}
			if token.Name.Local != "node" {
				continue
			}
			nodes++
			if nodes > 10000 {
				return false
			}
			attrs := map[string]string{}
			for _, a := range token.Attr {
				attrs[a.Name.Local] = a.Value
			}
			if attrs["package"] != expected.AndroidUI.Package || attrs["password"] == "true" {
				continue
			}
			var x1, y1, x2, y2 int
			if n, e := fmt.Sscanf(attrs["bounds"], "[%d,%d][%d,%d]", &x1, &y1, &x2, &y2); e != nil || n != 4 || fmt.Sprintf("[%d,%d][%d,%d]", x1, y1, x2, y2) != attrs["bounds"] || x1 < 0 || y1 < 0 || x2 <= x1 || y2 <= y1 || x2 > width || y2 > height {
				continue
			}
			for i, want := range expected.AndroidUI.Nodes {
				matched := true
				for key, value := range map[string]string{"resource-id": want.ResourceID, "class": want.Class, "text": want.Text, "content-desc": want.Description} {
					if value != "" && attrs[key] != value {
						matched = false
					}
				}
				for key, value := range map[string]*bool{"checked": want.Checked, "enabled": want.Enabled, "selected": want.Selected} {
					if value != nil && attrs[key] != strconv.FormatBool(*value) {
						matched = false
					}
				}
				if want.Checked != nil && attrs["checkable"] != "true" {
					matched = false
				}
				if matched {
					counts[i]++
				}
			}
		case xml.EndElement:
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		return false
	}
	for _, n := range counts {
		if n != 1 {
			return false
		}
	}
	return true
}
func (s *Service) androidOutcome(t Task, c *Capture, end evidence.Event) bool {
	if c.LastSnapshot != t.RunID+"/"+end.ID || end.Data["tool"] != "android_snapshot" || end.Data["succeeded"] != true {
		return false
	}
	s.mu.Lock()
	env := s.state.Environments[c.Scope.EnvironmentID]
	s.mu.Unlock()
	expected, err := parseAndroidExpectation(t.Expected, env.AndroidPackage)
	if err != nil {
		return false
	}
	var result struct {
		InteractionAvailable bool   `json:"interaction_available"`
		SnapshotID           string `json:"snapshot_id"`
		Size                 struct {
			Width  int `json:"width"`
			Height int `json:"height"`
		} `json:"size"`
	}
	if decode(end.Data["result"], &result) != nil || !result.InteractionAvailable || result.SnapshotID == "" {
		return false
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil {
		return false
	}
	found := 0
	matched := false
	for _, ref := range refs {
		run, id, ok := strings.Cut(ref, "/")
		if !ok || run != t.RunID {
			return false
		}
		artifact, ok := s.findEvent(t.AccountID, run, id)
		if !ok {
			return false
		}
		if artifact.Kind != "android.ui" {
			continue
		}
		found++
		if artifact.EnvironmentID != c.Scope.EnvironmentID || artifact.Sequence >= end.Sequence || artifact.SessionID == "" || artifact.SessionID != end.SessionID || artifact.SessionID != stringArg(c.Android.Binding, "boot_id") || len(artifact.Links) != 1 || len(end.Links) != 1 || artifact.Links[0].ActionID == "" || artifact.Links[0].ActionID != end.Links[0].ActionID {
			return false
		}
		raw, e := s.Evidence.Raw(t.AccountID, run, artifact.Artifact)
		if e != nil {
			return false
		}
		matched = matchAndroidUI(raw, expected, result.Size.Width, result.Size.Height)
	}
	return found == 1 && matched
}
