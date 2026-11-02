package service

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var batteryPercentText = regexp.MustCompile(`^\s*([0-9]{1,3})\s*%\s*$`)

// This is an explicit, measured Settings UI projection, not an evaluator for
// arbitrary app semantics. It reads protected Cua XML, never the native API value.
// Caller holds capture.mu so LastSnapshot and the boot binding cannot change.
func (s *Service) matchBatteryOutcome(account string, c *Capture, ref, projection string, expected json.RawMessage) bool {
	run, id, ok := strings.Cut(ref, "/")
	if !ok || run != c.Scope.RunID || c.LastSnapshot != ref || c.Android == nil {
		return false
	}
	end, ok := s.findEvent(account, run, id)
	if !ok {
		return false
	}
	var refs []string
	if decode(end.Data["artifacts"], &refs) != nil {
		return false
	}
	labels := map[string]bool{}
	for _, ref := range refs {
		r, id, ok := strings.Cut(ref, "/")
		if !ok || r != run {
			return false
		}
		ev, ok := s.findEvent(account, r, id)
		if !ok {
			return false
		}
		if ev.Kind != "android.ui" {
			continue
		}
		raw, err := s.Evidence.Raw(account, r, ev.Artifact)
		if err != nil || len(raw) > 2<<20 {
			return false
		}
		decoder := xml.NewDecoder(bytes.NewReader(raw))
		for {
			token, e := decoder.Token()
			if e == io.EOF {
				break
			}
			if e != nil {
				return false
			}
			if node, ok := token.(xml.StartElement); ok && node.Name.Local == "node" {
				for _, a := range node.Attr {
					if a.Name.Local == "text" && batteryPercentText.MatchString(a.Value) {
						labels[a.Value] = true
					}
				}
			}
		}
	}
	matches := 0
	visible := 0
	for label := range labels {
		percent, e := strconv.Atoi(batteryPercentText.FindStringSubmatch(label)[1])
		if e != nil || percent > 100 {
			continue
		}
		var value any
		switch projection {
		case "android.battery.percent":
			value = percent
		case "android.battery.full":
			value = percent == 100
		default:
			return false
		}
		outcome, _ := json.Marshal(map[string]any{"value": value})

		predicates := AndroidExpectation{}
		predicates.AndroidUI.Package = "com.android.settings"
		predicates.AndroidUI.Nodes = []AndroidNodeExpectation{{Text: "Battery usage"}, {Text: label, Class: "android.widget.TextView"}}
		raw, _ := json.Marshal(predicates)
		if s.androidOutcome(Task{AccountID: account, RunID: run, Expected: raw}, c, end) {
			visible++
			if equalJSON(outcome, expected) {
				matches++
			}
		}
	}
	return visible == 1 && matches == 1
}
