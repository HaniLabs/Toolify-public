package collector

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// ProjectDOMJSON extracts one complete JSON text from a tightly constrained
// Chromium DOMSnapshot of a JSON document. It is a structural observation:
// callers must independently bind the page target, capture provenance,
// freshness, request/input authority, and response status. A layout rectangle
// and computed style do not prove that content is unobscured or fully within
// the viewport. No page script is executed.
//
// The accepted JSON document has exactly one PRE element, with a single
// immediate text child and no nested elements. This deliberately narrow shape
// supports Chromium's observed raw JSON viewer and fails closed on changes.
func ProjectDOMJSON(raw json.RawMessage, page string) (json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return nil, errors.New("DOM JSON snapshot exceeds byte budget")
	}
	u, err := url.Parse(page)
	if err != nil || !validDOMURL(u) || u.Fragment != "" || u.String() != page || len(page) > 4096 {
		return nil, errors.New("invalid expected document URL")
	}
	if _, err := jsonvalue.Decode(raw); err != nil {
		return nil, errors.New("invalid or ambiguous DOM snapshot JSON")
	}
	var snap struct {
		Strings   []string `json:"strings"`
		Documents []struct {
			DocumentURL *int `json:"documentURL"`
			BaseURL     *int `json:"baseURL"`
			Nodes       struct {
				Parent []int `json:"parentIndex"`
				Type   []int `json:"nodeType"`
				Name   []int `json:"nodeName"`
				Value  []int `json:"nodeValue"`
			} `json:"nodes"`
			Layout struct {
				Nodes  []int       `json:"nodeIndex"`
				Bounds [][]float64 `json:"bounds"`
				Styles [][]int     `json:"styles"`
			} `json:"layout"`
		} `json:"documents"`
	}
	if json.Unmarshal(raw, &snap) != nil || len(snap.Documents) != 1 || len(snap.Strings) > 20000 {
		return nil, errors.New("invalid DOM JSON document")
	}
	str := func(i int) (string, bool) {
		if i < 0 || i >= len(snap.Strings) {
			return "", false
		}
		return snap.Strings[i], true
	}
	d := snap.Documents[0]
	n := len(d.Nodes.Name)
	if n == 0 || n > 10000 || d.DocumentURL == nil || d.BaseURL == nil || len(d.Nodes.Parent) != n || len(d.Nodes.Type) != n || len(d.Nodes.Value) != n || len(d.Layout.Nodes) != len(d.Layout.Bounds) || len(d.Layout.Nodes) != len(d.Layout.Styles) {
		return nil, errors.New("invalid DOM JSON arrays")
	}
	doc, ok := str(*d.DocumentURL)
	if !ok || doc != page {
		return nil, errors.New("DOM document URL mismatch")
	}
	base, ok := str(*d.BaseURL)
	if !ok {
		return nil, errors.New("DOM base URL missing")
	}
	b, err := url.Parse(base)
	if err != nil || !validDOMURL(b) || b.Scheme != u.Scheme || b.Host != u.Host {
		return nil, errors.New("DOM base origin mismatch")
	}
	visible := make(map[int]bool, len(d.Layout.Nodes))
	layoutSeen := make(map[int]bool, len(d.Layout.Nodes))
	for i, idx := range d.Layout.Nodes {
		if idx < 0 || idx >= n || layoutSeen[idx] || len(d.Layout.Bounds[i]) != 4 {
			return nil, errors.New("invalid or duplicated DOM layout")
		}
		layoutSeen[idx] = true
		style, box := d.Layout.Styles[i], d.Layout.Bounds[i]
		if len(style) == 0 {
			continue
		}
		if len(style) != 2 {
			return nil, errors.New("invalid DOM style")
		}
		display, x := str(style[0])
		visibility, y := str(style[1])
		if !x || !y {
			return nil, errors.New("invalid DOM style string")
		}
		visible[idx] = display != "none" && visibility == "visible" && box[2] > 0 && box[3] > 0
	}
	pre, text := -1, -1
	for i, parent := range d.Nodes.Parent {
		if i == 0 && (parent != -1 || d.Nodes.Type[i] != 9) || i > 0 && (parent < 0 || parent >= i) {
			return nil, errors.New("invalid DOM parent order")
		}
		name, valid := str(d.Nodes.Name[i])
		if !valid {
			return nil, errors.New("invalid DOM name")
		}
		if d.Nodes.Type[i] == 1 && strings.EqualFold(name, "pre") {
			if pre != -1 || !visible[i] {
				return nil, errors.New("hidden or duplicate JSON container")
			}
			pre = i
		}
	}
	if pre < 0 {
		return nil, errors.New("JSON container missing")
	}
	// Parent indices are topological but need not prove contiguous preorder.
	// Track ancestry across the entire array so a late descendant cannot be
	// hidden behind an unrelated sibling and silently excluded.
	descendant := make([]bool, n)
	for i := pre + 1; i < n; i++ {
		parent := d.Nodes.Parent[i]
		if parent != pre && !descendant[parent] {
			continue
		}
		descendant[i] = true
		name, _ := str(d.Nodes.Name[i])
		if parent != pre || d.Nodes.Type[i] != 3 || name != "#text" || !visible[i] || text != -1 {
			return nil, errors.New("JSON container is hidden, nested, or ambiguous")
		}
		text = i
	}
	if text < 0 {
		return nil, errors.New("JSON text missing")
	}
	for i := pre; i > 0; i = d.Nodes.Parent[i] {
		if d.Nodes.Type[i] == 1 && !visible[i] {
			return nil, errors.New("JSON ancestor is not rendered")
		}
	}
	content, ok := str(d.Nodes.Value[text])
	if !ok || len(content) == 0 || len(content) > 64<<10 {
		return nil, errors.New("JSON source exceeds bound")
	}
	if _, err := jsonvalue.Decode([]byte(content)); err != nil {
		return nil, errors.New("JSON source malformed or ambiguous")
	}
	return json.RawMessage(content), nil
}
