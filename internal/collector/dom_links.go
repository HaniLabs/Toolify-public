package collector

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
)

// DOMLink is a DOM-structural observation, not by itself proof of user-visible
// content. The caller must establish the page binding and absence of overlays.
type DOMLink struct {
	Headline string `json:"headline"`
	URL      string `json:"url"`
}

// ProjectDOMLinks selects rendered headline nodes by an exact attribute pair,
// walks to each enclosing link and returns the first count in DOM order. It
// refuses malformed snapshots, duplicate URLs and missing layout. This is an
// internal projection primitive: it is not an admission or validation path.
func ProjectDOMLinks(raw json.RawMessage, page, attribute, value string, count int) ([]DOMLink, error) {
	if len(raw) == 0 || len(raw) > 4<<20 || attribute == "" || len(attribute) > 100 || value == "" || len(value) > 200 || count < 1 || count > 20 {
		return nil, errors.New("invalid bounded DOM projection")
	}
	if err := jsonvalue.ValidateStringEncoding(raw); err != nil {
		return nil, errors.New("invalid DOM snapshot string encoding")
	}
	base, err := url.Parse(page)
	if err != nil || !validDOMURL(base) || base.RawQuery != "" && len(base.RawQuery) > 2048 || base.Fragment != "" {
		return nil, errors.New("invalid page URL")
	}
	var snap struct {
		Strings   []string `json:"strings"`
		Documents []struct {
			DocumentURL *int `json:"documentURL"`
			BaseURL     *int `json:"baseURL"`
			Nodes       struct {
				Parent     []int   `json:"parentIndex"`
				Type       []int   `json:"nodeType"`
				Name       []int   `json:"nodeName"`
				Value      []int   `json:"nodeValue"`
				Attributes [][]int `json:"attributes"`
			} `json:"nodes"`
			Layout struct {
				Nodes  []int       `json:"nodeIndex"`
				Bounds [][]float64 `json:"bounds"`
				Styles [][]int     `json:"styles"`
			} `json:"layout"`
		} `json:"documents"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil || len(snap.Documents) == 0 || len(snap.Strings) > 200000 {
		return nil, errors.New("invalid DOM snapshot")
	}
	str := func(i int) (string, bool) {
		if i < 0 || i >= len(snap.Strings) {
			return "", false
		}
		return snap.Strings[i], true
	}
	d := snap.Documents[0]
	n := len(d.Nodes.Name)
	if n == 0 || n > 100000 || d.DocumentURL == nil || d.BaseURL == nil || len(d.Nodes.Type) != n || len(d.Nodes.Parent) != n || len(d.Nodes.Value) != n || len(d.Nodes.Attributes) != n || len(d.Layout.Nodes) != len(d.Layout.Bounds) || len(d.Layout.Nodes) != len(d.Layout.Styles) {
		return nil, errors.New("invalid DOM arrays")
	}
	doc, ok := str(*d.DocumentURL)
	if !ok || doc != page {
		return nil, errors.New("DOM document URL mismatch")
	}
	baseValue, ok := str(*d.BaseURL)
	if !ok {
		return nil, errors.New("DOM base URL missing")
	}
	docBase, err := url.Parse(baseValue)
	if err != nil || !validDOMURL(docBase) || docBase.Scheme != base.Scheme || docBase.Host != base.Host {
		return nil, errors.New("DOM base URL outside page origin")
	}
	for i, parent := range d.Nodes.Parent {
		if (i == 0 && (parent != -1 || d.Nodes.Type[i] != 9)) || (i > 0 && (parent < 0 || parent >= i)) {
			return nil, errors.New("invalid DOM parent order")
		}
	}
	attrs := func(i int) (map[string]string, bool) {
		a := d.Nodes.Attributes[i]
		if len(a)%2 != 0 {
			return nil, false
		}
		out := map[string]string{}
		for j := 0; j < len(a); j += 2 {
			k, kok := str(a[j])
			// CDP represents empty attribute values with the -1 StringIndex.
			v, vok := "", a[j+1] == -1
			if !vok {
				v, vok = str(a[j+1])
			}
			if !kok || !vok {
				return nil, false
			}
			if _, duplicate := out[k]; duplicate {
				return nil, false
			}
			out[k] = v
		}
		return out, true
	}
	visible := make(map[int]bool, len(d.Layout.Nodes))
	for i, index := range d.Layout.Nodes {
		if index < 0 || index >= n || len(d.Layout.Bounds[i]) != 4 {
			return nil, errors.New("invalid DOM layout")
		}
		// Chromium includes layout rows such as the document root with no
		// computed style. They cannot establish rendered candidate content.
		if len(d.Layout.Styles[i]) == 0 {
			continue
		}
		if len(d.Layout.Styles[i]) != 2 {
			return nil, errors.New("invalid DOM style count")
		}
		display, a := str(d.Layout.Styles[i][0])
		visibility, b := str(d.Layout.Styles[i][1])
		box := d.Layout.Bounds[i]
		if !a || !b {
			return nil, errors.New("invalid DOM style")
		}
		if display != "none" && visibility == "visible" && box[2] > 0 && box[3] > 0 {
			visible[index] = true
		}
	}
	results := []DOMLink{}
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		a, ok := attrs(i)
		if !ok {
			return nil, errors.New("invalid DOM attributes")
		}
		if a[attribute] != value || d.Nodes.Type[i] != 1 || !visible[i] {
			continue
		}
		parent := i
		link := ""
		for steps := 0; parent >= 0 && steps < 100; steps++ {
			name, ok := str(d.Nodes.Name[parent])
			if !ok {
				return nil, errors.New("invalid node name")
			}
			if strings.EqualFold(name, "a") {
				x, ok := attrs(parent)
				if !ok || !visible[parent] {
					return nil, errors.New("headline link not rendered")
				}
				link = x["href"]
				break
			}
			p := d.Nodes.Parent[parent]
			if p >= parent || p < -1 {
				return nil, errors.New("invalid parent order")
			}
			parent = p
		}
		u, err := url.Parse(link)
		if err != nil || link == "" {
			return nil, errors.New("missing headline link")
		}
		u = docBase.ResolveReference(u)
		if !validDOMURL(u) || u.Scheme != base.Scheme || u.Host != base.Host {
			return nil, errors.New("headline link outside page origin")
		}
		var text strings.Builder
		for j := i + 1; j < n; j++ {
			p := d.Nodes.Parent[j]
			if p < i {
				break
			}
			name, ok := str(d.Nodes.Name[j])
			if !ok {
				return nil, errors.New("invalid node name")
			}
			if name == "#text" && d.Nodes.Type[j] == 3 && visible[j] {
				s, ok := str(d.Nodes.Value[j])
				if !ok {
					return nil, errors.New("invalid text")
				}
				text.WriteString(s)
			}
		}
		headline := strings.Join(strings.Fields(text.String()), " ")
		if headline == "" || len(headline) > 4096 || seen[u.String()] {
			return nil, errors.New("empty, duplicate or oversized headline")
		}
		seen[u.String()] = true
		results = append(results, DOMLink{Headline: headline, URL: u.String()})
		if len(results) == count {
			return results, nil
		}
	}
	return nil, errors.New("not enough rendered headline links")
}

// HTTP is limited to a literal loopback for controlled product fixtures.
func validDOMURL(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && ip != nil && ip.IsLoopback()
}
