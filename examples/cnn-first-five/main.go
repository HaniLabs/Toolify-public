// Command cnn-first-five reads CNN's homepage and prints its first five
// editorial article or live-story cards. CNN may change its HTML at any time.
package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type article struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

var (
	anchor   = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a\s*>`)
	href     = regexp.MustCompile(`(?i)\bhref\s*=\s*["']([^"']+)["']`)
	linkType = regexp.MustCompile(`(?i)\bdata-link-type\s*=\s*["'](article|live-story)["']`)
	headline = regexp.MustCompile(`(?is)<span\b[^>]*\bdata-editable\s*=\s*["']headline["'][^>]*>(.*?)</span\s*>`)
	tags     = regexp.MustCompile(`(?s)<[^>]*>`)
)

func extract(body []byte) ([]article, error) {
	base, _ := url.Parse("https://www.cnn.com/")
	seen := make(map[string]bool)
	items := make([]article, 0, 5)
	for _, a := range anchor.FindAllSubmatch(body, -1) {
		if !linkType.Match(a[1]) {
			continue
		}
		h, title := href.FindSubmatch(a[1]), headline.FindSubmatch(a[2])
		if len(h) != 2 || len(title) != 2 {
			continue
		}
		u, err := url.Parse(html.UnescapeString(string(h[1])))
		if err != nil {
			continue
		}
		u = base.ResolveReference(u)
		if u.Scheme != "https" || u.Host != "www.cnn.com" {
			continue
		}
		u.RawQuery, u.Fragment = "", ""
		name := strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(string(title[1]), ""))), " ")
		if name == "" || seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		items = append(items, article{Title: name, URL: u.String()})
		if len(items) == 5 {
			return items, nil
		}
	}
	return nil, fmt.Errorf("CNN homepage contained only %d recognizable editorial cards; layout may have changed", len(items))
}

func main() {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("GET", "https://www.cnn.com/", nil)
	if err != nil {
		fail(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("CNN returned HTTP %d", resp.StatusCode))
	}
	const limit = 16 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		fail(err)
	}
	if len(body) > limit {
		fail(fmt.Errorf("CNN response exceeds 16 MiB"))
	}
	items, err := extract(body)
	if err != nil {
		fail(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(items); err != nil {
		fail(err)
	}
}

func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
