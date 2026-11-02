//go:build ignore

// Run with: go run examples/cnn-first-five/latest.go
// CNN's search index defines the ordering; this is not a publication-time feed.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

type story struct {
	Headline         string `json:"headline"`
	URL              string `json:"url"`
	LastModifiedDate string `json:"lastModifiedDate"`
}

func main() {
	query := url.Values{"country": {"US"}, "from": {"0"}, "page": {"1"}, "q": {""}, "request_id": {"toolify-cnn-search"}, "site": {"cnn"}, "size": {"10"}, "sort": {"newest"}, "tenant": {"cnn-all-access"}, "types": {"article"}}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get("https://search.prod.di.api.cnn.io/search/query?" + query.Encode())
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("CNN returned HTTP %d", resp.StatusCode))
	}
	var result struct {
		Message string  `json:"message"`
		Result  []story `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		fail(err)
	}
	if result.Message != "success" || len(result.Result) < 5 {
		fail(errors.New("CNN search did not return five stories"))
	}
	for _, item := range result.Result[:5] {
		u, err := url.Parse(item.URL)
		if err != nil || u.Scheme != "https" || u.Host != "www.cnn.com" || item.Headline == "" {
			fail(errors.New("CNN returned an invalid story"))
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(result.Result[:5]); err != nil {
		fail(err)
	}
}

func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
