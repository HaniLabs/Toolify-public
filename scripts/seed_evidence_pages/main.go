// Synthetic journal fixture for public pagination bounds, not collector evidence.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func main() {
	s, err := service.New(os.Args[1], "missing-go", "missing-cua")
	must(err)
	defer s.Close()
	for _, a := range []string{"pages", "foreign"} {
		_, err = s.Call(context.Background(), "owner", "environment.put", map[string]any{"id": a + "-env", "kind": "browser", "origins": []string{"https://example.test"}})
		must(err)
		_, err = s.Call(context.Background(), "owner", "account.put", map[string]any{"id": a, "environment_id": a + "-env"})
		must(err)
	}
	for i := 0; i < evidence.SearchPageCandidates+12; i++ {
		url := "https://example.test/miss"
		if i == evidence.SearchPageCandidates+11 {
			url = "https://example.test/needle"
		}
		_, err = s.Evidence.Append(evidence.Event{AccountID: "pages", EnvironmentID: "pages-env", RunID: "sparse", Kind: "test.synthetic", Data: map[string]any{"url": url, "ordinal": i, "password": "fixture-private-value"}}, nil)
		must(err)
	}
	for i := 0; i < 4; i++ {
		_, err = s.Evidence.Append(evidence.Event{AccountID: "pages", EnvironmentID: "pages-env", RunID: "large", Kind: "test.synthetic", Data: map[string]any{"payload": strings.Repeat("x", 3<<20), "ordinal": i}}, nil)
		must(err)
	}
	for i := 0; i < 12; i++ {
		url := "https://example.test/miss"
		if i == 11 {
			url = "https://example.test/needle"
		}
		_, err = s.Evidence.Append(evidence.Event{AccountID: "pages", EnvironmentID: "pages-env", RunID: "large-sparse", Kind: "test.synthetic", Data: map[string]any{"url": url, "payload": strings.Repeat("x", 3<<20), "ordinal": i}}, nil)
		must(err)
	}
	_, err = s.Evidence.Append(evidence.Event{AccountID: "foreign", EnvironmentID: "foreign-env", RunID: "sparse", Kind: "test.synthetic", Data: map[string]any{"url": "https://example.test/needle", "marker": "foreign-scope"}}, nil)
	must(err)
	fmt.Println("Synthetic account-scoped pagination journal seeded")
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
