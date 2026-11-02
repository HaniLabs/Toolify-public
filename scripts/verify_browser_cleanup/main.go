// Read-only verification of private test ownership; never signals a process.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
)

func main() {
	if len(os.Args) != 3 {
		panic("usage: verify_browser_cleanup STATE RUN")
	}
	var state struct {
		Browsers map[string]*cua.BrowserOwnership       `json:"browser_ownership"`
		Spaces   map[string]*cua.SpacesBrowserOwnership `json:"spaces_browser_ownership"`
	}
	raw, err := os.ReadFile(filepath.Join(os.Args[1], "state.json"))
	if err != nil {
		panic(err)
	}
	if err = json.Unmarshal(raw, &state); err != nil {
		panic(err)
	}
	var proof any
	if owner := state.Spaces[os.Args[2]]; owner != nil {
		proof, err = cua.VerifySpacesBrowserCleanup(context.Background(), owner)
	} else {
		proof, err = cua.VerifyBrowserCleanup(context.Background(), state.Browsers[os.Args[2]])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(proof)
}
