// release_fixture seeds generated data in a new directory for offline upgrade checks.
// It is a test utility, not a collector or evidence-validation path.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: release_fixture NEW_STATE_DIRECTORY")
	}
	root := os.Args[1]
	if err := os.Mkdir(root, 0700); err != nil {
		return fmt.Errorf("fixture requires a new state directory: %w", err)
	}
	s, err := service.New(root, "missing-go", "missing-cua")
	if err != nil {
		return err
	}
	defer s.Close()
	created, err := s.Call(context.Background(), "owner", "account.create", map[string]any{"id": "release-fixture", "origins": []string{"https://example.invalid"}})
	if err != nil {
		return err
	}
	environment := created.(map[string]any)["environment"].(service.Environment)
	const raw = "generated release preservation fixture"
	event, err := s.Evidence.Append(evidence.Event{AccountID: "release-fixture", EnvironmentID: environment.ID, RunID: "release-fixture", Kind: "Page.resource", Data: map[string]any{"mime_type": "text/plain", "synthetic": true}}, []byte(raw))
	if err != nil {
		return err
	}
	ref := "release-fixture/" + event.ID
	version, err := s.Workflows.Create(workflow.Spec{Name: "release-fixture", AccountID: "release-fixture", Mode: "http", ReadOnly: true, Source: "package main\nfunc main(){}", Evidence: []string{ref}, AllowedOrigins: []string{"https://example.invalid"}, TimeoutSeconds: 1})
	if err != nil {
		return err
	}
	if err := s.Close(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"version_id": version.ID, "event_ref": ref, "raw": raw})
}
