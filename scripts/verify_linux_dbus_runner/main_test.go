package main

import "testing"

func TestConfiguredTargetRequiresExplicitSpace(t *testing.T) {
	t.Setenv("WORKFLOW_TEST_SPACE", "")
	if _, err := configuredTarget(); err == nil {
		t.Fatal("configured target accepted a missing Space ID")
	}

	const configured = "local:test-space"
	t.Setenv("WORKFLOW_TEST_SPACE", configured)
	target, err := configuredTarget()
	if err != nil {
		t.Fatal(err)
	}
	if target.Name != configured {
		t.Fatalf("target name = %q, want configured value", target.Name)
	}
}
