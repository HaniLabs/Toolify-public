package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/nativebroker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func projectMacDesktop(policy DesktopPolicy, tree cua.NativeSnapshot, keys []string) (json.RawMessage, error) {
	bad := errors.New("macOS desktop field is missing, ambiguous, unbounded or outside the bound window")
	if len(keys) < 1 || len(keys) > 16 {
		return nil, bad
	}
	values := map[string]string{}
	for _, key := range keys {
		if _, duplicate := values[key]; duplicate {
			return nil, bad
		}
		var field *DesktopField
		for i := range policy.Fields {
			if policy.Fields[i].Key == key {
				field = &policy.Fields[i]
			}
		}
		if field == nil {
			return nil, bad
		}
		var node cua.NativeNode
		count := 0
		for _, n := range tree.Nodes {
			if n.Role == field.Role && (field.Match == "unique-role" || n.Label == field.Name) {
				node = n
				count++
			}
		}
		if count != 1 {
			return nil, bad
		}
		// Reuse the native bound-window, screenshot and uniqueness checks on the
		// actual selected label. Unique-role never becomes first-match behavior.
		if _, err := macSelectedNode(tree, MacSelector{Name: node.Label, Role: node.Role}); err != nil {
			return nil, bad
		}
		value, ok := node.Value.(string)
		if field.Attribute == "label" {
			value = node.Label
			ok = true
		}
		if !ok || !utf8.ValidString(value) || len(value) > 4096 || strings.ContainsRune(value, 0) {
			return nil, bad
		}
		values[key] = value
	}
	raw, err := json.Marshal(values)
	if err != nil || len(raw) > 64<<10 {
		return nil, bad
	}
	return raw, nil
}

func (s *Service) macDesktopOperation(a Account, env Environment, run, owner string, refs *[]string, last *json.RawMessage) nativebroker.Operation {
	return nativebroker.Operation{ID: desktopReadOperation, ReadOnly: true, MaxCalls: env.DesktopPolicy.MaxCalls, Handle: func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
		if _, err := jsonvalue.Decode(raw); err != nil {
			return nil, errors.New("invalid desktop read arguments")
		}
		fields, err := desktopReadFields(raw)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, key := range fields {
			found := false
			for _, f := range env.DesktopPolicy.Fields {
				found = found || f.Key == key
			}
			if !found || seen[key] {
				return nil, errors.New("unknown or repeated desktop field")
			}
			seen[key] = true
		}
		tree, err := s.macWorkflowSnapshot(ctx, a, env, run, owner, refs)
		if err != nil {
			return nil, err
		}
		result, err := projectMacDesktop(*env.DesktopPolicy, tree, fields)
		if err == nil {
			*last = append(json.RawMessage(nil), result...)
		}
		return result, err
	}}
}

func (s *Service) runMacDesktopVersion(ctx context.Context, a Account, env Environment, run, owner string, v workflow.Version, input json.RawMessage, validation bool) (workflow.Result, error) {
	refs := []string{}
	var last json.RawMessage
	result, err := s.Workflows.RunInteractive(ctx, v.ID, input, validation, []nativebroker.Operation{s.macDesktopOperation(a, env, run, owner, &refs, &last)})
	if err == nil && (len(last) == 0 || !sameDBusJSON(last, result.Output)) {
		err = errors.New("Go output differs from the observed macOS desktop read")
	}
	if err == nil {
		fields, e := desktopExpectedFields(result.Output)
		err = e
		if err == nil {
			tree, e := s.macWorkflowSnapshot(ctx, a, env, run, owner, &refs)
			err = e
			if err == nil {
				actual, e := projectMacDesktop(*env.DesktopPolicy, tree, fields)
				err = e
				if err == nil && !sameDBusJSON(actual, result.Output) {
					err = errors.New("macOS desktop values changed after the workflow read")
				}
			}
		}
	}
	result.InteractiveEvidence = refs
	return result, err
}
