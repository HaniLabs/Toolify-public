package service

import (
	"errors"
	"fmt"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/broker"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

const batteryOperation = "android.battery.read"

func validateNativeEnvironment(env Environment) error {
	if err := validateAppleEventPolicy(env); err != nil {
		return err
	}
	if env.AppleEventPolicy != nil {
		return nil
	}
	if err := validateDBusPolicy(env); err != nil {
		return err
	}
	if env.DBusPolicy != nil {
		return nil
	}
	if len(env.NativeOperations) == 0 {
		return nil
	}
	if !isAndroidKind(env.Kind) || env.AndroidPackage != "com.android.settings" || len(env.NativeOperations) != 1 || env.NativeOperations[0] != batteryOperation {
		return errors.New("native operations require the supported Settings battery read on a configured Android environment")
	}
	return nil
}
func validateNativeAccess(a Account, env Environment) error {
	for p, ops := range a.NativeOperations {
		if !contains(a.Principals, p) {
			return errors.New("native grant principal is not selected for account")
		}
		seen := map[string]bool{}
		for _, op := range ops {
			if !contains(env.NativeOperations, op) || seen[op] {
				return errors.New("unknown or duplicate native operation grant")
			}
			seen[op] = true
		}
	}
	return nil
}
func authorizeNative(a Account, env Environment, principal string, spec workflow.Spec) error {
	if env.Kind == "macos-native" {
		return authorizeAppleEvent(a, env, principal, spec)
	}
	if env.Kind == "linux-space" {
		return authorizeDBus(a, env, principal, spec)
	}
	if validateNativeEnvironment(env) != nil || !isAndroidKind(env.Kind) || env.AndroidPackage != "com.android.settings" || spec.Mode != "application-api" || spec.Transport != "native" || !spec.ReadOnly || spec.RequiresAuth || len(spec.AllowedOrigins) != 0 || a.ExpectedIdentity != "" || len(spec.Operations) != 1 || spec.Operations[0] != batteryOperation {
		return errors.New("unsupported native workflow contract")
	}
	for _, op := range spec.Operations {
		if !contains(env.NativeOperations, op) {
			return fmt.Errorf("native operation not configured: %s", op)
		}
		if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.NativeOperations[principal], op)) {
			return fmt.Errorf("native operation not granted: %s", op)
		}
	}
	return nil
}
func authorizedWorkflowRules(a Account, env Environment, principal string, spec workflow.Spec) ([]broker.Rule, error) {
	if err := scopedCookieWorkflow(a, spec); err != nil {
		return nil, err
	}
	if env.Kind == "macos-native" && spec.Mode == "interactive" {
		return nil, authorizeMacWorkflow(a, env, principal, spec)
	}
	if spec.Mode == "hybrid" {
		return authorizeHybrid(a, env, principal, spec)
	}
	if spec.Mode == "interactive" {
		return nil, authorizeInteractive(a, env, principal, spec)
	}
	if spec.Mode == "application-api" {
		return nil, authorizeNative(a, env, principal, spec)
	}
	if spec.Mode == "http" && isAndroidKind(env.Kind) {
		return authorizeAndroidHTTP(a, env, principal, spec)
	}
	if spec.Mode != "http" || env.Kind != "browser" {
		return nil, errors.New("workflow mode does not match environment")
	}
	if env.JSONOutcome != nil {
		if validateJSONOutcomeEnvironment(env) != nil || spec.JSONOutcomePolicySHA256 != jsonOutcomePolicyHash(env) || spec.Transport != "broker" || !spec.ReadOnly || spec.RequiresAuth || a.ExpectedIdentity != "" || len(spec.Operations) != 1 || spec.Operations[0] != env.JSONOutcome.Operation {
			return nil, errors.New("JSON outcome workflow authority mismatch")
		}
	} else if spec.JSONOutcomePolicySHA256 != "" {
		return nil, errors.New("JSON outcome policy unavailable")
	}
	return authorizedHTTPRules(a, env, principal, spec)
}
