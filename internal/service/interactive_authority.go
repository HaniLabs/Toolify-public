package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

func validateInteractiveEnvironment(env Environment) error {
	if env.InteractivePolicy == nil {
		return nil
	}
	if env.Kind != "browser" {
		return errors.New("interactive policy requires browser environment")
	}
	if err := interactive.Validate(*env.InteractivePolicy); err != nil {
		return err
	}
	if p := env.InteractivePolicy.CompositePage; p != nil {
		u, e := url.Parse(p.Query.Endpoint)
		if e != nil || !contains(env.Origins, u.Scheme+"://"+u.Host) || env.Profile != "" || env.BrowserRuntime != "" || env.HTTPProxy != nil || len(env.HTTPRules) != 0 || env.LinkOutcome != nil || env.JSONOutcome != nil {
			return errors.New("composite page requires one unauthenticated fresh browser and an allowed origin")
		}
	}
	for _, page := range env.InteractivePolicy.Pages {
		u, e := url.Parse(page)
		if e != nil || !contains(env.Origins, u.Scheme+"://"+u.Host) {
			return errors.New("interactive page outside environment origins")
		}
	}
	return nil
}
func validateInteractiveAccess(a Account, env Environment) error {
	for principal, ops := range a.InteractiveOperations {
		if !contains(a.Principals, principal) {
			return errors.New("interactive principal not selected for account")
		}
		seen := map[string]bool{}
		for _, op := range ops {
			valid := env.InteractivePolicy != nil && contains(interactive.OperationIDs, op)
			if env.InteractivePolicy != nil && env.InteractivePolicy.CompositePage != nil {
				valid = contains(interactive.CompositeOperationIDs, op)
			}
			if isAndroidKind(env.Kind) {
				valid = env.AndroidWorkflowPolicy != nil && op == env.AndroidWorkflowPolicy.Operation
			}
			if env.Kind == "macos-native" {
				valid = env.MacWorkflowPolicy != nil && op == env.MacWorkflowPolicy.Operation || env.DesktopPolicy != nil && op == desktopReadOperation
			}
			if env.Kind == "linux-space" {
				valid = env.DesktopPolicy != nil && op == desktopReadOperation
			}
			if !valid || seen[op] {
				return errors.New("unknown or duplicate interactive operation grant")
			}
			seen[op] = true
		}
	}
	return nil
}
func interactivePolicyHash(env Environment) string {
	policy := map[string]any{"environment_id": env.ID, "policy": env.InteractivePolicy}
	if env.Kind == "linux-space" {
		policy = map[string]any{"environment_id": env.ID, "space": env.Space, "desktop_policy": env.DesktopPolicy}
	}
	if env.Kind == "macos-native" {
		policy = map[string]any{"environment_id": env.ID, "macos": env.MacOS, "macos_policy": env.MacWorkflowPolicy}
		if env.DesktopPolicy != nil {
			policy["desktop_policy"] = env.DesktopPolicy
		}
	}
	if isAndroidKind(env.Kind) {
		policy = map[string]any{"environment_id": env.ID, "kind": env.Kind, "package": env.AndroidPackage, "serial": env.AndroidUSBSerial, "shared_device": env.AndroidSharedDevice, "android_policy": env.AndroidWorkflowPolicy}
		if env.AndroidRemote != nil {
			policy["remote"] = env.AndroidRemote
		}
		if env.AndroidHTTPCapture != nil {
			policy["http_capture"] = env.AndroidHTTPCapture
		}
		if env.AndroidHTTPProxy != nil {
			policy["http_proxy"] = env.AndroidHTTPProxy
		}
		if env.AndroidAPKSHA256 != "" {
			policy["apk_sha256"] = env.AndroidAPKSHA256
		}
	}
	raw, _ := json.Marshal(policy)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func authorizeInteractive(a Account, env Environment, principal string, spec workflow.Spec) error {
	if isAndroidKind(env.Kind) {
		return authorizeAndroidWorkflow(a, env, principal, spec)
	}
	if env.Kind == "macos-native" {
		return authorizeMacWorkflow(a, env, principal, spec)
	}
	if env.Kind == "linux-space" {
		return authorizeDesktop(a, env, principal, spec)
	}
	if env.InteractivePolicy == nil || validateInteractiveEnvironment(env) != nil || spec.Mode != "interactive" || spec.Transport != "cua" || !spec.ReadOnly || len(spec.AllowedOrigins) != 0 || len(spec.Operations) == 0 || spec.InteractivePolicySHA256 != interactivePolicyHash(env) {
		return errors.New("unsupported interactive workflow contract or policy binding")
	}
	composite := env.InteractivePolicy.CompositePage != nil
	if composite && (spec.RequiresAuth || a.ExpectedIdentity != "" || a.CredentialMode != "" || a.IdentityURL != "" || a.SignInURL != "" || len(spec.Operations) != 2 || !contains(spec.Operations, "browser.navigate") || !contains(spec.Operations, "browser.json_snapshot")) {
		return errors.New("composite browser workflows require unauthenticated read-only navigation and JSON observation")
	}
	if spec.RequiresAuth {
		identity, err := url.Parse(a.IdentityURL)
		signIn, signErr := url.Parse(a.SignInURL)
		if err != nil || signErr != nil || a.ExpectedIdentity == "" || env.Profile == "" || identity.User != nil || identity.Fragment != "" || identity.RawQuery != "" || !contains(env.Origins, identity.Scheme+"://"+identity.Host) || signIn.Scheme+"://"+signIn.Host != identity.Scheme+"://"+identity.Host || signIn.User != nil || signIn.Fragment != "" || signIn.RawQuery != "" {
			return errors.New("interactive authentication requires a named profile and same-origin identity/sign-in contract")
		}
		if a.CredentialMode == scopedCookieMode {
			if _, _, err := scopedCookiePolicy(a, env); err != nil {
				return err
			}
		} else if identity.Scheme != "http" || identity.Hostname() != "127.0.0.1" || a.CredentialMode != "" {
			return errors.New("interactive default-cookie authentication requires controlled loopback identity")
		}
		for _, page := range env.InteractivePolicy.Pages {
			u, _ := url.Parse(page)
			if u.Scheme+"://"+u.Host != identity.Scheme+"://"+identity.Host {
				return errors.New("authenticated interactive pages must share the identity origin")
			}
		}
	} else if a.ExpectedIdentity != "" {
		return errors.New("identity-bound account requires authenticated workflow")
	}
	for _, op := range spec.Operations {
		if !composite && !contains(interactive.OperationIDs, op) || composite && !contains(interactive.CompositeOperationIDs, op) {
			return errors.New("unknown interactive operation")
		}
		if principal != "owner" && (!contains(a.Principals, principal) || !contains(a.InteractiveOperations[principal], op)) {
			return fmt.Errorf("interactive operation not granted: %s", op)
		}
	}
	return nil
}
