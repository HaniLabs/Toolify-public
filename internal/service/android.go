package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/collector"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/cua"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

var androidTools = []string{"android_launch", "android_snapshot", "android_tap", "android_back", "android_type", "android_key", "android_scroll", "android_logcat", "android_battery"}
var androidHelperSuffix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,63}$`)
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

func isAndroidKind(kind string) bool {
	return kind == "android-emulator" || kind == "android-usb" || kind == "android-remote"
}

func validateAndroidEnvironment(env Environment) error {
	if err := validateRemoteAndroidTarget(env); err != nil {
		return err
	}
	if _, err := androidHTTPCollectorConfig(env); err != nil {
		return err
	}
	if env.AndroidHTTPProxy != nil {
		if env.Kind != "android-emulator" {
			return errors.New("android_http_proxy requires an owned Android emulator")
		}
		if err := env.AndroidHTTPProxy.Validate(); err != nil {
			return err
		}
	}

	if len(env.AndroidLogcatHelpers) > 0 {
		if env.Kind != "android-emulator" || !env.AndroidLogcatStream || len(env.AndroidLogcatHelpers) > 7 {
			return errors.New("android_logcat_helpers requires owned emulator streaming and at most seven private process suffixes")
		}
		seen := map[string]bool{}
		for _, name := range env.AndroidLogcatHelpers {
			if !androidHelperSuffix.MatchString(name) || seen[name] {
				return errors.New("invalid or duplicate Android helper suffix")
			}
			seen[name] = true
		}
	}

	if env.AndroidAPKSHA256 != "" && (env.Kind != "android-emulator" || !apkDigest.MatchString(env.AndroidAPKSHA256)) {
		return errors.New("android_apk_sha256 requires a digest-pinned owned emulator environment")
	}
	if err := validateAndroidWorkflowPolicy(env); err != nil {
		return err
	}
	if !isAndroidKind(env.Kind) {
		if env.AndroidPackage != "" || env.AndroidLogcatStream || env.AndroidPerfettoSeconds != 0 || env.AndroidUSBSerial != "" || env.AndroidSharedDevice {
			return errors.New("Android settings require android-emulator or android-usb")
		}
		return nil
	}
	if env.Kind == "android-usb" {
		if len(env.AndroidUSBSerial) == 0 || len(env.AndroidUSBSerial) > 256 || !env.AndroidSharedDevice {
			return errors.New("USB requires an exact serial and android_shared_device_assurance=true; no per-account isolation or authentication is implied")
		}
		for _, c := range env.AndroidUSBSerial {
			if c < 33 || c > 126 {
				return errors.New("invalid USB serial")
			}
		}
		if strings.HasPrefix(env.AndroidUSBSerial, "emulator-") || strings.Contains(env.AndroidUSBSerial, ":") || strings.Contains(env.AndroidUSBSerial, "._adb-tls-") {
			return errors.New("emulator/network serial is not a USB target")
		}
		if env.AndroidLogcatStream || env.AndroidPerfettoSeconds != 0 {
			return errors.New("USB streaming and Perfetto collectors are not integrated")
		}
	} else if env.Kind != "android-remote" && (env.AndroidUSBSerial != "" || env.AndroidSharedDevice) {
		return errors.New("USB settings require android-usb")
	}
	if !androidPackage.MatchString(env.AndroidPackage) || len(env.AndroidPackage) > 200 {
		return errors.New("valid android_package required")
	}
	if env.AndroidPerfettoSeconds != 0 && (env.AndroidPerfettoSeconds < 10 || env.AndroidPerfettoSeconds > 120) {
		return errors.New("android_perfetto_seconds must be zero or 10..120")
	}
	if e := validateAndroidHTTPRules(env); e != nil {
		return e
	}
	if len(env.Collectors) > 0 || env.Profile != "" || env.CaptureScreenshots {
		return errors.New("Android device environments do not use browser profiles or CDP collectors")
	}
	return nil
}
func (s *Service) startAndroidCapture(request context.Context, a Account, env Environment) (any, error) {
	return s.startAndroidCaptureFor(request, a, env, "")
}
func (s *Service) startAndroidCaptureFor(request context.Context, a Account, env Environment, job string) (any, error) {
	return s.startAndroidCaptureOwned(request, a, env, job, job)
}

// A validation owns a capture without being a queued job. Install its action
// reservation before publishing the live capture, not after startup returns.
func (s *Service) startAndroidCaptureOwned(request context.Context, a Account, env Environment, job, workflowOwner string) (any, error) {
	if err := request.Err(); err != nil {
		return nil, err
	}
	if err := s.validateRemoteAndroidAuthority(env); err != nil {
		return nil, err
	}
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || (env.Kind != "android-remote" && (s.AndroidPython == "" || (env.Kind == "android-emulator" && s.AndroidBridge == "") || (env.Kind == "android-usb" && (s.AndroidUSBBridge == "" || s.AndroidADBAddress == "")))) {
		return nil, errors.New("Android adapter requires configured pinned Python and the matching bridge; USB also requires an existing local ADB address on the measured macOS arm64 host")
	}
	if env.AndroidHTTPCapture != nil && (s.HTTPNetworkPython == "" || s.HTTPNetworkHelper == "") {
		return nil, errors.New("HTTP capture requires configured pinned network helper/runtime")
	}
	var httpCheckpoint *HTTPObserverCheckpoint
	if env.AndroidHTTPCapture != nil {
		var e error
		httpCheckpoint, e = prepareHTTPCheckpoint()
		if e != nil {
			return nil, e
		}
	}
	run := evidence.ID()
	startedAt := time.Now().UTC()
	s.mu.Lock()
	if holder := s.leases[env.ID]; (job == "" && holder != "") || (job != "" && holder != job) {
		s.mu.Unlock()
		return nil, fmt.Errorf("environment leased by %s", holder)
	}
	// Cleanup uncertainty fences a later capture rather than reusing a possibly-live AVD.
	for _, r := range s.state.Captures {
		if r.EnvironmentID == env.ID && (r.cleanupUnresolved() || activeCapture(r.State)) {
			s.mu.Unlock()
			return nil, errors.New("prior Android capture is active or cleanup remains unverified")
		}
	}
	if job == "" {
		s.leases[env.ID] = run
	} else {
		j := s.state.Jobs[job]
		j.CaptureRunID = run
		s.state.Jobs[job] = j
	}
	s.state.Captures[run] = CaptureRecord{HTTPObserver: httpCheckpoint, RunID: run, AccountID: a.ID, EnvironmentID: env.ID, State: "starting", Started: startedAt}
	if env.Kind == "android-remote" {
		if s.state.AndroidRemoteCheckpoints == nil {
			s.state.AndroidRemoteCheckpoints = map[string]RemoteAndroidCheckpoint{}
		}
		s.state.AndroidRemoteCheckpoints[run] = RemoteAndroidCheckpoint{EnvironmentID: env.ID, Phase: "prepared-v1"}
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		s.mu.Lock()
		if job == "" {
			delete(s.leases, env.ID)
		}
		s.mu.Unlock()
		return nil, err
	}
	if env.Kind == "android-remote" && s.remoteAndroidBoundary != nil {
		s.remoteAndroidBoundary(run, "prepared")
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Minute)
	prepare, stopPrepare := context.WithCancel(ctx)
	stopRequest := context.AfterFunc(request, stopPrepare)
	var network *collector.HTTPProxy
	if env.AndroidHTTPCapture != nil {
		if s.httpCaptureBoundary != nil {
			s.httpCaptureBoundary(run, "prepared")
		}
		network, err = s.startAndroidHTTP(prepare, env, collector.Scope{RunID: run, AccountID: a.ID, EnvironmentID: env.ID})
		if err == nil {
			s.workers.Add(1)
			go func() {
				defer s.workers.Done()
				select {
				case <-network.Done():
					stopPrepare()
					cancel()
				case <-ctx.Done():
				}
			}()
		}
	}
	var client *android.Client
	if err != nil { // Network startup failed; never start the Android runtime.
	} else if env.Kind == "android-remote" {
		client, err = s.startRemoteAndroid(prepare, env, run)
	} else if env.Kind == "android-usb" {
		client, err = android.StartAttached(prepare, s.AndroidPython, s.AndroidUSBBridge, filepath.Join(s.root, "android", env.ID), env.AndroidPackage, s.AndroidADBAddress, env.AndroidUSBSerial)
	} else if env.AndroidAPKSHA256 != "" {
		var apk string
		_, apk, err = s.androidApp(env.AndroidAPKSHA256, env.AndroidPackage)
		if err == nil {
			client, err = android.StartConfigured(prepare, s.AndroidPython, s.AndroidBridge, filepath.Join(s.root, "android", env.ID), env.AndroidPackage, apk, env.AndroidAPKSHA256, env.AndroidHTTPProxy)
		}
	} else {
		client, err = android.StartConfigured(prepare, s.AndroidPython, s.AndroidBridge, filepath.Join(s.root, "android", env.ID), env.AndroidPackage, "", "", env.AndroidHTTPProxy)
	}
	stopRequest()
	stopPrepare()
	if err == nil {
		err = errors.Join(request.Err(), ctx.Err())
	}
	if err != nil {
		closeErr := error(nil)
		var uncertain *android.CleanupError
		if errors.As(err, &uncertain) {
			closeErr = uncertain
		}
		if client != nil {
			closeErr = client.Close()
		}
		if network != nil {
			_, networkErr := network.Stop()
			closeErr = errors.Join(closeErr, networkErr)
		}
		if httpCheckpoint != nil {
			closeErr = errors.Join(closeErr, s.closeHTTPCheckpoint(run))
		}
		cancel()
		s.mu.Lock()
		if job == "" {
			delete(s.leases, env.ID)
		}
		r := s.state.Captures[run]
		r.State = "failed"
		r.Error = "Android preparation failed"
		r.Ended = time.Now().UTC()
		if closeErr != nil {
			r.CleanupError = closeErr.Error()
		}
		s.state.Captures[run] = r
		saveErr := s.save()
		s.mu.Unlock()
		return nil, errors.Join(err, closeErr, saveErr)
	}
	pid, _ := client.Binding["emulator_pid"].(float64)
	scope := collector.Scope{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: int(pid)}
	coverage := evidence.Coverage{Collector: "cua-android-adb", Started: startedAt, Modules: map[string]string{"native-ui": "on explicit snapshot", "logcat": "on explicit bounded read"}, Limitations: []string{"one configured app on owned local emulator", "explicit log snapshots may predate action; streaming requires opt-in; device-side loss unknown", "device source time retained; cross-host clock uncertainty unmeasured", "HTTP proxy capture requires opt-in; no IPC interception or causal proof", "additional loopback emulator services not individually identified", "USB/remote hosts, Android authentication and generic app operations unavailable"}}
	if env.Kind == "android-usb" {
		coverage.Limitations = []string{"externally owned USB device/server retained; one account for owner-declared shared state", "controlled physical Settings Battery path verified; arbitrary apps and hot-unplug recovery unverified", "no Android authentication, per-account device data isolation, remote host, streaming or Perfetto integration", "device/source time retained; clock uncertainty and device-side loss unmeasured; no causal proof", "socket closure does not establish the outcome of an interrupted operation"}
	}
	if env.Kind == "android-remote" {
		coverage.Collector = "cua-android-ssh"
		coverage.Limitations = []string{"pinned SSH host and owner-selected device mapping; external device and ADB server retained", "shared device state; no account data isolation or Android authentication", "separate physical remote host remains unverified; local SSH topology uses synthetic USB metadata", "host receipt and device source time retained; cross-host clock uncertainty and device-side loss unmeasured", "no streaming, Perfetto, APK installation or HTTP interception", "connection closure does not verify an interrupted action outcome; no automatic replay"}
	}
	if network != nil {
		coverage.Modules["http-proxy"] = "active"
	}
	c := &Capture{HTTPCollector: network, WorkflowOwner: workflowOwner, ctx: ctx, cancel: cancel, Android: client, Scope: scope, Coverage: coverage}
	s.mu.Lock()
	s.captures[run] = c
	s.captureDone[run] = make(chan struct{})
	r := s.state.Captures[run]
	r.State = "running"
	r.ProcessID = int(pid)
	s.state.Captures[run] = r
	err = s.save()
	s.mu.Unlock()
	if err == nil {
		var protectedBinding []byte
		if env.Kind == "android-remote" {
			// The public journal redacts session_id. Preserve the authenticated
			// binding as encrypted evidence for later workflow provenance checks.
			protectedBinding, err = json.Marshal(client.Binding)
		}
		if err == nil {
			_, err = s.Evidence.Append(evidence.Event{RunID: run, AccountID: a.ID, EnvironmentID: env.ID, ProcessID: int(pid), Kind: "capture.start", Data: map[string]any{"binding": client.Binding, "coverage": coverage}}, protectedBinding)
		}
	}
	if err == nil && env.AndroidLogcatStream {
		c.mu.Lock()
		c.NativeCollector = &collector.AndroidLog{Scope: scope, Store: s.Evidence, Python: s.AndroidPython, Helper: filepath.Join(filepath.Dir(s.AndroidBridge), "log_stream.py"), Package: env.AndroidPackage, Helpers: env.AndroidLogcatHelpers, Binding: client.Binding}
		err = c.NativeCollector.Start(request)
		c.mu.Unlock()
	}
	if err == nil && env.AndroidPerfettoSeconds != 0 {
		c.mu.Lock()
		c.PerfettoCollector = &collector.AndroidPerfetto{Scope: scope, Store: s.Evidence, Python: s.AndroidPython, Helper: filepath.Join(filepath.Dir(s.AndroidBridge), "perfetto_capture.py"), Package: env.AndroidPackage, Binding: client.Binding, Seconds: env.AndroidPerfettoSeconds}
		err = c.PerfettoCollector.Start(request)
		c.mu.Unlock()
	}
	if err != nil {
		s.mu.Lock()
		done := s.captureDone[run]
		s.mu.Unlock()
		_, stopErr := s.stopCapture(a.ID, run)
		if done != nil {
			<-done
		}
		return nil, errors.Join(err, stopErr)
	}
	if c.NativeCollector != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			select {
			case <-c.NativeCollector.Done():
				if c.NativeCollector.Err() != nil {
					c.cancel()
				}
			case <-ctx.Done():
			}
		}()
	}
	if c.PerfettoCollector != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			select {
			case <-c.PerfettoCollector.Done():
				if c.PerfettoCollector.Err() != nil {
					c.cancel()
				}
			case <-ctx.Done():
			}
		}()
	}
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		select {
		case <-ctx.Done():
		case <-client.Done():
			cancel()
		}
		s.stopCapture(a.ID, run)
	}()
	return map[string]any{"run_id": run, "binding": client.Binding, "capabilities": map[string]any{"tools": androidTools, "takeover": "owner-only paused task controls", "saved_workflows": env.AndroidWorkflowPolicy != nil || contains(env.NativeOperations, batteryOperation), "http_capture": env.AndroidHTTPCapture, "http_proxy": env.AndroidHTTPProxy, "http_proxy_scope": "Android system preference; apps may bypass; not VPN or traffic containment", "logcat_stream": env.AndroidLogcatStream, "logcat_helpers": env.AndroidLogcatHelpers, "perfetto_window_seconds": env.AndroidPerfettoSeconds, "artifact_permission_required": true}}, nil
}
func (s *Service) androidAction(ctx context.Context, account string, env Environment, args map[string]any) (any, error) {
	return s.androidActionMode(ctx, account, env, args, false)
}
func (s *Service) androidActionMode(ctx context.Context, account string, env Environment, args map[string]any, operator bool) (any, error) {
	return s.androidActionFor(ctx, account, env, args, operator, "")
}
func (s *Service) androidActionFor(ctx context.Context, account string, env Environment, args map[string]any, operator bool, owner string) (any, error) {
	run := stringArg(args, "run_id")
	c, err := s.capture(account, run)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.WorkflowOwner != owner {
		return nil, errors.New("capture reserved by native workflow")
	}
	if c.HTTPCollector != nil {
		select {
		case <-c.HTTPCollector.Done():
			return nil, errors.New("required HTTP capture collector is unavailable")
		default:
		}
	}
	if c.Android == nil {
		return nil, errors.New("capture is not Android")
	}
	name := stringArg(args, "tool")
	actor := "agent"
	if operator {
		actor = "operator"
	}
	if c.TaskID != "" {
		s.mu.Lock()
		task := s.state.Tasks[c.TaskID]
		s.mu.Unlock()
		if operator {
			if task.State != "paused" || stringArg(args, "task_id") != c.TaskID {
				return nil, errors.New("operator control requires this paused Android task")
			}
		} else if task.State != "running" && !(name == "android_snapshot" && contains([]string{"paused", "verifying"}, task.State)) {
			return nil, errors.New("task is not running")
		}
	} else if operator {
		return nil, errors.New("operator action requires a task")
	}

	if !contains(androidTools, name) {
		return nil, errors.New("unsupported Android tool")
	}
	params, ok := args["arguments"].(map[string]any)
	if args["arguments"] != nil && !ok {
		return nil, errors.New("Android arguments must be an object")
	}
	if params == nil {
		params = map[string]any{}
	}
	if contains([]string{"android_tap", "android_back", "android_type", "android_key", "android_scroll"}, name) {
		if c.LastSnapshot == "" || stringArg(params, "snapshot_id") == "" {
			return nil, errors.New("fresh Android snapshot required")
		}
	}
	publicArgs, err := validateAndroidArguments(name, params)
	if err != nil {
		return nil, err
	}
	limit := c.ActionLimit
	if limit == 0 {
		limit = 100
	}
	if operator {
		if c.OperatorActions >= 100 {
			return nil, errors.New("operator action budget exhausted")
		}
		c.OperatorActions++
	} else {
		if c.Actions >= limit {
			return nil, errors.New("capture action budget exhausted")
		}
		c.Actions++
	}
	action := evidence.ID()
	before := c.LastSnapshot
	if name != "android_logcat" {
		c.LastSnapshot = ""
	}
	event := func(kind string, data map[string]any, raw []byte) (evidence.Event, error) {
		v, appendErr := s.Evidence.Append(evidence.Event{RunID: run, AccountID: account, EnvironmentID: env.ID, ProcessID: c.Scope.ProcessID, TargetID: stringArg(c.Android.Binding, "serial"), SessionID: stringArg(c.Android.Binding, "boot_id"), TargetType: env.Kind, Kind: kind, Clock: evidence.Clock{Source: "host-wall", Normalized: time.Now().UTC(), Basis: "host receipt; not device log time", UncertaintyMS: -1}, Links: []evidence.Link{{ActionID: action, Basis: "coordinator issued operation; proximity is not causality", Status: "observed"}}, Data: data}, raw)
		if appendErr != nil {
			c.Coverage.Dropped++
		} else {
			c.Coverage.Events++
		}
		return v, appendErr
	}
	startData := map[string]any{"tool": name, "arguments": publicArgs, "before_state": before, "actor": actor}
	if name == "android_type" {
		// Artifact identifiers contain a content digest. A private nonce prevents
		// low-entropy typed values from being guessed through that public digest.
		raw, _ := json.Marshal(map[string]any{"arguments": params, "nonce": evidence.ID()})
		input, inputErr := event("android.input", map[string]any{"tool": name, "redaction": "typed input encrypted; explicit artifact grant required"}, raw)
		if inputErr != nil {
			return nil, inputErr
		}
		startData["input_ref"] = run + "/" + input.ID
	}
	if _, err = event("action.start", startData, nil); err != nil {
		return nil, err
	}
	if c.HTTPCollector != nil {
		c.HTTPCollector.BeginAction(action)
		defer c.HTTPCollector.EndAction(action)
	}
	if c.NativeCollector != nil {
		c.NativeCollector.BeginAction(action)
		defer c.NativeCollector.EndAction(action)
	}
	stopCancellation := context.AfterFunc(ctx, c.cancel)
	defer stopCancellation()
	actionContext, cancelAction := context.WithCancel(ctx)
	stopCaptureCancellation := context.AfterFunc(c.ctx, cancelAction)
	defer func() { stopCaptureCancellation(); cancelAction() }()
	result, callErr := c.Android.Call(actionContext, name, params)
	refs := []string{}
	images := []string{}
	if result != nil {
		if rows, ok := result["artifacts"].([]any); ok {
			for _, item := range rows {
				row, ok := item.(map[string]any)
				if !ok {
					callErr = errors.Join(callErr, errors.New("invalid Android artifact"))
					break
				}
				encoded := stringArg(row, "data")
				if len(encoded) > base64.StdEncoding.EncodedLen(2<<20) {
					callErr = errors.Join(callErr, errors.New("Android artifact exceeds limit"))
					break
				}
				kind := stringArg(row, "kind")
				if kind == "ui.screenshot" {
					imageRefs, e := s.saveImages(c, action, "observation", []cua.Image{{MimeType: "image/png", Data: encoded}})
					images = append(images, imageRefs...)
					c.Coverage.Events += len(imageRefs)
					if e != nil {
						c.Coverage.Dropped++
					}
					callErr = errors.Join(callErr, e)
					continue
				}
				if kind != "android.ui" && kind != "android.logcat" && kind != "android.battery" {
					callErr = errors.Join(callErr, errors.New("unexpected Android artifact kind"))
					break
				}
				raw, e := base64.StdEncoding.DecodeString(encoded)
				if e != nil {
					callErr = errors.Join(callErr, e)
					break
				}
				hash := sha256.Sum256(raw)
				data := map[string]any{"bytes": len(raw), "sha256": hex.EncodeToString(hash[:]), "scope": result["scope"], "app_process_id": result["app_process_id"], "device_clock_sample": result["device_clock_sample"], "redaction": "raw native data is encrypted; explicit artifact grant required"}
				v, e := event(kind, data, raw)
				callErr = errors.Join(callErr, e)
				if e == nil {
					refs = append(refs, run+"/"+v.ID)
				}
			}
		}
		delete(result, "artifacts")
	}
	data := map[string]any{"actor": actor, "tool": name, "succeeded": callErr == nil, "result": result, "artifacts": refs, "images": images}
	if callErr != nil {
		data["error"] = callErr.Error()
	}
	end, saveErr := event("action.end", data, nil)
	if callErr != nil || saveErr != nil {
		return nil, errors.Join(callErr, saveErr)
	}
	if name == "android_snapshot" {
		c.LastSnapshot = run + "/" + end.ID
	}
	return map[string]any{"action_id": action, "evidence_ref": run + "/" + end.ID, "result": result, "artifacts": refs, "images": images, "before_state": before}, nil
}

// Validate before journaling or consuming an action budget. User text is never
// copied into the ordinary journal; its separate artifact needs explicit access.
func validateAndroidArguments(tool string, args map[string]any) (map[string]any, error) {
	required := map[string][]string{
		"android_launch": {}, "android_snapshot": {}, "android_logcat": {}, "android_battery": {},
		"android_tap": {"snapshot_id", "ref"}, "android_back": {"snapshot_id"},
		"android_type": {"snapshot_id", "ref", "text"}, "android_key": {"snapshot_id", "ref", "key"},
		"android_scroll": {"snapshot_id", "ref", "direction"},
	}
	keys, ok := required[tool]
	if !ok || len(args) != len(keys) {
		return nil, errors.New("unsupported Android arguments")
	}
	public := map[string]any{}
	for _, key := range keys {
		value, ok := args[key].(string)
		if !ok || value == "" {
			return nil, errors.New("Android arguments require nonempty strings")
		}
		switch key {
		case "text":
			if len(value) > 1024 || strings.Count(value, "%s") >= 16 {
				return nil, errors.New("Android text exceeds input bounds")
			}
			for _, r := range value {
				if r < 32 || r > 126 {
					return nil, errors.New("pinned Android text input supports printable ASCII only")
				}
			}
			public[key] = "[protected]"
		case "key":
			if value != "enter" && value != "backspace" {
				return nil, errors.New("Android key must be enter or backspace")
			}
			public[key] = value
		case "direction":
			if value != "up" && value != "down" {
				return nil, errors.New("Android scroll direction must be up or down")
			}
			public[key] = value
		default:
			if len(value) > 128 {
				return nil, errors.New("Android observed identifier exceeds limit")
			}
			public[key] = value
		}
	}
	return public, nil
}
