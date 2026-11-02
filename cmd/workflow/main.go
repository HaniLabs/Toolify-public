package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/admission"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/android"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/jsonvalue"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/service"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "appleevent-worker" {
		os.Exit(appleevents.WorkerMain())
	}
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: workflow serve|call|mcp|token-create|credential-import|storage-key-status|storage-key-rotate|owner-token-status|owner-token-rotate|appleevent-permission [options]")
	}
	if os.Args[1] == "appleevent-permission" {
		return appleEventPermissionCommand(os.Args[2:])
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	credentialAccount := fs.String("account", "", "Account for credential-import")
	credentialSource := fs.String("secret-file", "", "Private bearer credential input file; value is never printed")
	credentialRevision := fs.Uint64("expected-revision", 0, "Current account revision required by credential-import")
	storageKeyID := fs.String("expected-key-id", "", "Current storage key generation required by offline storage-key-rotate")
	ownerExpected := fs.String("expected-fingerprint", "", "Current owner-token fingerprint required for rotation")
	tokenPrincipal := fs.String("principal", "", "Non-owner app/agent principal for token-create")
	tokenLabel := fs.String("label", "", "Non-secret token description")
	tokenLifetime := fs.Int("expires-in", 86400, "Managed token lifetime in seconds, 1..7776000")
	tokenOutput := fs.String("out", "", "New private token file for token-create; never overwritten")
	root := fs.String("state", ".state", "private state directory")
	addr := fs.String("addr", "127.0.0.1:7317", "loopback listen address")
	endpoint := fs.String("url", "http://127.0.0.1:7317", "service URL")
	goBin := fs.String("go", "go", "Go compiler path")
	maxRunning := fs.Int("max-running-workflows", 2, "Maximum admitted workflow jobs/validation batches, 1..16")
	executionMemory := fs.Int("workflow-memory-mib", 1024, "Sum of declared Go memory reservations, 32..16384 MiB; not total host RAM")
	maxQueued := fs.Int("max-queued-workflows", 32, "Maximum waiting workflow executions, 0..256")
	nativeSocket := fs.String("native-socket", "", "Existing trusted CuaDriver app-daemon socket; macOS native adapter disabled when omitted")
	browserSpacesCLI := fs.String("browser-spaces-cua", "", "Explicit Cua Spaces CLI for opt-in Spaces-owned browser captures")
	browserSpacesRuntime := fs.String("browser-spaces-runtime", "", "Explicit local cua-spacesd 0.7.0 / Driver 0.38.0 executable")
	browserSpacesHome := fs.String("browser-spaces-home", "", "Existing Cua daemon home on macOS; unused on Linux; no vault setup or login")
	spacesBin := fs.String("spaces-cua", "", "Pinned Cua CLI 0.7.0; Linux Space adapter disabled when omitted")
	spacesHome := fs.String("spaces-home", "", "Private configured Cua home for local Spaces")
	spacesState := fs.String("spaces-state", "", "Configured Cua sandbox state directory")
	keyvaultBin := fs.String("keyvault-cua", "", "Explicit Cua Spaces CLI 0.7.0 for owner-only Keyvault status; no login integration")
	keyvaultHome := fs.String("keyvault-home", "", "Private existing Cua home for the Keyvault status query; never created or unlocked by the service")
	androidPython := fs.String("android-python", "", "Pinned local Cua Sandbox Python path; Android disabled when omitted")
	androidUSBBridge := fs.String("android-usb-bridge", "", "Opt-in existing-USB helper; controlled physical Settings Battery workflow verified")
	androidRemoteConfig := fs.String("android-remote-host-config", "", "Private startup configuration for authenticated SSH host inventory; no remote capture")
	androidADBAddress := fs.String("android-adb-address", "", "Existing literal-loopback ADB host:port for owner inventory and opt-in USB capture; omitted disables both")
	networkPython := fs.String("http-network-python", "", "Pinned mitmproxy Python; optional HTTP network capture runtime")
	networkHelper := fs.String("http-network-helper", "", "Fixed HTTP capture helper; both network flags required")
	androidBridge := fs.String("android-bridge", "", "Local Cua Android bridge script path")
	cuaBin := fs.String("cua", "cua-driver", "Cua Driver 0.37.0 path")
	if e := fs.Parse(os.Args[2:]); e != nil {
		return e
	}
	if os.Args[1] == "storage-key-status" || os.Args[1] == "storage-key-rotate" {
		if fs.NArg() != 0 {
			return errors.New("storage key maintenance takes flags only")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		report, err := maintainStorageKey(ctx, *root, *storageKeyID, os.Args[1] == "storage-key-rotate")
		if report != nil {
			json.NewEncoder(os.Stdout).Encode(report)
		}
		return err
	}
	if os.Args[1] == "serve" {
		remoteHost, remoteErr := android.LoadRemoteHostConfig(*androidRemoteConfig)
		if remoteErr != nil {
			return remoteErr
		}
		if err := android.ValidateHostAddress(*androidADBAddress); err != nil {
			return err
		}
		host, _, e := net.SplitHostPort(*addr)
		if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("service listen address must be literal loopback")
		}
		s, e := service.New(*root, *goBin, *cuaBin)
		if e != nil {
			return e
		}
		defer s.Close()
		if e = s.ConfigureExecutionLimits(admission.Limits{MaxRunning: *maxRunning, MemoryMiB: *executionMemory, MaxQueued: *maxQueued}); e != nil {
			return e
		}
		s.SpacesBrowser.CLI = *browserSpacesCLI
		s.SpacesBrowser.Runtime = *browserSpacesRuntime
		s.SpacesBrowser.Home = *browserSpacesHome
		s.NativeSocket = *nativeSocket
		s.Spaces.Binary = *spacesBin
		s.Spaces.Home = *spacesHome
		s.Spaces.StateDir = *spacesState
		s.Keyvault.Binary = *keyvaultBin
		s.Keyvault.Home = *keyvaultHome
		s.HTTPNetworkPython = *networkPython
		s.HTTPNetworkHelper = *networkHelper
		s.AndroidPython = *androidPython
		s.AndroidBridge = *androidBridge
		s.AndroidRemoteHost = remoteHost
		s.AndroidADBAddress = *androidADBAddress
		s.AndroidUSBBridge = *androidUSBBridge
		tokenPath := filepath.Join(*root, "owner.token")
		ownerStatus, e := s.ConfigureOwnerToken()
		if e != nil {
			return e
		}
		tokens := map[string]string{}

		grantsPath := filepath.Join(*root, "principals.json")
		if b, e := os.ReadFile(grantsPath); e == nil {
			var grants map[string]string
			if e = json.Unmarshal(b, &grants); e != nil {
				return e
			}
			for t, p := range grants {
				if len(t) < 32 || p == "owner" || !evidence.ValidID(p) || strings.HasPrefix(t, "wfp_") || strings.HasPrefix(t, "wfo_") || ownerFingerprint(t) == ownerStatus.Fingerprint {
					return fmt.Errorf("legacy principal tokens must be >=32 chars, cannot alias the owner or use reserved wfp_/wfo_ prefixes, and require a valid non-owner principal")
				}
				tokens[t] = p
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		serviceCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		schedulerDone := make(chan struct{})
		go func() { defer close(schedulerDone); s.RunScheduler(serviceCtx) }()
		fmt.Fprintln(os.Stderr, "Workflow service listening on", *addr, "token file:", tokenPath)
		server := &http.Server{Addr: *addr, Handler: s.Handler(tokens), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 400 * time.Second, IdleTimeout: 30 * time.Second}
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			<-serviceCtx.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if server.Shutdown(ctx) != nil {
				server.Close()
			}
		}()
		e = server.ListenAndServe()
		stop()
		<-schedulerDone
		s.Close()
		<-shutdownDone
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	}
	token := os.Getenv("WORKFLOW_TOKEN")
	if token == "" {
		b, e := os.ReadFile(filepath.Join(*root, "owner.token"))
		if e != nil {
			return e
		}
		token = strings.TrimSpace(string(b))
	}
	if os.Args[1] == "owner-token-status" || os.Args[1] == "owner-token-rotate" {
		if fs.NArg() != 0 {
			return errors.New("owner token maintenance takes flags only")
		}
		result, err := maintainOwnerToken(context.Background(), *endpoint, token, *ownerExpected, os.Args[1] == "owner-token-rotate")
		if err != nil {
			return err
		}
		fmt.Println(string(result))
		return nil
	}
	if os.Args[1] == "token-create" {
		if fs.NArg() != 0 {
			return errors.New("token-create takes flags only")
		}
		metadata, err := createTokenFile(context.Background(), *endpoint, token, *tokenPrincipal, *tokenLabel, *tokenLifetime, *tokenOutput)
		if err != nil {
			return err
		}
		fmt.Println(string(metadata))
		return nil
	}
	if os.Args[1] == "credential-import" {
		if fs.NArg() != 0 {
			return errors.New("credential-import takes flags only")
		}
		metadata, err := importCredentialFile(context.Background(), *endpoint, token, *credentialAccount, *credentialSource, *credentialRevision, *tokenLifetime)
		if err != nil {
			return err
		}
		fmt.Println(string(metadata))
		return nil
	}
	if os.Args[1] == "call" {
		if fs.NArg() != 1 {
			return fmt.Errorf("call requires operation; JSON arguments on stdin")
		}
		var args map[string]any
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, (2<<20)+1))
		if err != nil || jsonvalue.CheckUnique(raw) != nil {
			return errors.New("invalid or over-limit JSON arguments")
		}
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if e := decoder.Decode(&args); e != nil {
			return e
		}
		r, e := service.Remote(context.Background(), *endpoint, token, fs.Arg(0), args)
		if e != nil {
			return e
		}
		fmt.Println(string(r))
		return nil
	}
	if os.Args[1] == "mcp" {
		return mcp(*endpoint, token)
	}
	return fmt.Errorf("unknown command")
}

var operations = service.OperationNames()

func mcp(endpoint, token string) error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 2<<20)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		if jsonvalue.CheckUnique(scanner.Bytes()) != nil {
			enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		decoder := json.NewDecoder(strings.NewReader(scanner.Text()))
		decoder.UseNumber()
		if e := decoder.Decode(&req); e != nil {
			enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue
		}
		var result any
		var err error
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "workflow-program", "version": "0.1.0"}, "instructions": "Retrieve bounded redacted evidence, reason about observed versus inferred operations, author Go source, build and validate against fresh independent observations, then run immutable versions. Structural DOM outcomes do not prove visual order or lack of occlusion. No trace-to-code compiler exists. Check capabilities for unavailable adapters."}
		case "ping":
			result = map[string]any{}
		case "tools/list":
			result = map[string]any{"tools": service.Tools()}
		case "tools/call":
			op := ""
			for _, candidate := range operations {
				if strings.ReplaceAll(candidate, ".", "_") == req.Params.Name {
					op = candidate
				}
			}
			if op == "" {
				err = fmt.Errorf("unknown tool")
				break
			}
			var r json.RawMessage
			r, err = service.Remote(context.Background(), endpoint, token, op, req.Params.Arguments)
			if err == nil {
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(r)}}, "isError": false}
				if op == "evidence.artifact" {
					var media map[string]any
					if json.Unmarshal(r, &media) == nil && media["mime_type"] == "image/png" {
						data, _ := media["data"].(string)
						delete(media, "data")
						metadata, _ := json.Marshal(media)
						result = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(metadata)}, map[string]any{"type": "image", "mimeType": "image/png", "data": data}}, "isError": false}
					}
				}
			} else {
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": err.Error()}}, "isError": true}
				err = nil
			}
		default:
			err = fmt.Errorf("method not found")
		}
		response := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if err != nil {
			response["error"] = map[string]any{"code": -32601, "message": err.Error()}
		} else {
			response["result"] = result
		}
		if e := enc.Encode(response); e != nil {
			return e
		}
	}
	return scanner.Err()
}
