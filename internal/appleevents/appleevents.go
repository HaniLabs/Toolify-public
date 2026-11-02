// Package appleevents provides a declared local application-API transport.
// It is not a UI actuator, AppleScript interpreter or general event forwarding API.
package appleevents

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Target struct {
	PID             int    `json:"pid"`
	ProcessIdentity string `json:"process_identity"`
	BundleID        string `json:"bundle_id"`
}
type Method struct {
	EventClass        string `json:"event_class"`
	EventID           string `json:"event_id"`
	MaxInputBytes     int    `json:"max_input_bytes"`
	MaxReplyBytes     int    `json:"max_reply_bytes"`
	ReadOnlyAssurance string `json:"read_only_assurance"`
}
type Receipt struct {
	WorkerPID           int             `json:"worker_pid,omitempty"`
	WorkerClosed        bool            `json:"worker_closed,omitempty"`
	DispatchUncertain   bool            `json:"dispatch_uncertain,omitempty"`
	PermissionChecked   bool            `json:"permission_checked"`
	TransportStage      string          `json:"transport_stage,omitempty"`
	ReplyDescriptorType string          `json:"reply_descriptor_type,omitempty"`
	ReplySourceBytes    int             `json:"reply_source_bytes,omitempty"`
	Target              Target          `json:"target"`
	EventClass          string          `json:"event_class"`
	EventID             string          `json:"event_id"`
	ProcessSerial       string          `json:"process_serial"`
	PermissionStatus    int             `json:"permission_status"`
	Status              int             `json:"status"`
	ApplicationError    int             `json:"application_error"`
	Dispatched          bool            `json:"dispatch_attempted"`
	ReplyVerified       bool            `json:"reply_verified"`
	Started             time.Time       `json:"started"`
	Ended               time.Time       `json:"ended"`
	Result              json.RawMessage `json:"result,omitempty"`
}

func fourCC(s string) (uint32, error) {
	if len(s) != 4 {
		return 0, errors.New("Apple Event class and ID require four ASCII bytes")
	}
	for _, b := range []byte(s) {
		if b < 32 || b > 126 {
			return 0, errors.New("Apple Event code must be printable ASCII")
		}
	}
	if s == "****" {
		return 0, errors.New("wildcard Apple Event authority is forbidden")
	}
	return binary.BigEndian.Uint32([]byte(s)), nil
}
func (m Method) Validate() error {
	if _, e := fourCC(m.EventClass); e != nil {
		return e
	}
	if _, e := fourCC(m.EventID); e != nil {
		return e
	}
	if m.MaxInputBytes < 1 || m.MaxInputBytes > 4096 || m.MaxReplyBytes < 2 || m.MaxReplyBytes > 1<<20 || len(strings.TrimSpace(m.ReadOnlyAssurance)) < 20 || len(m.ReadOnlyAssurance) > 4096 || strings.ContainsRune(m.ReadOnlyAssurance, 0) {
		return errors.New("bounded input/reply and owner read-only assurance required")
	}
	return nil
}
func (t Target) validate() error {
	if t.PID <= 1 || len(t.ProcessIdentity) > 128 || !strings.HasPrefix(t.ProcessIdentity, fmt.Sprintf("%d:", t.PID)) || len(t.BundleID) < 3 || len(t.BundleID) > 255 || !strings.Contains(t.BundleID, ".") {
		return errors.New("exact local app PID, birth identity and bundle required")
	}
	parts := strings.Split(t.ProcessIdentity, ":")
	if len(parts) != 3 {
		return errors.New("invalid process birth identity")
	}
	for i, part := range parts {
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != part || i == 0 && value != uint64(t.PID) || i == 1 && value == 0 || i == 2 && value >= 1000000 {
			return errors.New("invalid process birth identity")
		}
	}
	for _, r := range t.BundleID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return errors.New("invalid app bundle")
		}
	}
	return nil
}

// CheckPermission requests no consent and sends no Apple Event.
func CheckPermission(ctx context.Context, t Target, m Method) (Receipt, error) {
	return invoke(ctx, t, m, "", false, false)
}

// RequestPermission is for an explicit foreground owner setup command only.
// It sends no application operation, but may wait for a macOS consent dialog.
// Runtime brokers must never call this function.
func RequestPermission(ctx context.Context, t Target, m Method) (Receipt, error) {
	return invoke(ctx, t, m, "", false, true)
}

// Call sends at most once. Cancellation never means that a dispatched call was
// undone. A five-second reply timeout is requested; the native call is drained
// before this function returns, rather than abandoning an in-flight goroutine.
func Call(ctx context.Context, t Target, m Method, input string) (Receipt, error) {
	if err := validateInput(m, input); err != nil {
		return Receipt{}, err
	}
	return invoke(ctx, t, m, input, true, false)
}
func validateInput(m Method, input string) error {
	if !utf8.ValidString(input) || strings.ContainsRune(input, 0) || len(input) > m.MaxInputBytes {
		return errors.New("Apple Event input exceeds the declared UTF-8 string contract")
	}
	return nil
}
func invoke(ctx context.Context, t Target, m Method, input string, send, ask bool) (Receipt, error) {
	r := Receipt{Target: t, EventClass: m.EventClass, EventID: m.EventID, Started: time.Now().UTC()}
	if e := t.validate(); e != nil {
		return r, e
	}
	if e := m.Validate(); e != nil {
		return r, e
	}
	if e := ctx.Err(); e != nil {
		return r, e
	}
	if !Available() {
		return r, errors.New("Apple Events require a macOS service built with cgo")
	}
	result, e := platformInvoke(ctx, t, m, input, send, ask)
	r.Ended = time.Now().UTC()
	if e != nil {
		return r, e
	}
	return finish(ctx, m, r, result, send)
}
func finish(ctx context.Context, m Method, r Receipt, result platformResult, send bool) (Receipt, error) {
	r.TransportStage = result.Stage
	r.ReplyDescriptorType = result.ReplyType
	r.ReplySourceBytes = result.ReplySourceBytes
	r.ProcessSerial = result.Serial
	r.PermissionStatus = result.Permission
	r.PermissionChecked = result.PermissionChecked
	r.Status = result.Status
	r.ApplicationError = result.ApplicationError
	r.Dispatched = result.Dispatched
	if e := ctx.Err(); e != nil {
		return r, e
	}
	if result.PermissionChecked && result.Permission != 0 {
		return r, fmt.Errorf("Apple Event authorization unavailable (OSStatus %d); no operation dispatched", result.Permission)
	}
	if result.Status != 0 || result.ApplicationError != 0 {
		return r, fmt.Errorf("Apple Event failed at %s (transport %d, application %d); dispatched=%t; no retry", result.Stage, result.Status, result.ApplicationError, result.Dispatched)
	}
	if !result.PermissionChecked {
		return r, errors.New("Apple Event permission result unavailable")
	}
	if send {
		if !result.Dispatched || result.Serial == "" || result.Serial == "0:0" {
			return r, errors.New("Apple Event reply lacks dispatch or process-instance provenance")
		}
		if !utf8.Valid(result.Data) || len(result.Data) > m.MaxReplyBytes || !json.Valid(result.Data) {
			return r, errors.New("Apple Event reply violates declared JSON/UTF-8 bound")
		}
		trimmed := strings.TrimSpace(string(result.Data))
		if len(trimmed) < 2 || trimmed[0] != '{' && trimmed[0] != '[' {
			return r, errors.New("Apple Event reply must be a JSON object or array")
		}
		r.Result = append(json.RawMessage(nil), result.Data...)
		r.ReplyVerified = true
	}
	return r, nil
}

type platformResult struct {
	PermissionChecked                    bool
	Serial                               string
	Stage, ReplyType                     string
	ReplySourceBytes                     int
	Permission, Status, ApplicationError int
	Dispatched                           bool
	Data                                 []byte
}
