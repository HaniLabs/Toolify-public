//go:build darwin && cgo

package appleevents

/*
#cgo CFLAGS: -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework AppKit -framework ApplicationServices -framework CoreServices
#include <stdlib.h>
#include "transport.h"
*/
import "C"
import (
	"context"
	"errors"
	"fmt"
	"unsafe"
)

func Available() bool { return true }
func platformInvoke(ctx context.Context, t Target, m Method, input string, send, ask bool) (platformResult, error) {
	state := C.workflow_apple_cancel_new()
	if state == nil {
		return platformResult{}, errors.New("Apple Event cancellation allocation failed")
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { C.workflow_apple_cancel_set(state); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
		C.free(state)
	}()
	id := C.CString(t.ProcessIdentity)
	defer C.free(unsafe.Pointer(id))
	bundle := C.CString(t.BundleID)
	defer C.free(unsafe.Pointer(bundle))
	text := C.CString(input)
	defer C.free(unsafe.Pointer(text))
	cl, _ := fourCC(m.EventClass)
	ev, _ := fourCC(m.EventID)
	s, a := 0, 0
	if send {
		s = 1
	}
	if ask {
		a = 1
	}
	raw := C.workflow_apple_call(state, C.int(t.PID), id, bundle, C.uint32_t(cl), C.uint32_t(ev), text, C.int(len(input)), C.int(m.MaxReplyBytes), C.int(s), C.int(a))
	r := platformResult{Serial: fmt.Sprintf("%d:%d", uint32(raw.serial_high), uint32(raw.serial_low)), Permission: int(raw.permission), PermissionChecked: raw.permission_checked != 0, Status: int(raw.status), ApplicationError: int(raw.application_error), Dispatched: raw.dispatched != 0}
	stages := []string{"unknown", "binding", "process-address", "target-descriptor", "permission", "event-construction", "send", "application-error", "reply-contract", "reply-coercion", "reply-copy"}
	if int(raw.stage) >= 0 && int(raw.stage) < len(stages) {
		r.Stage = stages[int(raw.stage)]
	}
	if raw.reply_type != 0 {
		r.ReplyType = fmt.Sprintf("0x%08x", uint32(raw.reply_type))
	}
	r.ReplySourceBytes = int(raw.reply_source_bytes)
	if raw.data != nil {
		defer C.free(unsafe.Pointer(raw.data))
		r.Data = C.GoBytes(unsafe.Pointer(raw.data), raw.length)
	}
	return r, nil
}
