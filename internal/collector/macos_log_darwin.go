//go:build darwin && cgo

package collector

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework OSLog
#include <stdlib.h>
char *workflow_log_snapshot(int pid, double start, double end);
*/
import "C"

import (
	"errors"
	"time"
	"unsafe"
)

func MacLogAvailable() bool { return true }
func macLogSnapshot(pid int, from, to time.Time) ([]byte, error) {
	p := C.workflow_log_snapshot(C.int(pid), C.double(float64(from.UnixNano())/1e9), C.double(float64(to.UnixNano())/1e9))
	if p == nil {
		return nil, errors.New("macOS log snapshot allocation failed")
	}
	defer C.free(unsafe.Pointer(p))
	return []byte(C.GoString(p)), nil
}
