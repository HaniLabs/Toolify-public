package appleevents

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Supervisor runs the native call in a disposable copy of the trusted program.
// The worker has no permission-prompt mode. Its parent pipe and absolute lifetime
// bound native OS calls that do not honor context cancellation.
type Supervisor struct {
	Executable string
	// Started runs before any request is written, for trusted host ownership tracking.
	Started func(pid int) error
}
type workerRequest struct {
	Target Target `json:"target"`
	Method Method `json:"method"`
	Input  string `json:"input"`
}
type workerFrame struct {
	Phase   string  `json:"phase"`
	Receipt Receipt `json:"receipt"`
	Error   string  `json:"error,omitempty"`
}

// WorkerMain is an internal executable entry point, not a service operation.
// Nothing is dispatched before the parent acknowledges a successful permission
// preflight. Parent loss exits the entire worker, including blocked native calls.
func WorkerMain() int {
	timer := time.AfterFunc(20*time.Second, func() { os.Exit(74) })
	defer timer.Stop()
	input := bufio.NewReaderSize(os.Stdin, 64<<10)
	line, err := input.ReadSlice('\n')
	if err != nil {
		return 65
	}
	var request workerRequest
	if json.Unmarshal(line, &request) != nil || request.Target.validate() != nil || request.Method.Validate() != nil || validateInput(request.Method, request.Input) != nil {
		return 65
	}
	authorized := make(chan bool, 1)
	go func() {
		b, e := input.ReadByte()
		if e != nil || b != 'D' {
			os.Exit(75)
		}
		authorized <- true
		// There are no further commands. EOF is a parent-liveness fence.
		var one [1]byte
		_, _ = input.Read(one[:])
		os.Exit(75)
	}()
	encode := func(phase string, r Receipt, e error) bool {
		f := workerFrame{Phase: phase, Receipt: r}
		if e != nil {
			f.Error = e.Error()
		}
		return json.NewEncoder(os.Stdout).Encode(f) == nil
	}
	r, e := CheckPermission(context.Background(), request.Target, request.Method)
	if !encode("permission", r, e) {
		return 74
	}
	if e != nil {
		return 0
	}
	<-authorized
	r, e = Call(context.Background(), request.Target, request.Method, request.Input)
	if !encode("result", r, e) {
		return 74
	}
	return 0
}

// Call drains the worker before returning. An interrupted authorized worker has
// an uncertain dispatch status; killing it cannot undo a target-side operation.
// A successful reply is accepted only with verified worker exit and provenance.
func (s Supervisor) Call(ctx context.Context, t Target, m Method, input string) (receipt Receipt, err error) {
	receipt = Receipt{Target: t, EventClass: m.EventClass, EventID: m.EventID, Started: time.Now().UTC()}
	if err = t.validate(); err != nil {
		return
	}
	if err = m.Validate(); err != nil {
		return
	}
	if err = validateInput(m, input); err != nil {
		return
	}
	if err = ctx.Err(); err != nil {
		return
	}
	if !Available() {
		return receipt, errors.New("Apple Event worker requires macOS and cgo")
	}
	if !filepath.IsAbs(s.Executable) {
		return receipt, errors.New("absolute trusted Apple Event worker executable required")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.Command(s.Executable, "appleevent-worker")
	// Do not forward service tokens, application credentials or arbitrary startup
	// injection variables into the worker. The native API needs the local user.
	cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.TempDir(), "LANG=en_US.UTF-8"}
	stdin, e := cmd.StdinPipe()
	if e != nil {
		return receipt, e
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		stdin.Close()
		return receipt, e
	}
	// Stderr is discarded: only bounded structured receipts cross this boundary.
	if e = cmd.Start(); e != nil {
		stdin.Close()
		stdout.Close()
		return receipt, e
	}
	stopKill := context.AfterFunc(ctx, func() { _ = cmd.Process.Kill() })
	defer stopKill()
	pid := cmd.Process.Pid
	receipt.WorkerPID = pid
	var pending <-chan frameResult
	defer func() {
		stdin.Close()
		// Closing the parent pipe tells the worker to exit even inside OS calls.
		// Kill is also explicit so cleanup does not depend on the worker scheduler.
		_ = cmd.Process.Kill()
		waitErr := cmd.Wait()
		stdout.Close()
		if pending != nil {
			<-pending
		}
		receipt.WorkerPID = pid
		receipt.WorkerClosed = cmd.ProcessState != nil && cmd.ProcessState.Exited()
		// On Unix a process killed by a signal has Exited()==false, but Wait has
		// still reaped it. A ProcessState plus a nil/ExitError is terminal evidence.
		var exitErr *exec.ExitError
		if cmd.ProcessState != nil && (waitErr == nil || errors.As(waitErr, &exitErr)) {
			receipt.WorkerClosed = true
		}
		receipt.Ended = time.Now().UTC()
		if !receipt.WorkerClosed {
			err = errors.Join(err, errors.New("Apple Event worker exit unverified"), waitErr)
		}
		if ctx.Err() != nil {
			err = errors.Join(err, ctx.Err())
		}
		if err != nil {
			receipt.ReplyVerified = false
			receipt.Result = nil
		}
	}()
	if s.Started != nil {
		if e = s.Started(pid); e != nil {
			return receipt, e
		}
	}
	request, _ := json.Marshal(workerRequest{t, m, input})
	if _, e = stdin.Write(append(request, '\n')); e != nil {
		return receipt, e
	}
	reader := bufio.NewReader(io.LimitReader(stdout, 3<<20))
	next := func() (workerFrame, error) {
		ch := make(chan frameResult, 1)
		pending = ch
		go func() {
			var f workerFrame
			d := json.NewDecoder(reader)
			d.DisallowUnknownFields()
			e := d.Decode(&f)
			ch <- frameResult{f, e}
		}()
		select {
		case v := <-ch:
			pending = nil
			return v.frame, v.err
		case <-ctx.Done():
			return workerFrame{}, ctx.Err()
		}
	}
	f, e := next()
	if e != nil {
		return receipt, e
	}
	if f.Phase != "permission" || !sameWorkerBinding(f.Receipt, t, m) || f.Receipt.Dispatched || f.Receipt.ReplyVerified || len(f.Receipt.Result) > 0 {
		return receipt, errors.New("invalid worker permission receipt")
	}
	receipt = f.Receipt
	if f.Error != "" {
		return receipt, errors.New(f.Error)
	}
	if !receipt.PermissionChecked || receipt.PermissionStatus != 0 || receipt.Status != 0 {
		return receipt, errors.New("worker did not establish permission")
	}
	if e = ctx.Err(); e != nil {
		return receipt, e
	}
	// This is a conservative uncertainty marker, not a claim of delivery.
	receipt.DispatchUncertain = true
	if _, e = stdin.Write([]byte{'D'}); e != nil {
		return receipt, e
	}
	f, e = next()
	if e != nil {
		return receipt, e
	}
	if f.Phase != "result" || !sameWorkerBinding(f.Receipt, t, m) {
		return receipt, errors.New("invalid worker result binding")
	}
	receipt = f.Receipt
	if f.Error != "" {
		return receipt, errors.New(f.Error)
	}
	if !receipt.ReplyVerified || !receipt.Dispatched || !receipt.PermissionChecked || receipt.PermissionStatus != 0 || receipt.Status != 0 || receipt.ApplicationError != 0 || len(receipt.Result) > m.MaxReplyBytes || !json.Valid(receipt.Result) {
		return receipt, errors.New("worker result failed reply contract")
	}
	return receipt, nil
}

type frameResult struct {
	frame workerFrame
	err   error
}

func sameWorkerBinding(r Receipt, t Target, m Method) bool {
	return r.Target == t && r.EventClass == m.EventClass && r.EventID == m.EventID
}
