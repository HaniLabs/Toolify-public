package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/evidence"
)

// Account changes fence new work before canceling existing work. The fence stays
// in place until every admitted request and owned background job has settled.
type accountActivity struct {
	blocked bool
	calls   map[string]context.CancelFunc
	idle    chan struct{}
}
type AccountView struct {
	PermissionCatalog *PermissionCatalog `json:"permission_catalog,omitempty"`
	Operations        []string           `json:"allowed_operations"`
	Account           Account            `json:"account"`
	Quiescing         bool               `json:"quiescing"`
}

func (s *Service) activityLocked(account string) *accountActivity {
	a := s.activities[account]
	if a == nil {
		a = &accountActivity{calls: map[string]context.CancelFunc{}, idle: make(chan struct{})}
		close(a.idle)
		s.activities[account] = a
	}
	return a
}
func allowedOperation(a Account, principal, op string) bool {
	if principal == "owner" {
		return true
	}
	if !contains(a.Principals, principal) {
		return false
	}
	grants, explicit := a.Grants[principal]
	if explicit {
		return contains(grants, op)
	}
	return contains([]string{"account.get", "workflow.list", "task.list", "job.list", "evidence.search", "operations.discover", "operations.compare", "workflow.get", "workflow.resolve", "job.get", "schedule.get", "task.get", "capture.get"}, op)
}
func validateAccess(a Account) error {
	seen := map[string]bool{}
	for _, p := range a.Principals {
		if !evidence.ValidID(p) || p == "owner" || seen[p] {
			return errors.New("principals must be unique non-owner identifiers")
		}
		seen[p] = true
	}
	known := map[string]bool{}
	for _, op := range OperationNames() {
		known[op] = true
	}
	for p, grants := range a.Grants {
		if !seen[p] {
			return errors.New("grant principal is not selected for account")
		}
		for _, op := range grants {
			if !known[op] || ownerOperation(op) {
				return fmt.Errorf("operation cannot be delegated: %s", op)
			}
		}
	}
	return nil
}
func ownerOperation(op string) bool {
	if op == "audit.query" || op == "audit.status" {
		return true
	}
	if contains([]string{"auth.login.request", "auth.login.continue", "auth.login.get"}, op) {
		return true
	}
	return contains([]string{"keyvault.check", "android.remote_host.check", "space.check", "android.app.import", "android.host.check", "host.check", "storage.key.status", "account.credential.import", "account.credential.status", "workflow.promote", "principal.token.create", "principal.token.list", "principal.token.revoke", "capture.verify_cleanup", "task.operator_action", "job.approve", "job.reconcile", "environment.put", "account.put", "account.create", "account.access", "account.revoke", "account.disconnect", "account.reconnect", "account.session.clear", "retention.put", "retention.get", "retention.run", "evidence.delete"}, op)
}
func inspectionOperation(op string) bool {
	if op == "auth.login.get" {
		return true
	}
	return contains([]string{"account.credential.status", "account.get", "workflow.list", "task.list", "job.list", "evidence.search", "evidence.artifact", "evidence.network", "operations.network.discover", "operations.compare", "evidence.delete", "retention.get", "retention.put", "retention.run", "workflow.get", "workflow.resolve", "job.get", "schedule.get", "task.get", "capture.get"}, op)
}
func (s *Service) admitAccount(ctx context.Context, principal, account, op string) (context.Context, func(), Account, Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, env, err := s.authorizeLocked(principal, account)
	if err != nil {
		return ctx, nil, a, env, err
	}
	if !allowedOperation(a, principal, op) {
		return ctx, nil, a, env, errors.New("operation not granted to this principal")
	}
	if a.State == "disconnected" && !(principal == "owner" && inspectionOperation(op)) {
		return ctx, nil, a, env, errors.New("account is disconnected")
	}
	g := s.activityLocked(account)
	if g.blocked {
		return ctx, nil, a, env, errors.New("account change is quiescing; retry after account.get confirms completion")
	}
	if len(g.calls) == 0 {
		g.idle = make(chan struct{})
	}
	callID := evidence.ID()
	ctx, cancel := context.WithCancel(ctx)
	g.calls[callID] = cancel
	done := func() {
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(g.calls, callID)
		if len(g.calls) == 0 {
			close(g.idle)
		}
	}
	return ctx, done, a, env, nil
}
func (s *Service) accountView(principal, account string) (AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, env, err := s.authorizeLocked(principal, account)
	if err != nil {
		return AccountView{}, err
	}
	if !allowedOperation(a, principal, "account.get") {
		return AccountView{}, errors.New("operation not granted to this principal")
	}
	view := AccountView{Account: a, Quiescing: s.activityLocked(account).blocked, Operations: effectiveOperations(a, principal)}
	if principal == "owner" {
		view.PermissionCatalog = permissionCatalog(env)
	}
	return view, nil
}
func (s *Service) changeAccount(ctx context.Context, principal, account, op string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	s.mu.Lock()
	a, ok := s.state.Accounts[account]
	if !ok {
		s.mu.Unlock()
		return nil, errors.New("account unavailable")
	}
	g := s.activityLocked(account)
	if g.blocked {
		s.mu.Unlock()
		return nil, errors.New("account change already in progress")
	}
	var guard struct {
		ExpectedRevision *uint64 `json:"expected_revision"`
	}
	if err := decode(args, &guard); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if _, present := args["expected_revision"]; present && (guard.ExpectedRevision == nil || *guard.ExpectedRevision != a.Revision) {
		s.mu.Unlock()
		return nil, errors.New("account revision changed or invalid; reload the account policy before applying changes")
	}
	switch op {
	case "account.access":
		var input struct {
			Principals            *[]string           `json:"principals"`
			Grants                map[string][]string `json:"grants"`
			HTTPOperations        map[string][]string `json:"http_operations"`
			NativeOperations      map[string][]string `json:"native_operations"`
			InteractiveOperations map[string][]string `json:"interactive_operations"`
		}
		if err := decode(args, &input); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if input.Principals == nil {
			s.mu.Unlock()
			return nil, errors.New("principals is required; use [] to revoke all delegated access")
		}
		a.Principals = *input.Principals
		a.Grants = input.Grants
		a.HTTPOperations = input.HTTPOperations
		a.NativeOperations = input.NativeOperations
		a.InteractiveOperations = input.InteractiveOperations
		if err := validateInteractiveAccess(a, s.state.Environments[a.EnvironmentID]); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if err := validateNativeAccess(a, s.state.Environments[a.EnvironmentID]); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if err := validateAccess(a); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if err := validateHTTPAccess(a, s.state.Environments[a.EnvironmentID]); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	case "account.revoke":
		target := stringArg(args, "principal")
		if target == "owner" || !evidence.ValidID(target) {
			s.mu.Unlock()
			return nil, errors.New("a non-owner principal is required")
		}
		principals := []string{}
		grants := map[string][]string{}
		for _, p := range a.Principals {
			if p != target {
				principals = append(principals, p)
			}
		}
		for p, ops := range a.Grants {
			if p != target {
				grants[p] = append([]string{}, ops...)
			}
		}
		httpOps := map[string][]string{}
		for p, ops := range a.HTTPOperations {
			if p != target {
				httpOps[p] = append([]string{}, ops...)
			}
		}
		a.HTTPOperations = httpOps
		nativeOps := map[string][]string{}
		for p, ops := range a.NativeOperations {
			if p != target {
				nativeOps[p] = append([]string{}, ops...)
			}
		}
		a.NativeOperations = nativeOps
		interactiveOps := map[string][]string{}
		for p, ops := range a.InteractiveOperations {
			if p != target {
				interactiveOps[p] = append([]string{}, ops...)
			}
		}
		a.InteractiveOperations = interactiveOps
		a.Principals = principals
		a.Grants = grants
	case "account.disconnect":
		a.State = "disconnected"
		a.SessionCleanup = true
	case "account.session.clear":
		a.SessionCleanup = true
	case "account.reconnect":
		if a.State != "disconnected" {
			s.mu.Unlock()
			return nil, errors.New("account must be disconnected")
		}
		a.State = "active"
	default:
		s.mu.Unlock()
		return nil, errors.New("unsupported account change")
	}
	a.Revision++
	a.Updated = time.Now().UTC()
	a.ChangePending = true
	a.ChangeError = ""
	staged := s.state
	staged.Accounts = maps.Clone(s.state.Accounts)
	staged.Accounts[account] = a
	// Publish only an installed policy. If directory sync fails after rename,
	// retain the new authority and fence cleanup rather than restoring old grants.
	committed, policyErr := s.commitStateLocked(staged)
	if !committed {
		s.mu.Unlock()
		return nil, policyErr
	}
	g.blocked = true
	for _, cancel := range g.calls {
		cancel()
	}
	for run, c := range s.captures {
		if c.Scope.AccountID == account {
			c.StopReason = "account authority changed; interactive task interrupted"
			s.workers.Add(1)
			go func(run string, c *Capture) {
				defer s.workers.Done()
				force := time.AfterFunc(5*time.Second, c.cancel)
				defer force.Stop()
				s.stopCapture(account, run)
			}(run, c)
		}
	}
	s.cancelAccountStateLocked(account)
	if a.SessionCleanup {
		delete(s.state.Sessions, account)
	}
	// The persisted ChangePending intent also performs this cleanup on restart.
	saveErr := errors.Join(policyErr, s.save())
	idle := g.idle
	finished := make(chan struct{})
	s.workers.Add(1)
	go func() { defer s.workers.Done(); defer close(finished); s.finishAccountChange(account, idle, saveErr) }()
	s.mu.Unlock()
	select {
	case <-finished:
		view, err := s.accountView(principal, account)
		if err == nil && view.Account.ChangePending {
			return nil, fmt.Errorf("account policy committed; cleanup remains fenced: %s", view.Account.ChangeError)
		}
		return view, err
	case <-ctx.Done():
		return nil, fmt.Errorf("account policy committed; cleanup continues, inspect account.get: %w", ctx.Err())
	}
}
func (s *Service) finishAccountChange(account string, idle <-chan struct{}, changeErr error) {
	<-idle
	s.mu.Lock()
	runs := []string{}
	jobs := []<-chan struct{}{}
	captures := []<-chan struct{}{}
	for run, c := range s.captures {
		if c.Scope.AccountID == account {
			runs = append(runs, run)
		}
	}
	for id, done := range s.jobDone {
		if s.state.Jobs[id].AccountID == account {
			jobs = append(jobs, done)
		}
	}
	for run, done := range s.captureDone {
		if s.state.Captures[run].AccountID == account {
			captures = append(captures, done)
		}
	}
	s.mu.Unlock()
	for _, run := range runs {
		s.stopCapture(account, run)
	}
	for _, done := range jobs {
		<-done
	}
	for _, done := range captures {
		<-done
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelAccountStateLocked(account)
	a := s.state.Accounts[account]
	for _, record := range s.state.Captures {
		if record.AccountID == account && record.cleanupUnresolved() && !record.Ended.Before(a.Updated) {
			changeErr = errors.Join(changeErr, errors.New("capture cleanup failed: "+record.CleanupError))
		}
	}
	if a.SessionCleanup {
		delete(s.state.Sessions, account)
		changeErr = errors.Join(changeErr, s.Evidence.ForgetHandoffs(account))
	}
	if changeErr == nil {
		a.SessionCleanup = false
		a.ChangePending = false
		a.ChangeError = ""
	} else {
		a.ChangeError = changeErr.Error()
	}
	s.state.Accounts[account] = a
	if err := s.save(); err != nil {
		a.ChangePending = true
		a.ChangeError = err.Error()
		s.state.Accounts[account] = a
	}
	// A cleanup error remains fenced, rather than claiming successful disconnection.
	s.activityLocked(account).blocked = a.ChangePending
}

// No old goroutine survives process restart. Complete durable authority changes
// before admission; do not resurrect schedules, tasks or session references.
func (s *Service) recoverAccountChanges() error {
	for id, sch := range s.state.Schedules {
		if sch.Enabled && sch.Principal == "" {
			sch.Enabled = false
			sch.LastError = "legacy schedule has no creator attribution; recreate with explicit authority"
			s.state.Schedules[id] = sch
		}
	}
	for account, a := range s.state.Accounts {
		if a.State == "" {
			a.State = "active"
		}
		if a.ChangePending {
			for id, j := range s.state.Jobs {
				if j.AccountID == account && contains([]string{"queued", "running", "needs-sign-in", "needs-approval", "needs-reconciliation"}, j.State) {
					j.State = "canceled"
					j.Error = "account authority changed before restart"
					if uncertain(j) {
						j.State = "needs-reconciliation"
					}
					s.state.Jobs[id] = j
				}
			}
			for id, t := range s.state.Tasks {
				if t.AccountID == account && !contains([]string{"completed", "failed", "canceled", "interrupted"}, t.State) {
					t.State = "canceled"
					t.Reason = "account authority changed before restart"
					s.state.Tasks[id] = t
				}
			}
			for id, sch := range s.state.Schedules {
				if sch.AccountID == account {
					sch.Enabled = false
					sch.LastError = "account authority changed before restart"
					s.state.Schedules[id] = sch
				}
			}
			if a.SessionCleanup {
				delete(s.state.Sessions, account)
				if err := s.Evidence.ForgetHandoffs(account); err != nil {
					return err
				}
			}
			a.ChangePending = false
			a.SessionCleanup = false
			a.ChangeError = ""
			for _, record := range s.state.Captures {
				if record.AccountID == account && record.cleanupUnresolved() && !record.Ended.Before(a.Updated) {
					a.ChangePending = true
					a.ChangeError = "runtime cleanup remains unverified: " + record.CleanupError
					s.activityLocked(account).blocked = true
				}
			}
		}
		s.state.Accounts[account] = a
	}
	return nil
}

func (s *Service) cancelAccountStateLocked(account string) {
	for id, j := range s.state.Jobs {
		if j.AccountID == account && contains([]string{"queued", "running", "needs-sign-in", "needs-approval", "needs-reconciliation"}, j.State) {
			if cancel := s.cancels[id]; cancel != nil {
				cancel()
			}
			j.State = "canceled"
			j.Error = "account authority changed; no automatic replay"
			if uncertain(j) {
				j.State = "needs-reconciliation"
			}
			j.Updated = time.Now().UTC()
			s.state.Jobs[id] = j
		}
	}
	for id, t := range s.state.Tasks {
		if t.AccountID == account && !contains([]string{"completed", "failed", "canceled", "interrupted"}, t.State) {
			t.State = "canceled"
			t.Reason = "account authority changed"
			t.Updated = time.Now().UTC()
			s.state.Tasks[id] = t
		}
	}
	for id, sch := range s.state.Schedules {
		if sch.AccountID == account && sch.Enabled {
			sch.Enabled = false
			sch.LastError = "account authority changed; create a new authorized schedule"
			s.state.Schedules[id] = sch
		}
	}
}
