package service

import (
	"errors"
	"time"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/admission"
	"github.com/HaniLabs/Toolify-sanitized-review/internal/workflow"
)

type ExecutionAdmission struct {
	MemoryMiB  int        `json:"memory_mib"`
	QueuedAt   time.Time  `json:"queued_at"`
	AdmittedAt *time.Time `json:"admitted_at,omitempty"`
}

func (s *Service) ConfigureExecutionLimits(l admission.Limits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return errors.New("service is shutting down")
	}
	return s.execution.Configure(l)
}
func (s *Service) reserveExecution(spec workflow.Spec) (*admission.Ticket, error) {
	memory, err := workflow.ExecutionMemoryMiB(spec)
	if err != nil {
		return nil, err
	}
	return s.execution.Reserve(memory)
}
func (s *Service) executionAdmissionCapabilities() map[string]any {
	return map[string]any{"limits": s.execution.Limits(), "ordering": "FIFO among admitted execution requests", "scope": "saved workflow jobs and read-only validation batches; reserves declared Go memory before runtime dispatch", "excludes": "standalone captures, compiler, broker/helper/browser memory and other processes; not a hard host RAM quota", "restart": "queued and running jobs are interrupted; no automatic replay"}
}
