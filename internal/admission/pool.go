// Package admission bounds admitted workflow execution, not total host memory.
package admission

import (
	"context"
	"errors"
	"sync"
)

type Limits struct {
	MaxRunning int `json:"max_running"`
	MemoryMiB  int `json:"memory_mib"`
	MaxQueued  int `json:"max_queued"`
}

func DefaultLimits() Limits { return Limits{MaxRunning: 2, MemoryMiB: 1024, MaxQueued: 32} }
func (l Limits) Validate() error {
	if l.MaxRunning < 1 || l.MaxRunning > 16 || l.MemoryMiB < 32 || l.MemoryMiB > 16384 || l.MaxQueued < 0 || l.MaxQueued > 256 {
		return errors.New("execution limits require 1..16 running, 32..16384 memory MiB and 0..256 queued")
	}
	return nil
}

type Pool struct {
	mu              sync.Mutex
	limits          Limits
	running, memory int
	queue           []*Ticket
	used            bool
}
type Ticket struct {
	pool              *Pool
	memory            int
	ready, done       chan struct{}
	running, released bool
}

func New(l Limits) (*Pool, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &Pool{limits: l}, nil
}
func (p *Pool) Limits() Limits { p.mu.Lock(); defer p.mu.Unlock(); return p.limits }
func (p *Pool) Configure(l Limits) error {
	if err := l.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return errors.New("execution limits are startup-only")
	}
	p.limits = l
	return nil
}
func (p *Pool) Reserve(memory int) (*Ticket, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if memory < 1 || memory > p.limits.MemoryMiB {
		return nil, errors.New("workflow memory reservation exceeds execution capacity")
	}
	immediate := len(p.queue) == 0 && p.running < p.limits.MaxRunning && p.memory+memory <= p.limits.MemoryMiB
	if !immediate && len(p.queue) >= p.limits.MaxQueued {
		return nil, errors.New("workflow execution queue is full")
	}
	t := &Ticket{pool: p, memory: memory, ready: make(chan struct{}), done: make(chan struct{})}
	p.used = true
	p.queue = append(p.queue, t)
	p.drain()
	return t, nil
}

// Strict FIFO prevents a large reservation from starving behind smaller jobs.
func (p *Pool) drain() {
	for len(p.queue) > 0 && p.running < p.limits.MaxRunning {
		t := p.queue[0]
		if p.memory+t.memory > p.limits.MemoryMiB {
			return
		}
		p.queue = p.queue[1:]
		p.running++
		p.memory += t.memory
		t.running = true
		close(t.ready)
	}
}
func (t *Ticket) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		t.Release()
		return err
	}
	select {
	case <-ctx.Done():
		t.Release()
		return ctx.Err()
	case <-t.done:
		return errors.New("execution reservation released")
	case <-t.ready:
	}
	if err := ctx.Err(); err != nil {
		t.Release()
		return err
	}
	t.pool.mu.Lock()
	defer t.pool.mu.Unlock()
	if t.released {
		return errors.New("execution reservation released")
	}
	return nil
}
func (t *Ticket) Release() {
	p := t.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if t.released {
		return
	}
	t.released = true
	close(t.done)
	if t.running {
		p.running--
		p.memory -= t.memory
	} else {
		for i, item := range p.queue {
			if item == t {
				p.queue = append(p.queue[:i], p.queue[i+1:]...)
				break
			}
		}
	}
	p.drain()
}
