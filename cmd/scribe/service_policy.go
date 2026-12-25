package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

const (
	serviceReasonHeader           = "X-Scribe-Service-Reason"
	serviceReasonBusy             = "service_busy"
	serviceReasonPolicyExceeded   = "service_policy_exceeded"
	serviceReasonDeadlineExceeded = "request_deadline_exceeded"
	serviceReasonShuttingDown     = "service_shutting_down"
	serviceReasonClientCancelled  = "client_cancelled"

	defaultMaxRequests     = 4
	defaultMaxInvocations  = 8
	defaultRequestTimeout  = time.Minute
	defaultShutdownTimeout = 5 * time.Second
	defaultMaxCPU          = uint64(10_000_000)
	defaultMaxMemory       = uint64(32 << 20)
)

var (
	errRequestDeadlineExceeded = errors.New(serviceReasonDeadlineExceeded)
	errServiceShuttingDown     = errors.New(serviceReasonShuttingDown)
)

type policyViolationError struct {
	msg string
}

func (e *policyViolationError) Error() string { return e.msg }

// servicePolicy defines operator-owned settings and ceilings for `scribe serve`.
// Individual HTTP requests may tighten these limits but cannot exceed them.
type servicePolicy struct {
	MaxRequests     int
	MaxInvocations  int
	RequestTimeout  time.Duration
	ShutdownTimeout time.Duration
	MaxCPU          uint64
	MaxMemory       uint64
	InsecureTLS     bool
	Access          accessPolicy
}

func defaultServicePolicy() servicePolicy {
	return servicePolicy{
		MaxRequests:     defaultMaxRequests,
		MaxInvocations:  defaultMaxInvocations,
		RequestTimeout:  defaultRequestTimeout,
		ShutdownTimeout: defaultShutdownTimeout,
		MaxCPU:          defaultMaxCPU,
		MaxMemory:       defaultMaxMemory,
	}
}

func (p servicePolicy) validate() error {
	if p.MaxRequests < 1 || p.MaxRequests > 256 {
		return errors.New("--max-requests must be between 1 and 256")
	}
	if p.MaxInvocations < 1 || p.MaxInvocations > 256 {
		return errors.New("--max-invocations must be between 1 and 256")
	}
	if p.RequestTimeout <= 0 {
		return errors.New("--request-timeout must be positive")
	}
	if p.ShutdownTimeout <= 0 {
		return errors.New("--shutdown-timeout must be positive")
	}
	if p.MaxCPU == 0 || p.MaxMemory == 0 {
		return errors.New("--max-cpu and --max-memory must be positive")
	}
	return nil
}

type runBudget struct {
	concurrency       int
	hostConcurrency   int
	moduleConcurrency int
	timeout           time.Duration
	cpu               uint64
	memory            uint64
}

// apply normalizes omitted runner defaults down to the service ceiling and
// rejects any explicit request budget that exceeds operator limits.
func (p servicePolicy) apply(budget *runBudget, explicit map[string]bool) error {
	if !explicit["concurrency"] && budget.concurrency > p.MaxInvocations {
		budget.concurrency = p.MaxInvocations
	}
	if budget.concurrency > p.MaxInvocations {
		return &policyViolationError{msg: fmt.Sprintf("--concurrency %d exceeds service --max-invocations %d", budget.concurrency, p.MaxInvocations)}
	}
	if budget.hostConcurrency > p.MaxInvocations {
		return &policyViolationError{msg: fmt.Sprintf("--host-concurrency %d exceeds service --max-invocations %d", budget.hostConcurrency, p.MaxInvocations)}
	}
	if budget.moduleConcurrency > p.MaxInvocations {
		return &policyViolationError{msg: fmt.Sprintf("--module-concurrency %d exceeds service --max-invocations %d", budget.moduleConcurrency, p.MaxInvocations)}
	}
	if !explicit["timeout"] && budget.timeout > p.RequestTimeout {
		budget.timeout = p.RequestTimeout
	}
	if budget.timeout > p.RequestTimeout {
		return &policyViolationError{msg: fmt.Sprintf("--timeout %s exceeds service --request-timeout %s", budget.timeout, p.RequestTimeout)}
	}
	if !explicit["cpu"] && budget.cpu > p.MaxCPU {
		budget.cpu = p.MaxCPU
	}
	if budget.cpu > p.MaxCPU {
		return &policyViolationError{msg: fmt.Sprintf("--cpu %d exceeds service --max-cpu %d", budget.cpu, p.MaxCPU)}
	}
	if !explicit["memory"] && budget.memory > p.MaxMemory {
		budget.memory = p.MaxMemory
	}
	if budget.memory > p.MaxMemory {
		return &policyViolationError{msg: fmt.Sprintf("--memory %d exceeds service --max-memory %d", budget.memory, p.MaxMemory)}
	}
	return nil
}

// serviceCounterSnapshot captures correlated service lifecycle counters without
// source contents, submitted arguments/facts, or destination identifiers.
type serviceCounterSnapshot struct {
	Admissions        uint64 `json:"admissions"`
	Rejections        uint64 `json:"rejections"`
	AccessRejections  uint64 `json:"access_rejections"`
	PolicyRejections  uint64 `json:"policy_rejections"`
	BusyRejections    uint64 `json:"busy_rejections"`
	ShutdownRejects   uint64 `json:"shutdown_rejections"`
	Deadlines         uint64 `json:"deadlines"`
	ClientCancels     uint64 `json:"client_cancels"`
	ShutdownCancels   uint64 `json:"shutdown_cancels"`
	Shutdowns         uint64 `json:"shutdowns"`
	ActiveRequests    int64  `json:"active_requests"`
	ActiveInvocations int64  `json:"active_invocations"`
}

type serviceCounters struct {
	Admissions        atomic.Uint64
	Rejections        atomic.Uint64
	AccessRejections  atomic.Uint64
	PolicyRejections  atomic.Uint64
	BusyRejections    atomic.Uint64
	ShutdownRejects   atomic.Uint64
	Deadlines         atomic.Uint64
	ClientCancels     atomic.Uint64
	ShutdownCancels   atomic.Uint64
	Shutdowns         atomic.Uint64
	ActiveRequests    atomic.Int64
	ActiveInvocations atomic.Int64
}

func (c *serviceCounters) snapshot() serviceCounterSnapshot {
	return serviceCounterSnapshot{
		Admissions:        c.Admissions.Load(),
		Rejections:        c.Rejections.Load(),
		AccessRejections:  c.AccessRejections.Load(),
		PolicyRejections:  c.PolicyRejections.Load(),
		BusyRejections:    c.BusyRejections.Load(),
		ShutdownRejects:   c.ShutdownRejects.Load(),
		Deadlines:         c.Deadlines.Load(),
		ClientCancels:     c.ClientCancels.Load(),
		ShutdownCancels:   c.ShutdownCancels.Load(),
		Shutdowns:         c.Shutdowns.Load(),
		ActiveRequests:    c.ActiveRequests.Load(),
		ActiveInvocations: c.ActiveInvocations.Load(),
	}
}

type runtimeFactory func(dialect scribe.Dialect, opts lua54.Options) (scribe.Runtime, error)

// budgetedRuntime enforces an aggregate active-invocation ceiling across
// concurrent HTTP requests sharing one service instance.
type budgetedRuntime struct {
	base   scribe.Runtime
	slots  chan struct{}
	active *atomic.Int64
}

func (r *budgetedRuntime) Dialect() scribe.Dialect {
	return r.base.Dialect()
}

func (r *budgetedRuntime) Execute(ctx context.Context, task scribe.Task) (scribe.Output, error) {
	if err := ctx.Err(); err != nil {
		return scribe.Output{}, err
	}
	select {
	case r.slots <- struct{}{}:
		r.active.Add(1)
		defer func() {
			r.active.Add(-1)
			<-r.slots
		}()
	case <-ctx.Done():
		return scribe.Output{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return scribe.Output{}, err
	}
	return r.base.Execute(ctx, task)
}

type httpService struct {
	policy              servicePolicy
	requestSlots        chan struct{}
	invocationSlots     chan struct{}
	runCtx              context.Context
	cancelRuns          context.CancelCauseFunc
	runtimeFactory      runtimeFactory
	targetStreamFactory func() func(context.Context) (scribe.Target, bool, error)
	counters            serviceCounters

	mu           sync.Mutex
	shuttingDown bool

	logMu  sync.Mutex
	logOut io.Writer
}

func newHTTPService(policy servicePolicy, logOut io.Writer, factory runtimeFactory) (*httpService, error) {
	if err := policy.validate(); err != nil {
		return nil, err
	}
	runCtx, cancelRuns := context.WithCancelCause(context.Background())
	return &httpService{
		policy:          policy,
		requestSlots:    make(chan struct{}, policy.MaxRequests),
		invocationSlots: make(chan struct{}, policy.MaxInvocations),
		runCtx:          runCtx,
		cancelRuns:      cancelRuns,
		runtimeFactory:  factory,
		logOut:          logOut,
	}, nil
}

func (s *httpService) wrapRuntime(base scribe.Runtime) scribe.Runtime {
	return &budgetedRuntime{
		base:   base,
		slots:  s.invocationSlots,
		active: &s.counters.ActiveInvocations,
	}
}

func (s *httpService) admit() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shuttingDown {
		s.counters.Rejections.Add(1)
		s.counters.ShutdownRejects.Add(1)
		return serviceReasonShuttingDown, false
	}
	select {
	case s.requestSlots <- struct{}{}:
		s.counters.ActiveRequests.Add(1)
		return "", true
	default:
		s.counters.Rejections.Add(1)
		s.counters.BusyRejections.Add(1)
		return serviceReasonBusy, false
	}
}

func (s *httpService) release() {
	s.counters.ActiveRequests.Add(-1)
	<-s.requestSlots
}

func (s *httpService) beginShutdown() {
	s.mu.Lock()
	already := s.shuttingDown
	s.shuttingDown = true
	s.mu.Unlock()
	if !already {
		s.counters.Shutdowns.Add(1)
		s.cancelRuns(errServiceShuttingDown)
		s.logEvent("service_shutdown_start", serviceReasonShuttingDown)
	}
}

func (s *httpService) requestContext(parent context.Context) (context.Context, context.CancelFunc) {
	reqCtx, cancelReq := context.WithCancelCause(parent)
	stopShutdownLink := context.AfterFunc(s.runCtx, func() {
		cancelReq(context.Cause(s.runCtx))
	})
	timedCtx, cancelTimeout := context.WithTimeoutCause(reqCtx, s.policy.RequestTimeout, errRequestDeadlineExceeded)
	return timedCtx, func() {
		cancelTimeout()
		stopShutdownLink()
		cancelReq(nil)
	}
}

func (s *httpService) logEvent(event, reason string) {
	if s.logOut == nil {
		return
	}
	record := struct {
		Event    string                 `json:"event"`
		Reason   string                 `json:"reason,omitempty"`
		Counters serviceCounterSnapshot `json:"counters"`
	}{
		Event:    event,
		Reason:   reason,
		Counters: s.counters.snapshot(),
	}
	data, err := json.Marshal(record)
	if err != nil {
		return
	}
	data = append(data, '\n')
	s.logMu.Lock()
	_, _ = s.logOut.Write(data)
	s.logMu.Unlock()
}

func writeServiceError(w http.ResponseWriter, status int, reason, detail string) {
	w.Header().Set(serviceReasonHeader, reason)
	http.Error(w, reason+": "+detail, status)
}
