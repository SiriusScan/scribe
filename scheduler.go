package scribe

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// Strategy selects bounded task scheduling order.
type Strategy string

const (
	// HostSpray spreads starts across hosts in the bounded lookahead window.
	HostSpray Strategy = "host-spray"
	// ScriptSpray keeps input order, typically all scripts for each endpoint.
	ScriptSpray Strategy = "script-spray"
)

type hostState struct {
	active, failures int
	starts           uint64
	next             time.Time
}
type scheduledTask struct {
	task Task
	host *hostState
}
type completion struct {
	result Result
	host   *hostState
}

func hostKey(t Target) string {
	host := t.IP
	if host == "" {
		host = t.Host
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return strings.ToLower(host)
}

// run is the sole owner of scheduling state. Workers only own their invocation.
// next produces raw input. prepare runs only on live work. With drain set,
// next must enumerate prevalidated input without preparation or other side effects
// after cancellation. A stream stops pulling when its context is cancelled.
func (e *Engine) run(ctx context.Context, next func(context.Context) (Task, bool, error), prepare func(context.Context, Task) Task, sink func(Result) error, drain bool) error {
	runCtx, cancel := context.WithCancel(ctx)
	hosts := map[string]*hostState{}
	type moduleKey struct {
		dialect Dialect
		id      string
	}
	modules := map[moduleKey]int{}
	moduleNext := map[moduleKey]time.Time{}
	keyFor := func(t Task) moduleKey { return moduleKey{t.Script.Dialect, t.Script.ID} }
	// Grow with admitted work rather than reserving the entire lookahead ceiling.
	pending := make([]scheduledTask, 0, min(e.options.Window, 256))
	done := make(chan completion, e.workers)
	work := make(chan scheduledTask)
	var workers sync.WaitGroup
	workers.Add(e.workers)
	for i := 0; i < e.workers; i++ {
		go func() {
			defer workers.Done()
			for p := range work {
				done <- completion{e.execute(runCtx, p.task), p.host}
			}
		}()
	}
	defer func() {
		cancel()
		close(work)
		workers.Wait()
	}()
	active, failed := 0, 0
	budgetDirty := false
	var globalNext time.Time
	eof := false
	var inputErr error
	emit := func(r Result) error {
		if r.Status == Failed {
			failed++
		}
		if e.options.OnEvent != nil {
			for _, event := range Events(r) {
				if err := e.options.OnEvent(event); err != nil {
					return err
				}
			}
		}
		return sink(r)
	}
	terminal := func(t Task, status Status, reason string) Result {
		r := Result{SchemaVersion: 1, ScriptID: t.Script.ID, ScriptSHA256: fmt.Sprintf("%x", sha256.Sum256(t.Script.Source)), Dialect: t.Script.Dialect, Target: t.Target, Status: status, Verdict: Unknown}
		if status == Skipped {
			r.Output = Output{Skipped: true, SkipReason: reason}
		} else {
			r.Error = reason
		}
		return r
	}
	for !eof || len(pending) > 0 || active > 0 {
		if runCtx.Err() != nil && !drain {
			eof = true
		}
		for !eof && len(pending)+active < e.options.Window {
			if runCtx.Err() != nil && !drain {
				eof = true
				break
			}
			task, ok, err := next(runCtx)
			if err != nil {
				inputErr = err
				eof = true
				break
			}
			if !ok {
				eof = true
				break
			}
			if err = e.validate(task); err != nil {
				inputErr = err
				eof = true
				break
			}
			raw := task
			if runCtx.Err() == nil {
				task = prepare(runCtx, task)
			}
			if err := runCtx.Err(); err != nil {
				if err := emit(terminal(raw, Cancelled, err.Error())); err != nil {
					return err
				}
				continue
			}
			if task.planSkip != "" {
				if err := emit(terminal(task, Skipped, task.planSkip)); err != nil {
					return err
				}
				continue
			}
			key := hostKey(task.Target)
			host := hosts[key]
			if host == nil {
				if len(hosts) >= e.options.MaxHosts {
					inputErr = errors.New("host accounting limit exceeded")
					eof = true
					if err := emit(terminal(task, Failed, inputErr.Error())); err != nil {
						return err
					}
					break
				}
				host = &hostState{}
				hosts[key] = host
			}
			pending = append(pending, scheduledTask{task, host})
			if e.options.HostErrorBudget > 0 && host.failures >= e.options.HostErrorBudget {
				budgetDirty = true
			}
		}
		// Collect completed failures before admitting more work against a budget.
		collect := func(c completion) error {
			active--
			c.host.active--
			k := moduleKey{c.result.Dialect, c.result.ScriptID}
			modules[k]--
			if modules[k] == 0 {
				delete(modules, k)
			}
			if c.result.Status == Failed {
				c.host.failures++
				if e.options.HostErrorBudget > 0 && c.host.failures == e.options.HostErrorBudget {
					budgetDirty = true
				}
			}
			return emit(c.result)
		}
	drainDone:
		for active > 0 {
			select {
			case c := <-done:
				if err := collect(c); err != nil {
					return err
				}
			default:
				break drainDone
			}
		}
		// Successful completions cannot invalidate pending tasks. Sweep only
		// when cancellation or changed host-budget eligibility requires it.
		if runCtx.Err() != nil || budgetDirty {
			retained := pending[:0]
			for _, p := range pending {
				status, reason := Status(""), ""
				if runCtx.Err() != nil {
					status, reason = Cancelled, runCtx.Err().Error()
				} else if e.options.HostErrorBudget > 0 && p.host.failures >= e.options.HostErrorBudget {
					status, reason = Skipped, "host error budget exhausted"
				}
				if status != "" {
					if err := emit(terminal(p.task, status, reason)); err != nil {
						return err
					}
					continue
				}
				retained = append(retained, p)
			}
			clear(pending[len(retained):])
			pending = retained
			budgetDirty = false
		}

		now := time.Now()
		for k, deadline := range moduleNext {
			if !now.Before(deadline) {
				delete(moduleNext, k)
			}
		}
		var wake time.Time
		for active < e.workers && runCtx.Err() == nil {
			if now.Before(globalNext) {
				wake = globalNext
				break
			}
			chosen := -1
			for i, p := range pending {
				if next := moduleNext[keyFor(p.task)]; now.Before(next) {
					if wake.IsZero() || next.Before(wake) {
						wake = next
					}
					continue
				}
				if modules[keyFor(p.task)] >= e.options.ModuleConcurrency {
					continue
				}
				if p.host.active >= e.options.HostConcurrency {
					continue
				}
				if now.Before(p.host.next) {
					if wake.IsZero() || p.host.next.Before(wake) {
						wake = p.host.next
					}
					continue
				}
				if chosen < 0 || e.options.Strategy == HostSpray && p.host.starts < pending[chosen].host.starts {
					chosen = i
					// No eligible host can improve on zero previous starts.
					if e.options.Strategy == ScriptSpray || p.host.starts == 0 {
						break
					}
				}
			}
			if chosen < 0 {
				break
			}
			p := pending[chosen]
			if chosen == 0 {
				// Release the consumed task without shifting the remaining window.
				pending[0] = scheduledTask{}
				pending = pending[1:]
			} else {
				copy(pending[chosen:], pending[chosen+1:])
				pending[len(pending)-1] = scheduledTask{}
				pending = pending[:len(pending)-1]
			}
			if e.options.ModuleInterval > 0 {
				if _, exists := moduleNext[keyFor(p.task)]; !exists && len(moduleNext) >= e.options.MaxHosts {
					if err := emit(terminal(p.task, Failed, "module pacing accounting limit exceeded")); err != nil {
						return err
					}
					continue
				}
			}
			// Worker startup can block the handoff. Start pacing once it returns.
			work <- p
			now = time.Now()
			globalNext = now.Add(e.options.GlobalInterval)
			modules[keyFor(p.task)]++
			if e.options.ModuleInterval > 0 {
				moduleNext[keyFor(p.task)] = now.Add(e.options.ModuleInterval)
			}
			p.host.active++
			p.host.starts++
			p.host.next = now.Add(e.options.HostInterval)
			active++
		}
		if len(pending) == 0 && active == 0 {
			continue
		}
		// Refill lookahead before blocking if input remains and space is available.
		if !eof && len(pending)+active < e.options.Window && active < e.workers {
			continue
		}
		var timer *time.Timer
		var tick <-chan time.Time
		if active < e.workers && !wake.IsZero() {
			timer = time.NewTimer(time.Until(wake))
			tick = timer.C
		}
		cancelled := runCtx.Done()
		if runCtx.Err() != nil {
			cancelled = nil
		}
		var err error
		select {
		case c := <-done:
			err = collect(c)
		case <-tick:
		case <-cancelled:
		}
		if timer != nil {
			timer.Stop()
		}
		if err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if inputErr != nil {
		return inputErr
	}
	if failed > 0 {
		return fmt.Errorf("%d script execution(s) failed", failed)
	}
	return nil
}
